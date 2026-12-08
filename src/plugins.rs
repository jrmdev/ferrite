mod http_hooks;
mod process;
mod protocol;
mod worker;

pub(crate) use http_hooks::Traffic;
pub use protocol::{Hook, Manifest, Menu, Side, Surface};
pub use worker::run as worker_main;

use crate::{
    http::Message,
    model::{Destination, Settings},
};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use process::{Client, Worker};
use protocol::{Reply, SOURCE_LIMIT};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::timeout;
use url::Url;

const MAX_INSTALLED: usize = 32;
const MAX_ENABLED: usize = 8;
const STORE_LIMIT: u64 = (MAX_INSTALLED * (SOURCE_LIMIT * 6 + 32768)) as u64;
const DOWNLOAD_WAIT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Origin {
    File(PathBuf),
    Url(String),
}

impl std::fmt::Display for Origin {
    fn fmt(&self, format: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => write!(format, "{}", path.display()),
            Self::Url(url) => format.write_str(url),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Installed {
    id: u64,
    origin: Origin,
    source: String,
    digest: [u8; 32],
    manifest: Manifest,
    enabled: bool,
    scoped: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Stored {
    next_id: u64,
    entries: Vec<Installed>,
}

pub struct PluginInfo {
    pub id: u64,
    pub origin: Origin,
    pub manifest: Manifest,
    pub enabled: bool,
    pub failed: bool,
    pub scoped: bool,
}

#[derive(Clone, Copy)]
pub enum Change {
    Enable(bool),
    Scoped(bool),
    Reload,
    Remove,
}

struct Active {
    id: u64,
    #[cfg(feature = "gui")]
    generation: u64,
    worker: Worker,
}

pub struct Manager {
    path: PathBuf,
    executable: PathBuf,
    stored: Mutex<Stored>,
    active: Mutex<Vec<Active>>,
    operation: tokio::sync::Mutex<()>,
    #[cfg(feature = "gui")]
    generation: std::sync::atomic::AtomicU64,
    diagnostics: Arc<Mutex<VecDeque<String>>>,
}

impl Manager {
    /// Open the registry. The executable must serve Ferrite's private worker protocol.
    pub fn open(path: PathBuf, executable: PathBuf) -> Arc<Self> {
        let result = read_store(&path);
        let diagnostics = result
            .as_ref()
            .err()
            .map(|error| format!("Load plugins: {error:#}"));
        Arc::new(Self {
            path,
            executable,
            stored: Mutex::new(result.unwrap_or_default()),
            active: Mutex::new(Vec::new()),
            operation: tokio::sync::Mutex::new(()),
            #[cfg(feature = "gui")]
            generation: Default::default(),
            diagnostics: Arc::new(Mutex::new(diagnostics.into_iter().collect())),
        })
    }

    pub fn take_diagnostics(&self) -> Vec<String> {
        self.diagnostics.lock().unwrap().drain(..).collect()
    }

    pub fn list(&self) -> Vec<PluginInfo> {
        let stored = self.stored.lock().unwrap();
        let active = self.active.lock().unwrap();
        stored
            .entries
            .iter()
            .map(|entry| {
                let enabled = active
                    .iter()
                    .any(|running| running.id == entry.id && running.worker.client.running());
                PluginInfo {
                    id: entry.id,
                    origin: entry.origin.clone(),
                    manifest: entry.manifest.clone(),
                    enabled,
                    failed: entry.enabled && !enabled,
                    scoped: entry.scoped,
                }
            })
            .collect()
    }

    pub async fn restore(&self) {
        let _operation = self.operation.lock().await;
        let stored = self.stored.lock().unwrap().clone();
        for entry in stored
            .entries
            .iter()
            .filter(|entry| entry.enabled)
            .take(MAX_ENABLED)
        {
            if let Err(error) = self
                .enable_worker(entry)
                .await
                .map(|active| self.start(active))
            {
                self.report(&entry.manifest.name)(format!("Could not start: {error:#}"));
            }
        }
    }

    pub async fn install(&self, origin: Origin) -> Result<()> {
        let _operation = self.operation.lock().await;
        let mut stored = self.stored.lock().unwrap().clone();
        ensure!(stored.entries.len() < MAX_INSTALLED, "Plugin list is full");
        let origin = match origin {
            Origin::File(path) => {
                Origin::File(std::fs::canonicalize(&path).context("Open plugin file")?)
            }
            Origin::Url(url) => Origin::Url(https_source(&url)?.to_string()),
        };
        ensure!(
            !stored.entries.iter().any(|entry| entry.origin == origin),
            "Plugin already installed"
        );
        let source = fetch(&origin).await?;
        let manifest = self.inspect(&source).await?;
        stored.next_id = stored
            .next_id
            .checked_add(1)
            .context("Plugin ID limit reached")?;
        stored.entries.push(Installed {
            id: stored.next_id,
            digest: digest(&source),
            origin,
            source,
            manifest,
            enabled: false,
            scoped: false,
        });
        self.save(stored)
    }

    pub async fn change(&self, id: u64, change: Change) -> Result<()> {
        let _operation = self.operation.lock().await;
        let mut stored = self.stored.lock().unwrap().clone();
        let index = stored
            .entries
            .iter()
            .position(|entry| entry.id == id)
            .context("Plugin was removed")?;
        let mut replacement = None;
        let mut stop = false;
        let entry = &mut stored.entries[index];
        match change {
            Change::Enable(true) => {
                let count = self
                    .active
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|active| active.id != id && active.worker.client.running())
                    .count();
                ensure!(
                    count < MAX_ENABLED,
                    "Disable another plugin before enabling this one"
                );
                replacement = Some(self.enable_worker(entry).await?);
                entry.enabled = true;
            }
            Change::Enable(false) => {
                entry.enabled = false;
                stop = true;
            }
            Change::Scoped(value) => entry.scoped = value,
            Change::Reload => {
                let source = fetch(&entry.origin).await?;
                if entry.digest == digest(&source) && entry.source == source {
                    return Ok(());
                }
                let manifest = self.inspect(&source).await?;
                entry.digest = digest(&source);
                entry.source = source;
                entry.manifest = manifest;
                entry.enabled = false;
                stop = true;
            }
            Change::Remove => {
                stored.entries.remove(index);
                stop = true;
            }
        }
        self.save(stored)?;
        if stop {
            self.active.lock().unwrap().retain(|active| active.id != id);
        }
        if let Some(replacement) = replacement {
            self.start(replacement);
        }
        Ok(())
    }

    fn save(&self, stored: Stored) -> Result<()> {
        let directory = self
            .path
            .parent()
            .context("Missing plugin configuration directory")?;
        std::fs::create_dir_all(directory)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("plugins.lock"))?;
        FileExt::lock_exclusive(&lock)?;
        let before = read_store(&self.path)?;
        ensure!(
            before == *self.stored.lock().unwrap(),
            "Plugins changed in another Ferrite session; reopen Ferrite"
        );
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(&mut file, &stored)?;
        file.flush()?;
        file.as_file().sync_all()?;
        file.persist(&self.path)?;
        *self.stored.lock().unwrap() = stored;
        Ok(())
    }

    fn report(&self, name: &str) -> Arc<dyn Fn(String) + Send + Sync> {
        let name = name.to_owned();
        let diagnostics = self.diagnostics.clone();
        Arc::new(move |reason| {
            let mut messages = diagnostics.lock().unwrap();
            let message = format!("{name}: {reason}");
            if messages.back() == Some(&message) {
                return;
            }
            if messages.len() == 64 {
                messages.pop_front();
            }
            messages.push_back(message);
        })
    }

    async fn inspect(&self, source: &str) -> Result<Manifest> {
        let (manifest, _) =
            process::launch(&self.executable, source.to_owned(), self.report("Plugin")).await?;
        Ok(manifest)
    }

    async fn enable_worker(&self, entry: &Installed) -> Result<Active> {
        ensure!(
            entry.digest == digest(&entry.source),
            "Cached plugin digest does not match; reload the source"
        );
        let (manifest, worker) = process::launch(
            &self.executable,
            entry.source.clone(),
            self.report(&entry.manifest.name),
        )
        .await?;
        ensure!(
            manifest == entry.manifest,
            "Plugin declarations changed since installation"
        );
        Ok(Active {
            id: entry.id,
            #[cfg(feature = "gui")]
            generation: self
                .generation
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            worker,
        })
    }

    fn start(&self, active: Active) {
        let mut running = self.active.lock().unwrap();
        running.retain(|current| current.id != active.id && current.worker.client.running());
        running.push(active);
    }

    fn hook_clients(&self, hook: Hook) -> Vec<(u64, bool, Client)> {
        let stored = self.stored.lock().unwrap();
        let active = self.active.lock().unwrap();
        if active.is_empty() {
            return Vec::new();
        }
        stored
            .entries
            .iter()
            .filter(|entry| entry.enabled && entry.manifest.hooks.contains(&hook))
            .filter_map(|entry| {
                let active = active
                    .iter()
                    .find(|active| active.id == entry.id && active.worker.client.running())?;
                Some((entry.id, entry.scoped, active.worker.client.clone()))
            })
            .collect()
    }
}

fn digest(source: &str) -> [u8; 32] {
    Sha256::digest(source.as_bytes()).into()
}

fn read_store(path: &Path) -> Result<Stored> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Stored::default()),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        file.metadata()?.len() <= STORE_LIMIT,
        "Plugin configuration exceeds size limit"
    );
    let stored: Stored = serde_json::from_reader(file.take(STORE_LIMIT))?;
    ensure!(
        stored.entries.len() <= MAX_INSTALLED,
        "Too many installed plugins"
    );
    ensure!(
        stored
            .entries
            .iter()
            .enumerate()
            .all(|(index, entry)| entry.id > 0
                && entry.id <= stored.next_id
                && entry.source.len() <= SOURCE_LIMIT
                && !stored.entries[..index]
                    .iter()
                    .any(|other| other.id == entry.id)),
        "Invalid installed plugin registry"
    );
    Ok(stored)
}

fn https_source(value: &str) -> Result<Url> {
    ensure!(value.len() <= 16 * 1024, "Plugin URL is too long");
    let mut url = Url::parse(value.trim()).context("Parse plugin URL")?;
    ensure!(
        url.scheme() == "https" && url.host().is_some(),
        "Plugin URLs must use HTTPS"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "Plugin URL must not include credentials"
    );
    url.set_fragment(None);
    Ok(url)
}

async fn fetch(origin: &Origin) -> Result<String> {
    let bytes = match origin {
        Origin::File(path) => {
            let path = path.clone();
            tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                let file = File::open(&path)?;
                ensure!(
                    file.metadata()?.is_file(),
                    "Expected a regular Luau source file"
                );
                let mut bytes = Vec::new();
                file.take((SOURCE_LIMIT + 1) as u64)
                    .read_to_end(&mut bytes)?;
                Ok(bytes)
            })
            .await??
        }
        Origin::Url(url) => timeout(DOWNLOAD_WAIT, download(https_source(url)?))
            .await
            .context("Plugin download timed out")??,
    };
    ensure!(bytes.len() <= SOURCE_LIMIT, "Plugin source exceeds 256 KiB");
    let source = String::from_utf8(bytes).context("Plugin source must be UTF-8")?;
    ensure!(!source.contains('\0'), "Plugin source must be Luau text");
    Ok(source)
}

async fn download(mut url: Url) -> Result<Vec<u8>> {
    let settings = Settings {
        max_message_bytes: SOURCE_LIMIT + protocol::HEADER_LIMIT,
        ..Settings::default()
    };
    for redirect in 0..=5 {
        let dest = Destination::from_url(url.as_str())?;
        let mut target = url.path().to_owned();
        if let Some(query) = url.query() {
            target.push('?');
            target.push_str(query);
        }
        let mut request = Message {
            start: format!("GET {target} HTTP/1.1"),
            headers: vec![(
                "User-Agent".into(),
                concat!("Ferrite/", env!("CARGO_PKG_VERSION")).into(),
            )],
            body: vec![],
        };
        request.prepare_request(&dest)?;
        let response = crate::transport::send(&dest, &request, &settings).await?;
        match response.status() {
            200 => return Ok(response.body),
            301 | 302 | 303 | 307 | 308 if redirect < 5 => {
                let location = response
                    .header("Location")
                    .context("Plugin redirect has no Location")?;
                url = https_source(url.join(location)?.as_str())?;
            }
            301 | 302 | 303 | 307 | 308 => bail!("Too many plugin download redirects"),
            status => bail!("Plugin download returned HTTP {status}"),
        }
    }
    unreachable!()
}

#[cfg(feature = "gui")]
mod menu;
#[cfg(feature = "gui")]
pub(crate) use menu::{Action, MenuContext};
