use super::{Result, alerts};
use crate::{engine::Engine, model::Exchange, project::Project};
use anyhow::Context as _;
use eframe::egui;
use std::{
    path::PathBuf,
    sync::{Arc, mpsc},
};

pub(super) struct ProjectInputs {
    pub repeater: (u64, Option<u64>),
    pub fallback_text: String,
    pub settings_json: String,
    pub scope_include: String,
    pub scope_exclude: String,
    pub attack_payloads: Vec<String>,
}

impl ProjectInputs {
    pub fn new(engine: &Engine) -> Self {
        let settings = engine.settings();
        let project = engine.project.lock().unwrap();
        Self {
            repeater: project
                .workspace
                .repeater
                .first()
                .map(|tab| (tab.id, tab.history.last().copied()))
                .unwrap_or_default(),
            fallback_text: settings
                .fallback
                .as_ref()
                .map(|d| d.origin())
                .unwrap_or_default(),
            settings_json: serde_json::to_string_pretty(&settings).unwrap(),
            scope_include: settings.scope.include.join("\n"),
            scope_exclude: settings.scope.exclude.join("\n"),
            attack_payloads: project
                .workspace
                .intruder
                .payload_sets
                .iter()
                .map(|set| set.join("\n"))
                .collect(),
        }
    }
}

pub(super) struct OpenedProject {
    pub engine: Arc<Engine>,
    pub inputs: ProjectInputs,
    pub rows: Vec<Arc<Exchange>>,
    pub history_revision: Option<u64>,
    pub history_errors: Vec<Arc<Exchange>>,
}

pub(super) struct OpeningProject {
    pub path: PathBuf,
    state: State,
}

enum State {
    Reading(mpsc::Receiver<Result<Option<OpenedProject>>>),
    Releasing(tokio::task::JoinHandle<()>),
}

impl OpeningProject {
    pub fn start(path: PathBuf, current: Option<PathBuf>, key: Vec<u8>) -> Result<Self> {
        let (tx, result) = mpsc::channel();
        let path_to_open = path.clone();
        std::thread::Builder::new()
            .name("ferrite-project-open".into())
            .spawn(move || {
                let loaded = open(path_to_open, current, &key);
                let _ = tx.send(loaded);
            })
            .context("Start project loading")?;
        Ok(Self {
            path,
            state: State::Reading(result),
        })
    }

    pub fn poll(&self) -> Option<Result<Option<OpenedProject>>> {
        let State::Reading(result) = &self.state else {
            return None;
        };
        match result.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(anyhow::anyhow!(
                "Opening {} ended unexpectedly",
                self.path.display()
            ))),
        }
    }

    pub fn release_previous(
        &mut self,
        runtime: &tokio::runtime::Runtime,
        engine: Arc<Engine>,
        rows: Vec<Arc<Exchange>>,
    ) {
        // Closing redb can write allocator state, and the old rows can own large bodies.
        self.state = State::Releasing(runtime.spawn_blocking(move || drop((engine, rows))));
    }

    pub fn is_released(&self) -> bool {
        matches!(&self.state, State::Releasing(task) if task.is_finished())
    }

    pub fn show(&self, ctx: &egui::Context) {
        egui::Modal::new(egui::Id::new("opening-project")).show(ctx, |ui| {
            ui.set_width(320.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.heading("Opening project…");
            });
            let name = self.path.file_name().unwrap_or(self.path.as_os_str());
            ui.add(egui::Label::new(name.to_string_lossy()).truncate())
                .on_hover_text(self.path.display().to_string());
        });
    }
}

fn open(path: PathBuf, current: Option<PathBuf>, key: &[u8]) -> Result<Option<OpenedProject>> {
    let current = current.and_then(|p| p.canonicalize().ok());
    if current.is_some() && current == path.canonicalize().ok() {
        return Ok(None);
    }
    let project = Project::open_existing(&path)?;
    let mut rows = Vec::new();
    let mut history_revision = None;
    project
        .sync_history(&mut rows, &mut history_revision)
        .with_context(|| format!("Read history from {}", path.display()))?;
    let history_errors: Vec<_> = rows
        .iter()
        .rev()
        .filter(|flow| flow.error.is_some())
        .take(alerts::CAPACITY)
        .cloned()
        .collect();
    let engine = Engine::new_with_key(project, key)?;
    let inputs = ProjectInputs::new(&engine);
    Ok(Some(OpenedProject {
        engine,
        inputs,
        rows,
        history_revision,
        history_errors,
    }))
}
