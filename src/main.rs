#![cfg_attr(all(windows, feature = "gui"), windows_subsystem = "windows")]

use anyhow::{Context, Result};
use ferrite::{engine::Engine, model::Destination, preferences::Preferences, project::Project};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
struct Args {
    headless: bool,
    enable_plugins: bool,
    project: Option<PathBuf>,
    listen: Option<String>,
    transparent: bool,
    fallback: Option<String>,
    ca: Option<PathBuf>,
}
fn args() -> Result<Args> {
    let mut a = Args {
        headless: false,
        enable_plugins: false,
        project: None,
        listen: None,
        transparent: false,
        fallback: None,
        ca: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--headless" => a.headless = true,
            "--enable-plugins" => a.enable_plugins = true,
            "--project" => a.project = Some(it.next().context("--project requires a path")?.into()),
            "--listen" => a.listen = Some(it.next().context("--listen requires IP:port")?),
            "--transparent" => a.transparent = true,
            "--fallback" => {
                a.fallback = Some(it.next().context("--fallback requires an HTTP(S) URL")?)
            }
            "--export-ca" => a.ca = Some(it.next().context("--export-ca requires a path")?.into()),
            "--help" | "-h" => {
                attach_parent_console();
                println!("Ferrite Workbench {}\n\n{HELP}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--version" | "-V" => {
                attach_parent_console();
                println!("Ferrite Workbench {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => anyhow::bail!("Unknown argument {flag}; use --help"),
        }
    }
    anyhow::ensure!(
        !a.enable_plugins || a.headless,
        "--enable-plugins requires --headless"
    );
    Ok(a)
}

// Windows GUI binaries do not automatically inherit the launching terminal.
// Preserve any redirected streams while attaching the remaining ones to it.
#[cfg(all(windows, feature = "gui"))]
fn attach_parent_console() {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn SetStdHandle(which: u32, handle: *mut c_void) -> i32;
    }

    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const STREAMS: [u32; 3] = [(-10_i32) as u32, (-11_i32) as u32, (-12_i32) as u32];
    // SAFETY: These functions take process constants and handles returned by Windows.
    unsafe {
        let handles = STREAMS.map(|stream| GetStdHandle(stream));
        if AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
            for (stream, handle) in STREAMS.into_iter().zip(handles) {
                if !handle.is_null() && handle as isize != -1 {
                    SetStdHandle(stream, handle);
                }
            }
        }
    }
}

#[cfg(not(all(windows, feature = "gui")))]
fn attach_parent_console() {}

const HELP: &str = "Usage: ferrite [OPTIONS]
       ferrite mcp [OPTIONS]

Options:
  --headless           Run the proxy without a window; interception is disabled
  --enable-plugins     Run approved HTTP plugins in headless proxy mode
  --project FILE       Open a project file (default: temporary in-memory project)
  --listen IP:PORT     Set the proxy listener address
  --transparent        Enable transparent (invisible) proxy mode
  --fallback URL       Set the fallback HTTP(S) destination
  --export-ca FILE     Write the public CA certificate in PEM format to a new file
  -h, --help           Show this help
  -V, --version        Show the version

Headless mode runs until Ctrl-C. CA export occurs before the application starts.
Run `ferrite mcp --help` for MCP server options.
Build without the GUI: cargo build --no-default-features";

fn export_ca(engine: &Engine, path: &Path) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| {
            format!(
                "Create CA export {}; choose a new filename if it exists",
                path.display()
            )
        })?;
    f.write_all(engine.authority.pem().as_bytes())?;
    Ok(())
}
const MCP_HELP: &str = "Ferrite Workbench MCP server (Model Context Protocol over stdio)

Usage: ferrite mcp [--endpoint-file FILE]
       ferrite mcp --headless [--project FILE] [--listen IP:PORT] [--start-proxy]
                   [--allow-requests] [--allow-active-scans] [--include-credentials]

Options:
  --endpoint-file FILE    Use this endpoint file for the window relay
  --headless              Run the MCP server without a window
  --project FILE          Open a project file in headless mode
  --listen IP:PORT        Set the proxy listener address in headless mode
  --start-proxy           Start the proxy listener in headless mode
  --allow-requests        Pre-authorise sending requests
  --allow-active-scans    Pre-authorise active scans
  --include-credentials   Include credential headers in responses
  -h, --help              Show this help

Without --headless, relays an MCP client over stdio to the
running Ferrite window. Enable MCP in Ferrite's MCP page first.

--headless runs Ferrite without a window and owns the project exclusively.
Requests and active scans are denied unless pre-authorised with
--allow-requests / --allow-active-scans; they stay limited to the project's
target scope. --start-proxy also starts the proxy listener.

Standard output carries only MCP messages; diagnostics go to standard error.";

fn mcp_main(mut it: impl Iterator<Item = String>) -> Result<()> {
    use ferrite::mcp::{
        McpSettings, Permission,
        host::{Host, HostMode},
        ipc, server,
    };
    let mut headless = false;
    let mut project = None;
    let mut listen = None;
    let mut start_proxy = false;
    let mut endpoint = None;
    let mut settings = McpSettings {
        enabled: true,
        send_requests: Permission::Deny,
        active_scans: Permission::Deny,
        ..Default::default()
    };
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--headless" => headless = true,
            "--project" => {
                project = Some(PathBuf::from(
                    it.next().context("--project requires a path")?,
                ))
            }
            "--listen" => listen = Some(it.next().context("--listen requires IP:port")?),
            "--start-proxy" => start_proxy = true,
            "--allow-requests" => settings.send_requests = Permission::Allow,
            "--allow-active-scans" => settings.active_scans = Permission::Allow,
            "--include-credentials" => settings.include_credentials = true,
            "--endpoint-file" => {
                endpoint = Some(PathBuf::from(
                    it.next().context("--endpoint-file requires a path")?,
                ))
            }
            "--help" | "-h" => {
                attach_parent_console();
                eprintln!("{MCP_HELP}");
                return Ok(());
            }
            _ => anyhow::bail!("Unknown argument {flag}; use ferrite mcp --help"),
        }
    }
    let runtime = tokio::runtime::Runtime::new()?;
    if !headless {
        anyhow::ensure!(
            project.is_none() && listen.is_none() && !start_proxy,
            "--project, --listen and --start-proxy require --headless"
        );
        let endpoint = match endpoint {
            Some(path) => path,
            None => ipc::default_endpoint_path()?,
        };
        return runtime.block_on(server::run_relay(endpoint));
    }
    // redb locks the file, so a project open in the GUI cannot be opened here.
    let project = match &project {
        Some(path) => Project::open(path)
            .with_context(|| format!("Open {} (close it in Ferrite first)", path.display()))?,
        None => Project::temporary(),
    };
    let preferences = Preferences::load(&project)?;
    let engine = Engine::new_with_key(project, preferences.ca_key())?;
    if let Some(listen) = listen {
        let mut proxy = engine.settings();
        proxy.listen = listen;
        engine.configure(proxy)?;
    }
    let host = Host::new(engine.clone(), settings, HostMode::Headless);
    runtime.block_on(async {
        let listener = if start_proxy {
            let listener = engine.start().await?;
            eprintln!("Ferrite proxy listening on {}", listener.address);
            Some(listener)
        } else {
            None
        };
        let result = server::run_headless(host).await;
        let _ = ferrite::scanner::runner::shutdown(engine.clone());
        if let Some(listener) = listener {
            listener.stop().await;
        }
        result
    })
}

fn main() -> Result<()> {
    let mut raw = std::env::args().skip(1).peekable();
    if raw.peek().is_some_and(|arg| arg == "--plugin-worker") {
        return ferrite::plugins::worker_main();
    }
    if raw.peek().map(String::as_str) == Some("mcp") {
        raw.next();
        return mcp_main(raw);
    }
    let args = args()?;
    let project = if let Some(path) = &args.project {
        Project::open(path)?
    } else {
        Project::temporary()
    };
    let preferences = Preferences::load(&project)?;
    let engine = Engine::new_with_key(project, preferences.ca_key())?;
    let mut settings = engine.settings();
    if let Some(listen) = args.listen {
        settings.listen = listen;
    }
    if args.transparent {
        settings.transparent = true;
    }
    if let Some(fallback) = args.fallback {
        settings.fallback = Some(Destination::from_url(&fallback)?);
    }
    engine.configure(settings)?;
    if let Some(path) = args.ca {
        export_ca(&engine, &path)?;
        println!("Public CA exported to {}", path.display());
    }
    let runtime = Arc::new(tokio::runtime::Runtime::new()?);
    if args.headless {
        attach_parent_console();
        runtime.block_on(async {
            let plugins = if args.enable_plugins {
                let plugins = ferrite::plugins::Manager::open(
                    ferrite::preferences::config_dir()?.join("plugins.json"),
                    std::env::current_exe()?,
                );
                plugins.restore().await;
                engine.set_plugins(plugins.clone());
                for message in plugins.take_diagnostics() {
                    eprintln!("Plugin: {message}");
                }
                Some(plugins)
            } else {
                None
            };
            let listener = engine.start().await?;
            println!(
                "Ferrite proxy listening on {}. Interception disabled. Ctrl-C to stop.",
                listener.address
            );
            let signal = tokio::signal::ctrl_c();
            tokio::pin!(signal);
            let mut diagnostics = tokio::time::interval(std::time::Duration::from_millis(500));
            loop {
                tokio::select! {
                    result = &mut signal => { result?; break; }
                    _ = diagnostics.tick(), if plugins.is_some() => {
                        for message in plugins.as_ref().unwrap().take_diagnostics() {
                            eprintln!("Plugin: {message}");
                        }
                    }
                }
            }
            listener.stop().await;
            Ok::<_, anyhow::Error>(())
        })?;
    } else {
        #[cfg(feature = "gui")]
        {
            let plugins = ferrite::plugins::Manager::open(
                ferrite::preferences::config_dir()?.join("plugins.json"),
                std::env::current_exe()?,
            );
            engine.set_plugins(plugins.clone());
            runtime.spawn(async move { plugins.restore().await });
            let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/ferrite.png"))
                .context("Decode application icon")?;
            let options = eframe::NativeOptions {
                viewport: eframe::egui::ViewportBuilder::default()
                    .with_inner_size([1320.0, 880.0])
                    .with_min_inner_size([950.0, 650.0])
                    .with_icon(icon),
                ..Default::default()
            };
            eframe::run_native(
                "Ferrite Workbench",
                options,
                Box::new(move |cc| {
                    Ok(Box::new(ferrite::app::Workbench::new(
                        cc,
                        engine,
                        runtime,
                        args.project,
                        preferences,
                    )))
                }),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        #[cfg(not(feature = "gui"))]
        anyhow::bail!("Built without GUI support. Use --headless.");
    }
    Ok(())
}
