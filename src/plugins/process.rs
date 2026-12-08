use super::protocol::{Call, Command, Input, Manifest, Reply, read_frame, write_frame};
use anyhow::{Context, Result, bail};
use std::{
    path::Path,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    process::{ChildStdin, ChildStdout, Command as Process},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};

const STARTUP: Duration = Duration::from_secs(3);
pub(super) const MENU_WAIT: Duration = Duration::from_secs(1);
pub(super) const OBSERVE_WAIT: Duration = Duration::from_millis(250);

struct Job {
    call: Call,
    data: Arc<Input>,
    expires: Instant,
    reply: Option<oneshot::Sender<Reply>>,
}

#[derive(Clone)]
pub(super) struct Client {
    tx: mpsc::Sender<Job>,
    running: Arc<AtomicBool>,
}

impl Client {
    pub fn running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn observe(&self, call: Call, data: Arc<Input>) {
        if self.running() {
            let _ = self.tx.try_send(Job {
                call,
                data,
                expires: Instant::now() + OBSERVE_WAIT,
                reply: None,
            });
        }
    }

    pub async fn invoke(&self, call: Call, data: Arc<Input>, expires: Instant) -> Option<Reply> {
        if !self.running() {
            return None;
        }
        let (send, receive) = oneshot::channel();
        self.tx
            .try_send(Job {
                call,
                data,
                expires,
                reply: Some(send),
            })
            .ok()?;
        let reply = timeout_at(expires, receive).await.ok()?.ok()?;
        self.running().then_some(reply)
    }
}

pub(super) struct Worker {
    pub client: Client,
    task: JoinHandle<()>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.client.running.store(false, Ordering::Release);
        self.task.abort();
    }
}

struct Pipe {
    input: ChildStdin,
    output: ChildStdout,
}

impl Pipe {
    async fn call(&mut self, command: &Command) -> Result<Reply> {
        write_frame(&mut self.input, command).await?;
        read_frame(&mut self.output)
            .await?
            .context("Plugin worker closed its connection")
    }
}

pub async fn launch(
    executable: &Path,
    source: String,
    report: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<(Manifest, Worker)> {
    let mut program = Process::new(executable);
    program
        .arg("--plugin-worker")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    program.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = program.spawn().context("Start Ferrite plugin worker")?;
    let mut pipe = Pipe {
        input: child.stdin.take().context("Missing plugin input pipe")?,
        output: child.stdout.take().context("Missing plugin output pipe")?,
    };
    let manifest = match timeout(STARTUP, pipe.call(&Command::Load(source)))
        .await
        .context("Plugin initialization timed out")??
    {
        Reply::Loaded(manifest) => manifest,
        Reply::Fatal(reason) => bail!("{reason}"),
        _ => bail!("Invalid plugin startup reply"),
    };

    let (tx, mut rx) = mpsc::channel::<Job>(4);
    let running = Arc::new(AtomicBool::new(true));
    let active = running.clone();
    let task = tokio::spawn(async move {
        let failure = loop {
            let job = tokio::select! {
                job = rx.recv() => match job {
                    Some(job) => job,
                    None => break None,
                },
                _ = child.wait() => break Some("Plugin worker exited".into()),
            };
            if Instant::now() >= job.expires || job.reply.as_ref().is_some_and(|tx| tx.is_closed())
            {
                continue;
            }
            // The caller has a shorter deadline for before hooks. A slow or wedged
            // worker still gets reaped, even after the caller has abandoned its reply.
            let watchdog = match job.call {
                Call::Hook(_) => Duration::from_millis(250),
                Call::Menu(_) => MENU_WAIT,
            };
            let request = Command::Invoke(job.call, Arc::unwrap_or_clone(job.data));
            let reply = match timeout(watchdog, pipe.call(&request)).await {
                Ok(Ok(Reply::Fatal(reason))) => break Some(reason),
                Ok(Ok(Reply::Loaded(_))) => break Some("Unexpected plugin worker reply".into()),
                Ok(Ok(reply)) => reply,
                Ok(Err(_)) => break Some("Plugin worker connection failed".into()),
                Err(_) => break Some("Plugin execution timed out".into()),
            };
            if let Reply::Error(reason) = &reply {
                report(reason.clone());
            }
            if let Some(sender) = job.reply {
                let _ = sender.send(reply);
            }
        };
        active.store(false, Ordering::Release);
        if let Some(reason) = failure {
            report(reason);
        }
        let _ = child.kill().await;
    });
    Ok((
        manifest,
        Worker {
            client: Client { tx, running },
            task,
        },
    ))
}
