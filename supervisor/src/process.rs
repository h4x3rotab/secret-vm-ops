use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Duration, sleep};
use tracing::{error, info};

#[derive(Debug, Clone)]
pub enum ProcessEvent {
    Started(String),
    Exited(String),
    Crashed(String),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ProgramConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub restart: RestartPolicy,
    #[serde(default)]
    pub dir: Option<String>,
}

#[derive(Debug, Serialize, Default, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    Always,
    OnFailure,
    Never,
}

pub struct ProcessManager {
    programs: Vec<ProgramConfig>,
    event_tx: mpsc::Sender<ProcessEvent>,
}

impl ProcessManager {
    pub fn new(programs: Vec<ProgramConfig>, event_tx: mpsc::Sender<ProcessEvent>) -> Self {
        Self { programs, event_tx }
    }

    pub async fn run(self, shutdown_rx: broadcast::Receiver<()>) {
        let mut join_set = JoinSet::new();

        for prog in self.programs {
            let rx = shutdown_rx.resubscribe();
            let tx = self.event_tx.clone();
            join_set.spawn(async move {
                supervisor_loop(prog, rx, tx).await;
            });
        }

        while (join_set.join_next().await).is_some() {}
        info!("All child processes have stopped.");
    }
}

async fn supervisor_loop(
    config: ProgramConfig,
    mut shutdown_rx: broadcast::Receiver<()>,
    event_tx: mpsc::Sender<ProcessEvent>,
) {
    loop {
        if shutdown_rx.try_recv().is_ok() {
            break;
        }

        info!("Spawning program: '{}'", config.name);

        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args)
            .envs(&config.env)
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = &config.dir {
            cmd.current_dir(dir);
        }

        let _ = event_tx
            .send(ProcessEvent::Started(config.name.clone()))
            .await;

        match cmd.spawn() {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(stdout).lines();
                        while let Ok(Some(line)) = reader.next_line().await {
                            info!("{}", line);
                        }
                    });
                }

                if let Some(stderr) = child.stderr.take() {
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(stderr).lines();
                        while let Ok(Some(line)) = reader.next_line().await {
                            info!("{}", line);
                        }
                    });
                }

                tokio::select! {
                    status = child.wait() => {
                        match status {
                            Ok(s) => {
                                if s.success() {
                                    let _ = event_tx.send(ProcessEvent::Exited(config.name.clone())).await;
                                } else {
                                    let _ = event_tx.send(ProcessEvent::Crashed(config.name.clone())).await;
                                }

                                info!("Program '{}' exited with status: {}", config.name, s);
                                match config.restart {
                                    RestartPolicy::Never => break,
                                    RestartPolicy::OnFailure if s.success() => break,
                                    _ => {
                                        info!("Restarting '{}' in 1 second...", config.name);
                                        sleep(Duration::from_secs(1)).await;
                                    }
                                }
                            }
                            Err(e) => {
                                error!("Failed to wait on program '{}': {}", config.name, e);
                                let _ = event_tx.send(ProcessEvent::Crashed(config.name.clone())).await;
                                sleep(Duration::from_secs(1)).await;
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => {
                        info!("Shutdown signal received. Stopping '{}'...", config.name);
                        let _ = child.start_kill();
                        let _ = child.wait().await;
                        break;
                    }
                }
            }
            Err(e) => {
                error!("Failed to spawn '{}': {}", config.name, e);
                let _ = event_tx
                    .send(ProcessEvent::Crashed(config.name.clone()))
                    .await;

                match config.restart {
                    RestartPolicy::Never => break,
                    _ => sleep(Duration::from_secs(5)).await,
                }
            }
        }
    }
}
