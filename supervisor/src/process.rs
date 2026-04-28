use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tokio::time::{Duration, sleep};
use tracing::{error, info};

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
}

impl ProcessManager {
    pub fn new(programs: Vec<ProgramConfig>) -> Self {
        Self { programs }
    }

    pub async fn run(self, shutdown_rx: broadcast::Receiver<()>) {
        let mut join_set = JoinSet::new();

        for prog in self.programs {
            let rx = shutdown_rx.resubscribe();
            join_set.spawn(async move {
                supervisor_loop(prog, rx).await;
            });
        }

        while (join_set.join_next().await).is_some() {}
        info!("All child processes have stopped.");
    }
}

async fn supervisor_loop(config: ProgramConfig, mut shutdown_rx: broadcast::Receiver<()>) {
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

        match cmd.spawn() {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    let prog_name = config.name.clone();
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(stdout).lines();
                        while let Ok(Some(line)) = reader.next_line().await {
                            tracing::info!(service = %prog_name, "{}", line);
                        }
                    });
                }

                if let Some(stderr) = child.stderr.take() {
                    let prog_name = config.name.clone();
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(stderr).lines();
                        while let Ok(Some(line)) = reader.next_line().await {
                            tracing::warn!(service = %prog_name, "{}", line);
                        }
                    });
                }
                tokio::select! {
                    status = child.wait() => {
                        match status {
                            Ok(s) => {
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
                match config.restart {
                    RestartPolicy::Never => break,
                    _ => sleep(Duration::from_secs(5)).await,
                }
            }
        }
    }
}
