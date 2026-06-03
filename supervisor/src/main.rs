use clap::Parser;
use std::fs;
use svm_core::{
    config::AppConfig,
    state::{StatusPublisher, VmStatus},
};
use tokio::signal;
use tokio::sync::broadcast;
use tracing::{error, info};

mod bootstrap;
mod process;
use process::ProcessEvent;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    #[arg(short, long)]
    config: String,
}

fn init_tracing() {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .without_time()
        .with_target(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("Failed to set tracing subscriber");
}

fn load_config(path: &str) -> anyhow::Result<AppConfig> {
    let config_content = fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("Failed to read config file at {}: {}", path, e))?;

    let app_config: AppConfig = serde_json::from_str(&config_content)
        .map_err(|e| anyhow::anyhow!("Failed to parse config JSON: {}", e))?;

    Ok(app_config)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    info!("Starting Secret VM Supervisor...");

    let args = Args::parse();

    let app_config = match load_config(&args.config) {
        Ok(cfg) => cfg,
        Err(e) => {
            error!("Configuration error: {}", e);
            std::process::exit(1);
        }
    };

    info!("Configuration loaded successfully from {}", args.config);

    let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(32);

    let env = match bootstrap::build_environment(&app_config, event_tx) {
        Ok(env) => env,
        Err(e) => {
            error!("Failed to bootstrap environment: {}", e);
            std::process::exit(1);
        }
    };

    let manager_handle = tokio::spawn(env.process_manager.run(shutdown_rx));
    let status_pub_events = env.status_publisher.clone();

    info!("System ready. Waiting for signal...");

    loop {
        tokio::select! {
            Some(event) = event_rx.recv() => {
                match event {
                    ProcessEvent::Crashed(name) if name == "Docker Compose" => {
                        error!("Workload Orchestrator (Docker Compose) crashed!");
                        let _ = status_pub_events.publish(VmStatus::Crashed);

                        info!("Initiating teardown due to workload crash...");
                        let _ = shutdown_tx.send(());
                        break;
                    }
                    ProcessEvent::Exited(name) if name == "Docker Compose" => {
                        info!("Workload Orchestrator exited cleanly.");
                        let _ = status_pub_events.publish(VmStatus::Exited);

                        let _ = shutdown_tx.send(());
                        break;
                    }
                    _ => {
                        tracing::debug!("Received process event: {:?}", event);
                    }
                }
            }

            _ = signal::ctrl_c() => {
                info!("Shutdown signal received. Initiating teardown...");
                let _ = shutdown_tx.send(());
                break;
            }
        }
    }

    if let Err(e) = manager_handle.await {
        error!("Process manager task failure: {}", e);
    }

    info!("Supervisor shutdown complete.");
    Ok(())
}
