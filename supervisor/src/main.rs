use clap::Parser;
use std::collections::HashMap;
use std::path::Path;
use svm_common::{Platform, constants, state::VmStatus};
//use svm_kms::{KmsProvider, create_kms_client};
use svm_setup::{
    SetupRunner,
    legacy::LegacyStartSetup,
    //cert::{CertSetup, ChallengeType},
    //docker::DockerSetup,
    //fs::FsSetup,
    //gpu::GpuSetup,
    //network::NetworkSetup,
    //tdx::IntelTdxSetup,
    legacy_network::LegacyNetworkSetup,
};
use tokio::signal;
use tokio::sync::broadcast;
use tracing::{error, info};
use which::which;

mod config;
mod process;
use config::SvmConfig;
use process::{ProgramConfig, RestartPolicy};

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    #[arg(short, long, default_value = constants::DEFAULT_CONFIG_PATH)]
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

/*
fn parse_kms_provider(provider: &str) -> anyhow::Result<KmsProvider> {
    match provider.to_lowercase().as_str() {
        "none" => Ok(KmsProvider::None),
        "google" => Ok(KmsProvider::Google),
        "secretnetwork" => Ok(KmsProvider::SecretNetwork),
        "dstack" => Ok(KmsProvider::Dstack),
        "gramine" => Ok(KmsProvider::Gramine),
        _ => Err(anyhow::anyhow!("Unknown kms_provider: {}", provider)),
    }
}
*/

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    VmStatus::Initializing.publish();

    let args = Args::parse();

    info!("Starting Secret VM Supervisor...");

    //let svm_config = SvmConfig::load_from_path(&args.config)
    //   .map_err(|e| anyhow::anyhow!("Config error: {}", e))?;

    let mut setup_runner = SetupRunner::new();

    // --- Network ---
    setup_runner.add_task(Box::new(LegacyNetworkSetup));
    // setup_runner.add_task(Box::new(NetworkSetup {
    //     ip_addr: svm_config.ip_addr.clone(),
    //     gateway: svm_config.gateway.clone(),
    //     dns_servers: vec![
    //         constants::DEFAULT_DNS_PRIMARY.to_string(),
    //         constants::DEFAULT_DNS_SECONDARY.to_string(),
    //     ],
    // }));

    // --- Platform Specifics ---
    let platform = Platform::detect();
    info!("Detected Platform: {:?}", platform);

    setup_runner.add_task(Box::new(LegacyStartSetup));

    // match platform {
    //     Platform::Tdx => {
    //         setup_runner.add_task(Box::new(IntelTdxSetup {
    //             tdx_attest_port: constants::TDX_ATTEST_PORT,
    //         }));
    //     }
    //     Platform::Sev => {
    //         info!("AMD SEV detected (Setup logic pending implementation)");
    //     }
    //     Platform::Unknown => {
    //         info!("No specific TEE platform detected.");
    //     }
    // }

    // --- GPU ---
    // if which(constants::NVIDIA_SMI_CMD).is_ok() {
    //     setup_runner.add_task(Box::new(GpuSetup));
    // }

    // --- Filesystem ---
    // let kms_provider = parse_kms_provider(&svm_config.kms_provider)?;
    // let kms_client = create_kms_client(kms_provider, None);

    // setup_runner.add_task(Box::new(FsSetup {
    //     kms_client: kms_client.clone(),
    //     device_path: svm_config.fs_device_path.clone(),
    //     mount_point: constants::FS_MOUNT_POINT.to_string(),
    // }));

    // --- Docker ---
    // let docker_compose_path = Path::new(&args.config)
    //     .parent()
    //     .unwrap_or(Path::new("/"))
    //     .join("docker-compose.yaml")
    //     .to_string_lossy()
    //     .into_owned();

    // setup_runner.add_task(Box::new(DockerSetup {
    //     kms_client: kms_client.clone(),
    //     docker_workdir: constants::DOCKER_WORKDIR.to_string(),
    //     mount_point: constants::FS_MOUNT_POINT.to_string(),
    //     docker_compose_path,
    // }));

    // --- Certificate ---
    // setup_runner.add_task(Box::new(CertSetup {
    //     domain: svm_config.domain_name,
    //     dest_dir: Path::new(constants::CERT_DIR).to_path_buf(),
    //     zerossl_api_key: svm_config.zerossl_api_key,
    //     powerdns_api_key: svm_config.powerdns_api_key,
    //     powerdns_credentials: svm_config.powerdns_credentials,
    //     prefix: "secret_vm".to_string(),
    //     challenge_type: ChallengeType::Http,
    // }));

    // --- Setup Execution ---
    if let Err(e) = setup_runner.run_all() {
        VmStatus::InitFailed.publish();
        error!("System setup failed: {}", e);
        return Err(e.into());
    }

    // --- Process Supervision ---
    info!("Setup complete. Starting child processes...");

    let programs = vec![ProgramConfig {
        name: "Docker Compose".to_string(),
        command: constants::DOCKER_CMD.to_string(),
        args: vec!["compose".to_string(), "up".to_string()],
        env: HashMap::new(),
        restart: RestartPolicy::Never,
        dir: Some(constants::DOCKER_WORKDIR.to_string()),
    }];

    let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let process_manager = process::ProcessManager::new(programs);
    let manager_handle = tokio::spawn(process_manager.run(shutdown_rx));

    info!("System ready. Waiting for signal...");

    match signal::ctrl_c().await {
        Ok(()) => {
            info!("Shutdown signal received. Initiating teardown...");
            let _ = shutdown_tx.send(());
        }
        Err(err) => error!("Unable to listen for shutdown signal: {}", err),
    }

    if let Err(e) = manager_handle.await {
        error!("Process manager task failure: {}", e);
    }

    info!("Supervisor shutdown complete.");
    Ok(())
}
