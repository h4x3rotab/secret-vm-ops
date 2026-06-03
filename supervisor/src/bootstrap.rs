use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{error, info};
use which::which;

use svm_core::{
    config::AppConfig,
    orchestration::ContainerOrchestrator,
    platform::PlatformDetector,
    state::{StatusPublisher, VmStatus},
};
use svm_infra::{
    docker::DockerOrchestrator, file_state::FileStateStore,
    file_status_publisher::FileStatusPublisher, linux_platform::LinuxPlatformDetector,
    linux_process::LinuxCommandRunner, nvidia_gpu::NvidiaConfidentialGpu,
};
use svm_setup::{
    SetupRunner, gpu::GpuSetup, legacy::LegacyStartSetup, legacy_network::LegacyNetworkSetup,
};

use crate::process::{self, ProcessEvent, ProgramConfig, RestartPolicy};

pub struct AppEnvironment {
    pub process_manager: process::ProcessManager,
    pub status_publisher: Arc<FileStatusPublisher>,
}

pub fn build_environment(
    app_config: &AppConfig,
    event_tx: mpsc::Sender<ProcessEvent>,
) -> anyhow::Result<AppEnvironment> {
    info!("Initializing system components...");

    let process_runner = Arc::new(LinuxCommandRunner);
    let state_store = Arc::new(FileStateStore::new(&app_config.paths.state_store_dir));
    let status_publisher = Arc::new(FileStatusPublisher::new(
        &app_config.paths.status_publisher_path,
    ));
    let platform_detector = Arc::new(LinuxPlatformDetector::new(&app_config.platform));

    let docker_orchestrator: Arc<dyn ContainerOrchestrator> =
        Arc::new(DockerOrchestrator::new(process_runner.clone()));

    let _ = status_publisher.publish(VmStatus::Initializing);

    let mut setup_runner = SetupRunner::new();

    setup_runner.add_task(Box::new(LegacyNetworkSetup::new(process_runner.clone())));

    let platform = platform_detector
        .detect()
        .expect("Failed to detect platform");
    info!("Detected Platform: {}", platform.name());

    setup_runner.add_task(Box::new(LegacyStartSetup::new(
        process_runner.clone(),
        state_store.clone(),
    )));

    if which("nvidia-smi").is_ok() {
        let config_path = app_config.paths.nvidia_runtime_config_path.clone();

        let nvidia_gpu = Arc::new(NvidiaConfidentialGpu::new(
            process_runner.clone(),
            config_path
                .expect("NVIDIA runtime config path is not set in the config")
                .to_string_lossy()
                .as_ref(),
        ));
        setup_runner.add_task(Box::new(GpuSetup::new(nvidia_gpu)));
    }

    if let Err(e) = setup_runner.run_all() {
        let _ = status_publisher.publish(VmStatus::InitFailed);
        error!("System setup failed: {}", e);
        return Err(e.into());
    }

    spawn_health_check(docker_orchestrator.clone(), status_publisher.clone());

    let programs = vec![ProgramConfig {
        name: String::from("Docker Compose"),
        command: app_config.orchestration.docker_command.clone(),
        args: vec!["compose".to_string(), "up".to_string()],
        env: HashMap::new(),
        restart: RestartPolicy::Never,
        dir: Some(
            app_config
                .orchestration
                .docker_compose_workdir
                .to_string_lossy()
                .to_string(),
        ),
    }];

    let process_manager = process::ProcessManager::new(programs, event_tx);

    info!("System components initialized successfully.");

    Ok(AppEnvironment {
        process_manager,
        status_publisher,
    })
}

fn spawn_health_check(
    orchestrator: Arc<dyn ContainerOrchestrator>,
    status_publisher: Arc<FileStatusPublisher>,
) {
    let _ = status_publisher.publish(VmStatus::Preparing);

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;

            match orchestrator.check_health() {
                Ok(true) => {
                    tracing::info!("Containers detected. System is RUNNING.");
                    let _ = status_publisher.publish(VmStatus::Running);
                    break;
                }
                Ok(false) => {
                    tracing::debug!("Containers not ready yet...");
                }
                Err(e) => {
                    tracing::error!("Health check failed: {}", e);
                }
            }
        }
    });
}
