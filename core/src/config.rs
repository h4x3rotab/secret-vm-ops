use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AppConfig {
    pub platform: PlatformConfig,
    pub orchestration: OrchestrationConfig,
    pub paths: SystemPaths,
    pub setup: SetupConfig,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct PlatformConfig {
    pub tdx_device_path: PathBuf,
    pub sev_device_path: PathBuf,
    pub nvidia_config_path: PathBuf,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct OrchestrationConfig {
    pub docker_command: String,
    pub docker_compose_workdir: PathBuf,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SystemPaths {
    pub state_store_dir: PathBuf,
    pub status_publisher_path: PathBuf,
    pub nvidia_runtime_config_path: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SetupConfig {
    pub network_script_path: PathBuf,
}
