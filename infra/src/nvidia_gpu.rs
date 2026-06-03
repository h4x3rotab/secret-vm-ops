use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use svm_core::error::HardwareError;
use svm_core::{gpu::ConfidentialGpu, infra::CommandRunner};

const NVIDIA_SMI_CMD: &str = "nvidia-smi";
const NVIDIA_CTK_CMD: &str = "nvidia-ctk";

pub struct NvidiaConfidentialGpu {
    runner: Arc<dyn CommandRunner>,
    ctk_config_path: PathBuf,
}

impl NvidiaConfidentialGpu {
    pub fn new(runner: Arc<dyn CommandRunner>, config_path: impl AsRef<Path>) -> Self {
        Self {
            runner,
            ctk_config_path: config_path.as_ref().to_path_buf(),
        }
    }
}

impl ConfidentialGpu for NvidiaConfidentialGpu {
    fn enable(&self) -> Result<(), HardwareError> {
        self.runner
            .run(NVIDIA_SMI_CMD, &["conf-compute", "-srs", "1"])
            .map_err(|e| {
                HardwareError::EnableFailed(format!("{} failed: {}", NVIDIA_SMI_CMD, e))
            })?;
        self.runner
            .run(
                NVIDIA_CTK_CMD,
                &[
                    "config",
                    "--set",
                    "nvidia-container-cli.no-cgroups=true",
                    "--in-place",
                ],
            )
            .map_err(|e| {
                HardwareError::EnableFailed(format!("{} failed: {}", NVIDIA_CTK_CMD, e))
            })?;

        Ok(())
    }

    fn disable(&self) -> Result<(), HardwareError> {
        self.runner
            .run(NVIDIA_SMI_CMD, &["conf-compute", "-srs", "0"])
            .map_err(|e| {
                HardwareError::DisableFailed(format!("{} failed: {}", NVIDIA_SMI_CMD, e))
            })?;
        self.runner
            .run(
                NVIDIA_CTK_CMD,
                &[
                    "config",
                    "--set",
                    "nvidia-container-cli.no-cgroups=false",
                    "--in-place",
                ],
            )
            .map_err(|e| {
                HardwareError::DisableFailed(format!("{} failed: {}", NVIDIA_CTK_CMD, e))
            })?;

        Ok(())
    }

    fn is_ready(&self) -> Result<bool, HardwareError> {
        let mut ctk_ready = false;
        let mut gpu_ready = false;

        let config = fs::read_to_string(&self.ctk_config_path).map_err(|e| {
            HardwareError::StateCheckFailed(format!("Could not read CTK config: {}", e))
        })?;
        let clean_config = config.replace(" ", "").replace("\"", "").to_lowercase();
        if clean_config.contains("no-cgroups=true") {
            ctk_ready = true;
        }

        let output = self
            .runner
            .run_with_output(NVIDIA_SMI_CMD, &["conf-compute", "-grs"])
            .map_err(|e| {
                HardwareError::StateCheckFailed(format!("{} failed: {}", NVIDIA_SMI_CMD, e))
            })?;
        let stdout = String::from_utf8_lossy(&output);
        if stdout.contains("1") {
            gpu_ready = true;
        }

        Ok(ctk_ready && gpu_ready)
    }
}
