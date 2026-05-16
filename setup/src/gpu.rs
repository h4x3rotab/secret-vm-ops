use super::SetupTask;
use std::fs;
use svm_common::{SvmResult, constants, run_cmd, run_cmd_output};
use tracing::{debug, info};

pub struct GpuSetup;

impl SetupTask for GpuSetup {
    fn name(&self) -> &str {
        "GPU Configuration"
    }

    fn is_met(&self) -> SvmResult<bool> {
        let mut ctk_ready = false;
        let mut gpu_ready = false;

        if let Ok(config) = fs::read_to_string(constants::NVIDIA_CTK_CONFIG) {
            let clean_config = config.replace(" ", "").replace("\"", "").to_lowercase();
            if clean_config.contains("no-cgroups=true") {
                ctk_ready = true;
            }
        }

        if let Ok(output) = run_cmd_output(constants::NVIDIA_SMI_CMD, &["conf-compute", "-grs"]) {
            let stdout = String::from_utf8_lossy(&output);
            if stdout.contains("1") {
                gpu_ready = true;
            }
        } else {
            debug!("Failed to query nvidia-smi ready state. Assuming GPU is not ready.");
        }

        Ok(ctk_ready && gpu_ready)
    }

    fn run(&self) -> SvmResult<()> {
        info!("Starting GPU configuration...");

        run_cmd(constants::NVIDIA_SMI_CMD, &["conf-compute", "-srs", "1"])?;
        run_cmd(
            constants::NVIDIA_CTK_CMD,
            &[
                "config",
                "--set",
                "nvidia-container-cli.no-cgroups=true",
                "--in-place",
            ],
        )?;

        Ok(())
    }

    fn rollback(&self) -> SvmResult<()> {
        info!("Rolling back GPU Configuration...");

        let _ = run_cmd(constants::NVIDIA_SMI_CMD, &["conf-compute", "-srs", "0"]);
        let _ = run_cmd(
            constants::NVIDIA_CTK_CMD,
            &[
                "config",
                "--set",
                "nvidia-container-cli.no-cgroups=false",
                "--in-place",
            ],
        );

        Ok(())
    }
}
