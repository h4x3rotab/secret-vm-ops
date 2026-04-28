use super::SetupTask;
use svm_common::{SvmResult, run_cmd};
use tracing::info;

pub struct GpuSetup;

impl SetupTask for GpuSetup {
    fn name(&self) -> &str {
        "GPU Configuration"
    }

    fn run(&self) -> SvmResult<()> {
        info!("Starting GPU configuration...");

        run_cmd("nvidia-smi", &["conf-compute", "-srs", "1"])?;
        run_cmd(
            "nvidia-ctk",
            &[
                "config",
                "--set",
                "nvidia-container-cli.no-cgroups",
                "--in-place",
            ],
        )?;
        Ok(())
    }
}
