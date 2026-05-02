use super::SetupTask;
use std::path::Path;
use svm_common::{SvmResult, run_cmd_inherit};
use tracing::info;

pub struct LegacyStartSetup;

impl SetupTask for LegacyStartSetup {
    fn name(&self) -> &str {
        "Legacy VM Start Script"
    }

    fn is_met(&self) -> SvmResult<bool> {
        Ok(Path::new("/var/run/svm_legacy_start.done").exists())
    }

    fn run(&self) -> SvmResult<()> {
        info!("Executing /usr/bin/secret-vm-start.sh...");

        run_cmd_inherit("bash", &["/usr/bin/secret-vm-start.sh"])?;

        std::fs::write("/var/run/svm_legacy_start.done", b"")?;
        Ok(())
    }
}
