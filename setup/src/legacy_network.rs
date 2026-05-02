use super::SetupTask;
use std::path::Path;
use svm_common::{SvmResult, run_cmd_inherit};
use tracing::info;

pub struct LegacyNetworkSetup;

impl SetupTask for LegacyNetworkSetup {
    fn name(&self) -> &str {
        "Legacy Network Setup Script"
    }

    fn run(&self) -> SvmResult<()> {
        info!("Executing /usr/bin/secret-vm-network-setup.sh...");

        run_cmd_inherit("bash", &["/usr/bin/secret-vm-network-setup.sh"])?;

        Ok(())
    }
}
