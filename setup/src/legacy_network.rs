use super::SetupTask;
use crate::error::SetupResult;
use std::sync::Arc;
use svm_core::infra::CommandRunner;
use tracing::info;

pub struct LegacyNetworkSetup {
    runner: Arc<dyn CommandRunner>,
}

impl LegacyNetworkSetup {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        LegacyNetworkSetup { runner }
    }
}

impl SetupTask for LegacyNetworkSetup {
    fn name(&self) -> &str {
        "Legacy Network Setup Script"
    }

    fn run(&self) -> SetupResult<()> {
        info!("Executing network setup script...");

        self.runner
            .run("bash", &["/usr/bin/secret-vm-network-setup.sh"])?;

        Ok(())
    }
}
