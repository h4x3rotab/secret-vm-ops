use super::SetupTask;
use crate::error::SetupResult;
use std::sync::Arc;
use svm_core::infra::CommandRunner;
use svm_core::state::TaskStateStore;
use tracing::info;

const LEGACY_VM_STARTUP_STATE_NAME: &str = "legacy_vm_start";

pub struct LegacyStartSetup {
    state_store: Arc<dyn TaskStateStore>,
    runner: Arc<dyn CommandRunner>,
}

impl LegacyStartSetup {
    pub fn new(runner: Arc<dyn CommandRunner>, state_store: Arc<dyn TaskStateStore>) -> Self {
        Self {
            runner,
            state_store,
        }
    }
}

impl SetupTask for LegacyStartSetup {
    fn name(&self) -> &str {
        "Legacy VM Start Script"
    }

    fn is_met(&self) -> SetupResult<bool> {
        Ok(self
            .state_store
            .is_completed(LEGACY_VM_STARTUP_STATE_NAME)?)
    }

    fn run(&self) -> SetupResult<()> {
        info!("Executing SecretVM startup script...");

        self.runner.run("bash", &["/usr/bin/secret-vm-start.sh"])?;

        self.state_store
            .mark_completed(LEGACY_VM_STARTUP_STATE_NAME)?;

        Ok(())
    }
}
