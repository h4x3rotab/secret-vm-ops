use std::sync::Arc;
use svm_core::error::InfraError;
use svm_core::infra::CommandRunner;
use svm_core::orchestration::ContainerOrchestrator;

pub struct DockerOrchestrator {
    runner: Arc<dyn CommandRunner>,
}

impl DockerOrchestrator {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }
}

impl ContainerOrchestrator for DockerOrchestrator {
    fn check_health(&self) -> Result<bool, InfraError> {
        let output = self.runner.run_with_output("docker", &["ps", "-q"])?;

        let stdout_str = String::from_utf8_lossy(&output);

        Ok(!stdout_str.trim().is_empty())
    }
}
