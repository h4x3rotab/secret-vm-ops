use super::SetupTask;
use crate::error::SetupResult;
use std::sync::Arc;
use svm_core::gpu::ConfidentialGpu;
use tracing::info;

pub struct GpuSetup {
    gpu_proivder: Arc<dyn ConfidentialGpu>,
}

impl GpuSetup {
    pub fn new(gpu_proivder: Arc<dyn ConfidentialGpu>) -> Self {
        GpuSetup { gpu_proivder }
    }
}

impl SetupTask for GpuSetup {
    fn name(&self) -> &str {
        "GPU Configuration"
    }

    fn is_met(&self) -> SetupResult<bool> {
        Ok(self.gpu_proivder.is_ready()?)
    }

    fn run(&self) -> SetupResult<()> {
        info!("Starting GPU configuration...");
        Ok(self.gpu_proivder.enable()?)
    }

    fn rollback(&self) -> SetupResult<()> {
        info!("Rolling back GPU Configuration...");
        Ok(self.gpu_proivder.disable()?)
    }
}
