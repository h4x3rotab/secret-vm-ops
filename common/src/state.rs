use std::fs;
use tracing::error;

#[derive(Debug, Clone, Copy)]
pub enum VmStatus {
    Initializing, // Setup runner is active
    InitFailed,   // A setup task failed
    Preparing,    // Docker compose is pulling/starting
    Running,      // Docker compose is fully up
    Crashed,      // Docker compose exited with non-zero
    Exited,       // Docker compose exited cleanly
}

impl VmStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            VmStatus::Initializing => "initializing",
            VmStatus::InitFailed => "init_failed",
            VmStatus::Preparing => "preparing",
            VmStatus::Running => "running",
            VmStatus::Crashed => "crashed",
            VmStatus::Exited => "exited",
        }
    }

    pub fn publish(&self) {
        if let Err(e) = fs::write("/var/run/svm_status", self.as_str()) {
            error!("Failed to write VM status: {}", e);
        }
    }
}
