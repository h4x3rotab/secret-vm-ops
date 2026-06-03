use crate::error::StateError;

#[derive(Debug, Clone, Copy, PartialEq)]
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
}

pub trait StatusPublisher {
    fn publish(&self, status: VmStatus) -> Result<(), StateError>;
}

pub trait TaskStateStore {
    fn mark_completed(&self, task_name: &str) -> Result<(), StateError>;
    fn is_completed(&self, task_name: &str) -> Result<bool, StateError>;
}
