use crate::error::SetupResult;
use tracing::{error, info};

pub mod error;
// pub mod cert;
// pub mod docker;
// pub mod fs;
pub mod gpu;
// pub mod network;
// pub mod tdx;
pub mod legacy;
pub mod legacy_network;

pub trait SetupTask {
    fn name(&self) -> &str;

    /// Checks if the desired state is already achieved
    fn is_met(&self) -> SetupResult<bool> {
        Ok(false)
    }

    /// Applies the state change
    fn run(&self) -> SetupResult<()>;

    /// Optional: reverses the state change on failure
    fn rollback(&self) -> SetupResult<()> {
        Ok(())
    }
}

pub struct SetupRunner {
    tasks: Vec<Box<dyn SetupTask>>,
}

impl SetupRunner {
    pub fn new() -> Self {
        Self { tasks: Vec::new() }
    }

    pub fn add_task(&mut self, task: Box<dyn SetupTask>) {
        self.tasks.push(task);
    }

    pub fn run_all(&self) -> SetupResult<()> {
        info!("Starting system setup...");
        let mut completed_tasks = Vec::new();

        for task in &self.tasks {
            info!("Checking task: {}", task.name());

            match task.is_met() {
                Ok(true) => {
                    info!("[SKIPPED] {} (Already configured)", task.name());
                    completed_tasks.push(task);
                    continue;
                }
                Ok(false) => {
                    info!("Running task: {}", task.name());
                    if let Err(e) = task.run() {
                        error!("Task '{}' failed: {}", task.name(), e);
                        for completed_task in completed_tasks.iter().rev() {
                            if let Err(rollback_err) = completed_task.rollback() {
                                error!(
                                    "Rollback failed for task {}: {}",
                                    completed_task.name(),
                                    rollback_err
                                );
                            }
                        }
                        return Err(e);
                    }
                    completed_tasks.push(task);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Default for SetupRunner {
    fn default() -> Self {
        Self::new()
    }
}
