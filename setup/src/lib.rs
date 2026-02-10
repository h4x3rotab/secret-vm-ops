use svm_common::SvmResult;
use tracing::info;

pub mod cert;
pub mod docker;
pub mod fs;
pub mod gpu;
pub mod network;
pub mod tdx;

pub trait SetupTask {
    fn run(&self) -> SvmResult<()>;
    fn name(&self) -> &str;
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

    pub fn run_all(&self) -> SvmResult<()> {
        info!("Starting system setup...");
        for task in &self.tasks {
            info!("Running task: {}", task.name());
            task.run()?;
            info!("Task \"{}\" completed successfully.", task.name());
        }
        Ok(())
    }
}

impl Default for SetupRunner {
    fn default() -> Self {
        Self::new()
    }
}
