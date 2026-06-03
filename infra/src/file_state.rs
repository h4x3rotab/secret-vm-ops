use std::fs;
use std::path::{Path, PathBuf};
use svm_core::error::StateError;
use svm_core::state::TaskStateStore;

pub struct FileStateStore {
    base_dir: PathBuf,
}

impl FileStateStore {
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    fn get_path(&self, task_name: &str) -> PathBuf {
        self.base_dir.join(format!("svm_{}.done", task_name))
    }
}

impl TaskStateStore for FileStateStore {
    fn is_completed(&self, task_name: &str) -> Result<bool, StateError> {
        Ok(self.get_path(task_name).exists())
    }

    fn mark_completed(&self, task_name: &str) -> Result<(), StateError> {
        let path = self.get_path(task_name);

        fs::write(&path, b"").map_err(|e| {
            StateError::Write(format!("Failed to write state marker at {:?}: {}", path, e))
        })
    }
}
