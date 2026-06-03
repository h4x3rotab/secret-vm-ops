use std::fs;
use std::path::{Path, PathBuf};
use svm_core::error::StateError;
use svm_core::state::{StatusPublisher, VmStatus};

pub struct FileStatusPublisher {
    file_path: PathBuf,
}

impl FileStatusPublisher {
    pub fn new(file_path: impl AsRef<Path>) -> Self {
        Self {
            file_path: file_path.as_ref().to_path_buf(),
        }
    }
}

impl StatusPublisher for FileStatusPublisher {
    fn publish(&self, status: VmStatus) -> Result<(), StateError> {
        fs::write(&self.file_path, status.as_str()).map_err(|e| {
            StateError::Write(format!(
                "Failed to write status to {:?}: {}",
                self.file_path, e
            ))
        })
    }
}
