use thiserror::Error;

#[derive(Error, Debug)]
pub enum InfraError {
    #[error("Command execution failed: {0}")]
    CommandFailed(String),
    #[error("IO Error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Storage format error: {0}")]
    Storage(String),
}

#[derive(Error, Debug)]
pub enum StateError {
    #[error("Failed to read state: {0}")]
    Read(String),
    #[error("Failed to write state: {0}")]
    Write(String),
}

#[derive(Error, Debug)]
pub enum HardwareError {
    #[error("Hardware is unsupported or missing: {0}")]
    Unsupported(String),

    #[error("Failed to enable hardware feature: {0}")]
    EnableFailed(String),

    #[error("Failed to disable hardware feature: {0}")]
    DisableFailed(String),

    #[error("Failed to check hardware state: {0}")]
    StateCheckFailed(String),
}
