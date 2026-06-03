use svm_core::error::{HardwareError, InfraError, StateError};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum SetupError {
    #[error("Infrastructure failure: {0}")]
    Infra(#[from] InfraError),
    #[error("State management failure: {0}")]
    State(#[from] StateError),
    #[error("Hardware configuration failure: {0}")]
    Hardware(#[from] HardwareError),
    #[error("Task specific error: {0}")]
    Task(String),
}

pub type SetupResult<T> = Result<T, SetupError>;
