use crate::error::InfraError;

pub trait ContainerOrchestrator: Sync + Send {
    fn check_health(&self) -> Result<bool, InfraError>;
}
