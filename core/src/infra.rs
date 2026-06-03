use crate::error::InfraError;

pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> Result<(), InfraError>;

    fn run_with_output(&self, program: &str, args: &[&str]) -> Result<Vec<u8>, InfraError>;

    fn run_with_input(&self, program: &str, args: &[&str], input: &[u8]) -> Result<(), InfraError>;
}
