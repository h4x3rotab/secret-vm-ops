use crate::error::InfraError;

pub trait TeePlatform {
    fn name(&self) -> &'static str;

    fn get_attestation_report(&self, nonce: &[u8]) -> Result<Vec<u8>, InfraError>;

    fn initialize(&self) -> Result<(), InfraError>;
}

pub trait PlatformDetector {
    fn detect(&self) -> Result<Box<dyn TeePlatform>, InfraError>;
}
