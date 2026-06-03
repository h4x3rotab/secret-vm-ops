use std::path::PathBuf;
use svm_core::config::PlatformConfig;
use svm_core::error::InfraError;
use svm_core::platform::{PlatformDetector, TeePlatform};

pub struct LinuxPlatformDetector {
    tdx_path: PathBuf,
    sev_path: PathBuf,
}

impl LinuxPlatformDetector {
    pub fn new(config: &PlatformConfig) -> Self {
        Self {
            tdx_path: config.tdx_device_path.to_path_buf(),
            sev_path: config.sev_device_path.to_path_buf(),
        }
    }
}

impl PlatformDetector for LinuxPlatformDetector {
    fn detect(&self) -> Result<Box<dyn TeePlatform>, InfraError> {
        if self.tdx_path.exists() {
            return Ok(Box::new(IntelTdxPlatform {}));
        }

        if self.sev_path.exists() {
            return Ok(Box::new(AmdSevPlatform {}));
        }

        Ok(Box::new(MockPlatform))
    }
}

pub struct IntelTdxPlatform {}

impl TeePlatform for IntelTdxPlatform {
    fn name(&self) -> &'static str {
        "Intel TDX"
    }

    fn get_attestation_report(&self, _nonce: &[u8]) -> Result<Vec<u8>, InfraError> {
        Ok(vec![])
    }

    fn initialize(&self) -> Result<(), InfraError> {
        Ok(())
    }
}

pub struct AmdSevPlatform {}

impl TeePlatform for AmdSevPlatform {
    fn name(&self) -> &'static str {
        "AMD SEV-SNP"
    }

    fn get_attestation_report(&self, _nonce: &[u8]) -> Result<Vec<u8>, InfraError> {
        Ok(vec![])
    }

    fn initialize(&self) -> Result<(), InfraError> {
        Ok(())
    }
}

pub struct MockPlatform;
impl TeePlatform for MockPlatform {
    fn name(&self) -> &'static str {
        "Unknown/Mock"
    }
    fn get_attestation_report(&self, _nonce: &[u8]) -> Result<Vec<u8>, InfraError> {
        Ok(vec![])
    }

    fn initialize(&self) -> Result<(), InfraError> {
        Ok(())
    }
}
