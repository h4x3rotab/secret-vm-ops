use svm_core::crypto::CryptoProvider;
use svm_core::error::InfraError;

pub struct OsCryptoProvider;

impl CryptoProvider for OsCryptoProvider {
    fn get_random_bytes(&self, len: usize) -> Result<Vec<u8>, InfraError> {
        let mut data = vec![0u8; len];
        getrandom::fill(&mut data)
            .map_err(|e| InfraError::CommandFailed(format!("RNG Error: {}", e)))?;
        Ok(data)
    }
}
