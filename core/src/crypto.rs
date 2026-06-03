use crate::error::InfraError;

pub trait CryptoProvider {
    fn get_random_bytes(&self, len: usize) -> Result<Vec<u8>, InfraError>;
}
