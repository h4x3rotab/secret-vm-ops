use std::sync::{Arc, RwLock};
use svm_attestation::AttestationData;
use svm_common::SvmResult;

pub mod none;

pub enum KmsProvider {
    None,
    Google,
    SecretNetwork,
    Dstack,
    Gramine,
}

pub enum SecretKey {
    MasterSecret,
    EnvVariables,
    DockerCredentials,
}

pub trait KmsClient {
    fn get_secret(
        &self,
        attestation: &AttestationData,
        key: SecretKey,
    ) -> SvmResult<Option<Vec<u8>>>;
    fn set_secret(
        &mut self,
        attestation: &AttestationData,
        key: SecretKey,
        value: &[u8],
    ) -> SvmResult<()>;
}

pub fn create_kms_client(
    provider: KmsProvider,
    _config_path: Option<&str>,
) -> Arc<RwLock<dyn KmsClient>> {
    match provider {
        KmsProvider::None => Arc::new(RwLock::new(none::NoneKms::new())),
        _ => panic!("Provider not implemented yet"),
    }
}
