use crate::{KmsClient, SecretKey};
use svm_attestation::AttestationData;
use svm_common::{SvmResult, get_random_bytes};

pub struct NoneKms {
    master_secret: Vec<u8>,
    env_variables: Option<Vec<u8>>,
    docker_credentials: Option<Vec<u8>>,
}

impl Default for NoneKms {
    fn default() -> Self {
        Self::new()
    }
}

impl NoneKms {
    pub fn new() -> Self {
        let master_secret = get_random_bytes(32).expect("Failed to initialize RNG for NoneKms");

        Self {
            master_secret,
            env_variables: None,
            docker_credentials: None,
        }
    }
}

impl KmsClient for NoneKms {
    fn get_secret(
        &self,
        _attestation: &AttestationData,
        key: SecretKey,
    ) -> SvmResult<Option<Vec<u8>>> {
        match key {
            SecretKey::MasterSecret => Ok(Some(self.master_secret.clone())),
            SecretKey::EnvVariables => Ok(self.env_variables.clone()),
            SecretKey::DockerCredentials => Ok(self.docker_credentials.clone()),
        }
    }

    fn set_secret(
        &mut self,
        _attestation: &AttestationData,
        key: SecretKey,
        value: &[u8],
    ) -> SvmResult<()> {
        match key {
            SecretKey::EnvVariables => {
                self.env_variables = Some(Vec::from(value));
            }
            SecretKey::DockerCredentials => {
                self.docker_credentials = Some(Vec::from(value));
            }
            SecretKey::MasterSecret => {
                self.master_secret = Vec::from(value);
            }
        }
        Ok(())
    }
}
