use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use svm_common::{SvmError, SvmResult};

#[derive(Serialize, Deserialize)]
pub struct SvmConfig {
    // pub domain_name: String,
    pub ip_addr: String,
    pub gateway: String,
    pub kms_provider: String,
    pub fs_device_path: String,
    // pub vm_uid: String,
    // pub zerossl_api_key: String,
    // pub automata_api_key: String,
    // pub automata_endpoint: String,
    // pub zkverify_endpoint: String,
    // pub powerdns_api_key: String,
    // pub powerdns_credentials: String,
    // pub service_id: String,
    // pub vm_password: String,
}

impl SvmConfig {
    pub fn load_from_path<P: AsRef<Path>>(path: P) -> SvmResult<Self> {
        let content = fs::read_to_string(path).map_err(SvmError::Io)?;
        let config = serde_json::from_str(&content)
            .map_err(|e| SvmError::Config(format!("Failed to parse secret-vm.json: {}", e)))?;
        Ok(config)
    }
}
