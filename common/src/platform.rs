use crate::constants;
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub enum Platform {
    Tdx,
    Sev,
    Unknown,
}

impl Platform {
    pub fn detect() -> Self {
        if Path::new(constants::TDX_DEVICE_PATH).exists() {
            Platform::Tdx
        } else if Path::new(constants::SEV_DEVICE_PATH).exists() {
            Platform::Sev
        } else {
            Platform::Unknown
        }
    }
}
