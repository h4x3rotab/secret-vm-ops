use crate::error::HardwareError;

pub trait ConfidentialGpu {
    fn enable(&self) -> Result<(), HardwareError>;

    fn disable(&self) -> Result<(), HardwareError>;

    fn is_ready(&self) -> Result<bool, HardwareError>;
}
