use super::SetupTask;
use std::fs::File;
use std::io::Write;
use svm_common::SvmResult;
use tracing::info;

pub struct IntelTdxSetup {
    pub tdx_attest_port: u16,
}

impl SetupTask for IntelTdxSetup {
    fn name(&self) -> &str {
        "Intel TDX Configuration"
    }

    fn run(&self) -> SvmResult<()> {
        info!("Starting Intel TDX configuration...");

        let mut file = File::create("/etc/tdx-attest.conf")?;
        file.write_all(format!("port={}", self.tdx_attest_port).as_bytes())?;

        info!("Intel TDX configured successfully.");
        Ok(())
    }
}
