use std::io::Write;
use std::process::{Command, Stdio};
use svm_core::error::InfraError;
use svm_core::infra::CommandRunner;
use tracing::debug;

pub struct LinuxCommandRunner;

impl CommandRunner for LinuxCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<(), InfraError> {
        debug!("Running `{} {}`", program, args.join(" "));

        let output = Command::new(program).args(args).output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(InfraError::CommandFailed(format!(
                "'{} {:?}' failed: {}",
                program,
                args,
                stderr.trim()
            )));
        }
        Ok(())
    }

    fn run_with_input(&self, program: &str, args: &[&str], input: &[u8]) -> Result<(), InfraError> {
        debug!("Running `{} {:?}` with sensitive input", program, args);

        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input)?;
        }

        let output = child.wait_with_output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(InfraError::CommandFailed(format!(
                "'{}' failed: {}",
                program,
                stderr.trim()
            )));
        }
        Ok(())
    }

    fn run_with_output(&self, program: &str, args: &[&str]) -> Result<Vec<u8>, InfraError> {
        debug!("Running `{} {:?}` (capturing output)", program, args);

        let output = Command::new(program).args(args).output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(InfraError::CommandFailed(format!(
                "'{}' failed: {}",
                program,
                stderr.trim()
            )));
        }

        Ok(output.stdout)
    }
}
