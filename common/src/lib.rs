use std::io::Write;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::thread;
use thiserror::Error;
use tracing::{debug, info};

pub mod constants;
mod platform;
pub mod state;

pub use platform::Platform;

#[derive(Error, Debug)]
pub enum SvmError {
    #[error("Configuration error: {0}")]
    Config(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Setup failed: {0}")]
    Setup(String),
    #[error("Service error: {0}")]
    Service(String),
    #[error("Attestation error: {0}")]
    Attestation(String),
    #[error("KMS error: {0}")]
    Kms(String),
    #[error("Platform not supported: {0}")]
    UnsupportedPlatform(String),
}

pub type SvmResult<T> = Result<T, SvmError>;

pub fn run_cmd_with_input(program: &str, args: &[&str], input: &[u8]) -> SvmResult<()> {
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
        return Err(SvmError::Setup(format!(
            "'{}' failed: {}",
            program,
            stderr.trim()
        )));
    }
    Ok(())
}

pub fn run_cmd_output(program: &str, args: &[&str]) -> SvmResult<Vec<u8>> {
    debug!("Running `{} {:?}` (capturing output)", program, args);

    let output = Command::new(program).args(args).output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SvmError::Setup(format!(
            "'{}' failed: {}",
            program,
            stderr.trim()
        )));
    }

    Ok(output.stdout)
}

pub fn run_cmd(program: &str, args: &[&str]) -> SvmResult<()> {
    debug!("Running `{} {}`", program, args.join(" "));

    let output = Command::new(program).args(args).output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SvmError::Setup(format!(
            "'{} {:?}' failed: {}",
            program,
            args,
            stderr.trim()
        )));
    }
    Ok(())
}

pub fn run_cmd_inherit(program: &str, args: &[&str]) -> SvmResult<()> {
    debug!("Running (inherited) `{} {}`", program, args.join(" "));

    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;

    let status = child.wait()?;

    if !status.success() {
        return Err(SvmError::Setup(format!(
            "'{} {:?}' failed with status: {}",
            program, args, status
        )));
    }
    Ok(())
}

pub fn run_cmd_traced(program: &str, args: &[&str]) -> SvmResult<()> {
    debug!("Running `{} {}`", program, args.join(" "));

    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().expect("Failed to capture stdout");
    let stderr = child.stderr.take().expect("Failed to capture stderr");

    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            info!("{}", line);
        }
    });

    thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            info!("{}", line);
        }
    });

    let status = child.wait()?;

    if !status.success() {
        return Err(SvmError::Setup(format!(
            "'{} {:?}' failed with status: {}",
            program, args, status
        )));
    }
    Ok(())
}

pub fn get_random_bytes(len: usize) -> SvmResult<Vec<u8>> {
    let mut data = vec![0u8; len];
    getrandom::fill(&mut data).map_err(|e| SvmError::Service(format!("RNG Error: {}", e)))?;
    Ok(data)
}
