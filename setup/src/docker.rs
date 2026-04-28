use super::SetupTask;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::Path;
use std::sync::{Arc, RwLock};
use svm_attestation::{KeyType, generate_attested_key, try_get_attestation_provider};
use svm_common::{SvmError, SvmResult, constants, run_cmd};
use svm_kms::{KmsClient, SecretKey};
use tracing::info;
use which::which;

pub struct DockerSetup {
    pub kms_client: Arc<RwLock<dyn KmsClient>>,
    pub docker_workdir: String,
    pub mount_point: String,
    pub docker_compose_path: String,
}

impl DockerSetup {
    fn init_config(&self) -> SvmResult<()> {
        let config_path = Path::new(constants::DOCKER_CONFIG_PATH);

        if let Some(parent) = config_path.parent() {
            fs::create_dir_all(parent)?;
        }

        if which(constants::NVIDIA_CTK_CMD).is_ok() {
            run_cmd(
                constants::NVIDIA_CTK_CMD,
                &["runtime", "configure", "--runtime=docker"],
            )?;
        }

        let mut json_data = json!({});
        if config_path.exists() {
            let file = File::open(config_path)?;
            if file.metadata()?.len() > 0 {
                let reader = BufReader::new(file);
                json_data = serde_json::from_reader(reader)
                    .map_err(|e| SvmError::Setup(format!("Failed to parse json: {}", e)))?;
            }
        }

        if let Some(obj) = json_data.as_object_mut() {
            obj.insert(
                "data-root".to_string(),
                Value::String(self.docker_workdir.clone()),
            );
        } else {
            json_data = json!({
                "data-root": self.docker_workdir
            });
        }

        let temp_filename = constants::DOCKER_CONFIG_PATH.to_string() + ".tmp";
        let temp_path = Path::new(&temp_filename);
        let output_file = File::create(temp_path)?;
        let writer = BufWriter::new(output_file);
        serde_json::to_writer_pretty(writer, &json_data)
            .map_err(|e| SvmError::Setup(format!("Writing JSON failed: {}", e)))?;

        fs::rename(temp_path, config_path)?;

        Ok(())
    }
}

impl SetupTask for DockerSetup {
    fn name(&self) -> &str {
        "Docker configuration"
    }

    fn run(&self) -> SvmResult<()> {
        info!("Starting Docker configuration...");

        run_cmd("systemctl", &["stop", "docker.socket"])?;

        fs::create_dir_all(&self.docker_workdir)?;

        self.init_config()?;

        let file_name = Path::new(&self.docker_compose_path)
            .file_name()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "File path has no file name",
                )
            })?;

        let dest_path = Path::new(&self.docker_workdir).join(file_name);

        fs::copy(&self.docker_compose_path, dest_path)?;

        let attestation_provider = try_get_attestation_provider()?;
        let attested_keys = generate_attested_key(attestation_provider.as_ref(), KeyType::X25519)?;
        {
            let mut client_write_guard = self.kms_client.write().expect("KMS Lock poisoned");

            client_write_guard.set_secret(
                &attested_keys.attestation,
                SecretKey::EnvVariables,
                "TEST1=1\nTEST2=test_var".as_bytes(),
            )?;
        }

        if let Some(env_variables_bytes) = self
            .kms_client
            .read()
            .expect("KMS lock poisoned")
            .get_secret(&attested_keys.attestation, SecretKey::EnvVariables)?
        {
            let env_variables = str::from_utf8(&env_variables_bytes)
                .map_err(|e| SvmError::Setup(format!("Failed to convert env variables: {}", e)))?;

            fs::write(
                Path::join(Path::new(&self.docker_workdir), ".env"),
                env_variables,
            )?;
        }

        run_cmd("systemctl", &["start", "docker.socket"])?;

        Ok(())
    }
}
