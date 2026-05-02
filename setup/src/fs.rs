use super::SetupTask;
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};
use svm_attestation::{KeyType, generate_attested_key, try_get_attestation_provider};
use svm_common::{SvmError, SvmResult, run_cmd, run_cmd_output, run_cmd_with_input};
use svm_kms::{KmsClient, SecretKey};
use tracing::{info, warn};

pub struct FsSetup {
    pub kms_client: Arc<RwLock<dyn KmsClient>>,
    pub device_path: String,
    pub mount_point: String,
}

impl FsSetup {
    fn validate_luks_header(&self, device_path: &str) -> SvmResult<()> {
        let _ = run_cmd("rm", &["-f", "/tmp/luks_header"]);

        if let Err(e) = run_cmd(
            "cryptsetup",
            &[
                "luksHeaderBackup",
                "--header-backup-file",
                "/tmp/luks_header",
                device_path,
            ],
        ) {
            return Err(SvmError::Setup(format!("luksHeaderBackup Failed: {}", e)));
        }

        let output_bytes = run_cmd_output(
            "cryptsetup",
            &[
                "luksDump",
                "--type",
                "luks2",
                "--dump-json-metadata",
                "/tmp/luks_header",
            ],
        )
        .map_err(|e| SvmError::Config(format!("Failed to dump luks header: {}", e)))?;

        let json_str = String::from_utf8_lossy(&output_bytes);
        let v: serde_json::Value = serde_json::from_str(&json_str)
            .map_err(|e| SvmError::Config(format!("Invalid LUKS JSON: {}", e)))?;

        let check = |cond: bool, msg: &str| -> SvmResult<()> {
            if !cond {
                Err(SvmError::Config(format!("LUKS Validation Error: {}", msg)))
            } else {
                Ok(())
            }
        };

        let keyslots = v.get("keyslots").and_then(|k| k.as_object());
        check(keyslots.is_some_and(|k| k.len() == 1), "Expected 1 keyslot")?;

        let slot_0 = &v["keyslots"]["0"];
        check(slot_0["type"] == "luks2", "Expected luks2 keyslot")?;
        check(
            slot_0["area"]["encryption"] == "aes-xts-plain64",
            "Expected aes-xts-plain64 encryption",
        )?;
        check(slot_0["kdf"]["type"] == "argon2id", "Expected argon2id kdf")?;

        let tokens = v.get("tokens").and_then(|t| t.as_object());
        check(tokens.is_some_and(|t| t.is_empty()), "Expected 0 tokens")?;

        let segments = v.get("segments").and_then(|s| s.as_object());
        check(segments.is_some_and(|s| s.len() == 1), "Expected 1 segment")?;

        let seg_0 = &v["segments"]["0"];
        check(seg_0["type"] == "crypt", "Expected crypt segment")?;
        check(
            seg_0["encryption"] == "aes-xts-plain64",
            "Expected aes-xts-plain64 encryption",
        )?;

        let flags = seg_0.get("flags").and_then(|f| f.as_array());
        check(
            flags.is_none_or(|f| f.is_empty()),
            "Segment contains unexpected flags",
        )?;

        Ok(())
    }

    fn open_encrypted_fs(&self, passphrase_hex: &str) -> SvmResult<()> {
        info!("Attempting to open encrypted file system...");

        run_cmd_with_input(
            "cryptsetup",
            &[
                "luksOpen",
                "--type",
                "luks2",
                "--header",
                "/tmp/luks_header",
                &self.device_path,
                "encrypted_volume",
            ],
            passphrase_hex.as_bytes(),
        )
        .map_err(|e| SvmError::Setup(format!("Opening encrypted fs failed: {}", e)))?;

        Ok(())
    }
}

impl SetupTask for FsSetup {
    fn name(&self) -> &str {
        "Encrypted Filesystem"
    }

    fn run(&self) -> SvmResult<()> {
        info!("Starting Filesystem configuration...");

        let attestation_provider = try_get_attestation_provider()?;
        let attested_keys = generate_attested_key(attestation_provider.as_ref(), KeyType::X25519)?;
        let master_secret_bytes = self
            .kms_client
            .read()
            .expect("KMS lock poisoned")
            .get_secret(&attested_keys.attestation, SecretKey::MasterSecret)?
            .ok_or("Empty master key")
            .map_err(|e| SvmError::Setup(e.to_string()))?;

        let passphrase_hex = hex::encode(master_secret_bytes);

        let mut opened = false;
        if self.validate_luks_header(&self.device_path).is_ok() {
            if self.open_encrypted_fs(&passphrase_hex).is_ok() {
                info!("Volume opened successfully.");
                opened = true;
            } else {
                warn!("Validation passed but failed to open volume (wrong key?). Re-formatting...");
            }
        }

        if !opened && !Path::new("/dev/mapper/encrypted_volume").exists() {
            info!("Formatting device {} with LUKS2...", self.device_path);

            run_cmd_with_input(
                "cryptsetup",
                &[
                    "luksFormat",
                    "--type",
                    "luks2",
                    "--pbkdf",
                    "argon2id",
                    &self.device_path,
                ],
                passphrase_hex.as_bytes(),
            )?;

            if self.validate_luks_header(&self.device_path).is_ok() {
                if self.open_encrypted_fs(&passphrase_hex).is_ok() {
                    info!("Volume opened successfully.");
                } else {
                    return Err(SvmError::Config(
                        "Validation passed but failed to open volume".to_string(),
                    ));
                }
            } else {
                return Err(SvmError::Config("LUKS Validation Error".to_string()));
            }

            info!("Creating ext4 filesystem...");
            run_cmd("mkfs.ext4", &["/dev/mapper/encrypted_volume"])?;
        }

        info!("Mounting to {}...", self.mount_point);
        fs::create_dir_all(&self.mount_point)?;

        let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
        if !mounts.contains(&self.mount_point) {
            run_cmd(
                "mount",
                &["/dev/mapper/encrypted_volume", &self.mount_point],
            )?;
        }

        Ok(())
    }
}
