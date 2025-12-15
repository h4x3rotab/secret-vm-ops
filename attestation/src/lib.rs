use ed25519_dalek::{SigningKey, VerifyingKey};
use k256::ecdsa::{SigningKey as SecpSigningKey, VerifyingKey as SecpVerifyingKey};
use rand::rngs::OsRng;
use svm_common::{Platform, SvmResult};
use tracing::warn;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

pub mod amd;
pub mod intel;
mod utils;

pub enum AttestationData {
    IntelTdx {
        quote: Vec<u8>,
        collateral: Option<Vec<u8>>,
    },
    AmdSev {
        report: Vec<u8>,
    },
    None,
}

pub enum KeyType {
    Ed25519,
    Secp256k1,
    X25519,
}

pub struct AttestedKey {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
    pub attestation: AttestationData,
}

pub trait AttestationProvider {
    fn get_attestation(&self, report_data: &[u8]) -> SvmResult<AttestationData>;
}

pub fn try_get_attestation_provider() -> SvmResult<Box<dyn AttestationProvider>> {
    let platform = Platform::detect();
    match platform {
        Platform::Tdx => Ok(Box::new(intel::IntelTdxProvider)),
        Platform::Sev => Ok(Box::new(intel::IntelTdxProvider)),
        Platform::Unknown => {
            warn!("No TEE hardware detected. Falling back to None provider (INSECURE).");
            Ok(Box::new(NoopProvider))
        }
    }
}

struct NoopProvider;
impl AttestationProvider for NoopProvider {
    fn get_attestation(&self, _report_data: &[u8]) -> SvmResult<AttestationData> {
        Ok(AttestationData::None)
    }
}

pub fn generate_attested_key(
    provider: &dyn AttestationProvider,
    key_type: KeyType,
) -> SvmResult<AttestedKey> {
    let (pk_bytes, sk_bytes) = match key_type {
        KeyType::Ed25519 => {
            let signing_key = SigningKey::generate(&mut OsRng);
            let verifying_key = VerifyingKey::from(&signing_key);
            (
                verifying_key.to_bytes().to_vec(),
                signing_key.to_bytes().to_vec(),
            )
        }
        KeyType::Secp256k1 => {
            let signing_key = SecpSigningKey::random(&mut OsRng);
            let verifying_key = SecpVerifyingKey::from(&signing_key);
            (
                verifying_key.to_encoded_point(true).as_bytes().to_vec(),
                signing_key.to_bytes().to_vec(),
            )
        }
        KeyType::X25519 => {
            let secret = StaticSecret::random_from_rng(OsRng);
            let public = X25519PublicKey::from(&secret);
            (public.as_bytes().to_vec(), secret.to_bytes().to_vec())
        }
    };

    let report_data = &pk_bytes;
    let attestation = provider.get_attestation(report_data)?;

    Ok(AttestedKey {
        public_key: pk_bytes,
        private_key: sk_bytes,
        attestation,
    })
}
