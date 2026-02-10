use super::SetupTask;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::x509::{X509, X509Name, X509Req};
use std::fs::{self};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use svm_common::{SvmError, SvmResult};
use tempfile::TempDir;
use tracing::{debug, info};

pub enum ChallengeType {
    Http,
    Cname,
}

pub struct CertSetup {
    pub domain: String,
    pub dest_dir: PathBuf,
    pub zerossl_api_key: String,
    pub powerdns_api_key: String,
    pub powerdns_credentials: String,
    pub prefix: String,
    pub challenge_type: ChallengeType,
}

impl SetupTask for CertSetup {
    fn name(&self) -> &str {
        "Certificate Generation"
    }
    fn run(&self) -> SvmResult<()> {
        info!("Starting Certificate Generation for {}...", self.domain);

        fs::create_dir_all(&self.dest_dir)?;
        let temp_dir = TempDir::new()?;
        let temp_path = temp_dir.path();

        info!("Generating Private Key and CSR...");
        let key_path = temp_path.join(format!("{}_private.pem", self.prefix));
        let csr_path = temp_path.join(format!("{}.csr", self.prefix));

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
            .map_err(|e| SvmError::Setup(format!("OpenSSL EC Group error: {}", e)))?;
        let ec_key = EcKey::generate(&group)
            .map_err(|e| SvmError::Setup(format!("OpenSSL Key Gen error: {}", e)))?;
        let pkey = PKey::from_ec_key(ec_key)
            .map_err(|e| SvmError::Setup(format!("OpenSSL PKey error: {}", e)))?;

        // 2. Build CSR (equivalent to: -subj "/CN=...")
        let mut name_builder = X509Name::builder()
            .map_err(|e| SvmError::Setup(format!("OpenSSL Name Builder error: {}", e)))?;
        name_builder
            .append_entry_by_text("CN", &self.domain)
            .map_err(|e| SvmError::Setup(format!("OpenSSL CN error: {}", e)))?;
        let name = name_builder.build();

        let mut req_builder = X509Req::builder()
            .map_err(|e| SvmError::Setup(format!("OpenSSL Req Builder error: {}", e)))?;
        req_builder.set_version(0).unwrap();
        req_builder
            .set_subject_name(&name)
            .map_err(|e| SvmError::Setup(format!("OpenSSL Subject error: {}", e)))?;
        req_builder
            .set_pubkey(&pkey)
            .map_err(|e| SvmError::Setup(format!("OpenSSL Set Pubkey error: {}", e)))?;

        req_builder
            .sign(&pkey, MessageDigest::sha256())
            .map_err(|e| SvmError::Setup(format!("OpenSSL Sign error: {}", e)))?;
        let req = req_builder.build();

        fs::write(&key_path, pkey.private_key_to_pem_pkcs8().unwrap())?;
        fs::write(&csr_path, req.to_pem().unwrap())?;

        let client = reqwest::blocking::Client::new();
        let csr_content = fs::read_to_string(&csr_path)?;

        info!("Requesting ZeroSSL certificate...");
        let response = client
            .post("https://api.zerossl.com/certificates")
            .query(&[("access_key", &self.zerossl_api_key)])
            .form(&[
                ("certificate_csr", csr_content),
                ("certificate_domains", self.domain.clone()),
            ])
            .send()
            .map_err(|e| SvmError::Setup(format!("ZeroSSL request failed: {}", e)))?;

        let json: serde_json::Value = response
            .json()
            .map_err(|e| SvmError::Setup(format!("Failed to parse ZeroSSL response: {}", e)))?;

        debug!("response: {:?}", json);

        let cert_id = json["id"]
            .as_str()
            .ok_or_else(|| SvmError::Setup("ZeroSSL response missing 'id'".to_string()))?
            .to_string();

        match self.challenge_type {
            ChallengeType::Cname => self.handle_cname_challenge(&client, &json, &cert_id)?,
            ChallengeType::Http => self.handle_http_challenge(&client, &json, &cert_id)?,
        }

        info!("Downloading certificate...");
        let cert_json = self.download_certificate(&client, &cert_id)?;

        let cert_crt = cert_json["certificate.crt"]
            .as_str()
            .ok_or(SvmError::Setup("Missing certificate.crt".to_string()))?;
        let ca_bundle = cert_json["ca_bundle.crt"]
            .as_str()
            .ok_or(SvmError::Setup("Missing ca_bundle.crt".to_string()))?;

        let cert_path = temp_path.join(format!("{}_cert.pem", self.prefix));
        let chain_path = temp_path.join(format!("{}_chain.pem", self.prefix));
        let fullchain_path = temp_path.join(format!("{}_fullchain.pem", self.prefix));
        let pubkey_path = self.dest_dir.join(format!("{}_public.pem", self.prefix));

        fs::write(&cert_path, cert_crt)?;
        fs::write(&chain_path, ca_bundle)?;
        fs::write(&fullchain_path, format!("{}{}", cert_crt, ca_bundle))?;

        fs::copy(
            &key_path,
            self.dest_dir.join(format!("{}_private.pem", self.prefix)),
        )?;
        fs::copy(
            &cert_path,
            self.dest_dir.join(format!("{}_cert.pem", self.prefix)),
        )?;
        fs::copy(
            &chain_path,
            self.dest_dir.join(format!("{}_chain.pem", self.prefix)),
        )?;
        fs::copy(
            &fullchain_path,
            self.dest_dir.join(format!("{}_fullchain.pem", self.prefix)),
        )?;

        let cert_bytes = fs::read(&cert_path)?;
        let x509_cert = X509::from_pem(&cert_bytes).map_err(|e| {
            SvmError::Setup(format!("Failed to parse downloaded certificate: {}", e))
        })?;

        let public_key = x509_cert.public_key().map_err(|e| {
            SvmError::Setup(format!("Failed to extract public key from cert: {}", e))
        })?;

        let pubkey_pem = public_key
            .public_key_to_pem()
            .map_err(|e| SvmError::Setup(format!("Failed to convert public key to PEM: {}", e)))?;

        fs::write(&pubkey_path, pubkey_pem)?;

        info!("Certificate generation completed successfully.");
        Ok(())
    }
}

impl CertSetup {
    fn handle_cname_challenge(
        &self,
        client: &reqwest::blocking::Client,
        json: &serde_json::Value,
        cert_id: &str,
    ) -> SvmResult<()> {
        let p1 = json["validation"]["other_methods"][&self.domain]["cname_validation_p1"]
            .as_str()
            .ok_or(SvmError::Setup("Missing cname_validation_p1".to_string()))?;
        let p2 = json["validation"]["other_methods"][&self.domain]["cname_validation_p2"]
            .as_str()
            .ok_or(SvmError::Setup("Missing cname_validation_p2".to_string()))?;

        // Extract SLD (e.g., scrtlabs.com from vm.scrtlabs.com)
        let parts: Vec<&str> = self.domain.split('.').collect();
        if parts.len() < 2 {
            return Err(SvmError::Setup(
                "Invalid domain format for SLD extraction".to_string(),
            ));
        }
        let sld = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);

        info!("Setting CNAME challenge via PowerDNS: {} -> {}", p1, p2);

        let url = format!(
            "https://powerdns.vm.{}/api/v1/servers/localhost/zones/vm.{}",
            sld, sld
        );
        let body = serde_json::json!({
            "rrsets": [
                {
                    "name": format!("{}.", p1),
                    "type": "CNAME",
                    "ttl": 3600,
                    "changetype": "REPLACE",
                    "records": [
                        {
                            "content": format!("{}.", p2),
                            "disabled": false
                        }
                    ]
                }
            ]
        });

        client
            .patch(&url)
            .header("X-API-Key", self.powerdns_api_key.clone())
            .header(
                "Authorization",
                format!("Basic {}", self.powerdns_credentials),
            )
            .json(&body)
            .send()
            .map_err(|e| SvmError::Setup(format!("PowerDNS update failed: {}", e)))?;

        // Verify loop
        self.verify_challenge(client, cert_id, "CNAME_CSR_HASH")?;

        // Cleanup DNS
        info!("Cleaning up CNAME record...");
        let delete_body = serde_json::json!({
            "rrsets": [
                {
                    "name": format!("{}.", p1),
                    "type": "CNAME",
                    "changetype": "DELETE"
                }
            ]
        });
        let _ = client
            .patch(&url)
            .header("X-API-Key", self.powerdns_api_key.clone())
            .header(
                "Authorization",
                format!("Basic {}", self.powerdns_credentials),
            )
            .json(&delete_body)
            .send();

        Ok(())
    }

    fn handle_http_challenge(
        &self,
        client: &reqwest::blocking::Client,
        json: &serde_json::Value,
        cert_id: &str,
    ) -> SvmResult<()> {
        let file_content =
            json["validation"]["other_methods"][&self.domain]["file_validation_content"][0]
                .as_str()
                .ok_or(SvmError::Setup(
                    "Missing file_validation_content".to_string(),
                ))?;

        let url = json["validation"]["other_methods"][&self.domain]["file_validation_url_http"]
            .as_str()
            .ok_or(SvmError::Setup(
                "Missing file_validation_url_http".to_string(),
            ))?;

        let file_name = url.split('/').next_back().unwrap_or("unknown");
        let path_suffix = format!("/.well-known/pki-validation/{}", file_name);

        info!("Starting temporary HTTP server for validation on port 80...");

        let content_to_serve = file_content.to_string();
        let path_to_match = path_suffix.clone();

        debug!(
            "content_to_serve={}, path_to_match={}",
            content_to_serve, path_to_match
        );

        let _ = thread::spawn(move || {
            let listener = TcpListener::bind("0.0.0.0:80");
            if let Ok(listener) = listener {
                listener.set_nonblocking(true).ok();

                let start = std::time::Instant::now();
                while start.elapsed().as_secs() < 600 {
                    // Safety timeout
                    if let Ok((mut stream, _)) = listener.accept() {
                        let mut buffer = [0; 1024];
                        if let Ok(n) = stream.read(&mut buffer) {
                            let request = String::from_utf8_lossy(&buffer[..n]);
                            debug!("request={:?}", request);
                            if request.starts_with(&format!("GET {}", path_to_match)) {
                                let response = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                    content_to_serve.len(),
                                    content_to_serve
                                );
                                debug!("response={:?}", response);
                                let _ = stream.write_all(response.as_bytes());
                            } else {
                                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n");
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
        });

        thread::sleep(Duration::from_secs(2));

        self.verify_challenge(client, cert_id, "HTTP_CSR_HASH")
    }

    fn verify_challenge(
        &self,
        client: &reqwest::blocking::Client,
        cert_id: &str,
        method: &str,
    ) -> SvmResult<()> {
        info!("Verifying challenge ({}) for {}...", method, self.domain);
        debug!("method={}, certid={}", method, cert_id);

        for i in 1..=60 {
            info!("Checking certificate status... Retry #{}", i);
            let response_tmp = client
                .post(format!(
                    "https://api.zerossl.com/certificates/{}/challenges",
                    cert_id
                ))
                .query(&[("access_key", &self.zerossl_api_key)])
                .form(&[("validation_method", method)])
                .send();

            debug!("response_={:?}", response_tmp);

            let response = client
                .get(format!(
                    "https://api.zerossl.com/certificates/{}/download/return",
                    cert_id
                ))
                .query(&[("access_key", &self.zerossl_api_key)])
                .send();

            debug!("response={:?}", response);

            if let Ok(resp) = response
                && let Ok(json) = resp.json::<serde_json::Value>()
                && json["certificate.crt"].is_string()
            {
                return Ok(());
            }
            thread::sleep(Duration::from_secs(10));
        }

        Err(SvmError::Setup(
            "Certificate verification timed out".to_string(),
        ))
    }

    fn download_certificate(
        &self,
        client: &reqwest::blocking::Client,
        cert_id: &str,
    ) -> SvmResult<serde_json::Value> {
        let response = client
            .get(format!(
                "https://api.zerossl.com/certificates/{}/download/return",
                cert_id
            ))
            .query(&[("access_key", &self.zerossl_api_key)])
            .send()
            .map_err(|e| SvmError::Setup(format!("Download failed: {}", e)))?;

        response
            .json()
            .map_err(|e| SvmError::Setup(format!("Failed to parse cert JSON: {}", e)))
    }
}
