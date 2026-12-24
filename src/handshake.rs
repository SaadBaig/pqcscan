use anyhow::{anyhow, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use crate::config::Config;
use crate::utils::Target;

/// Result of a full TLS handshake validation.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HandshakeValidation {
    pub completed: bool,
    pub negotiated_cipher_suite: Option<String>,
    pub negotiated_version: Option<String>,
    pub negotiated_group: Option<String>,
    pub peer_certificate_subject: Option<String>,
    pub peer_certificate_sig_algo: Option<String>,
    pub peer_certificate_key_type: Option<String>,
    pub peer_certificate_key_bits: Option<u32>,
    pub peer_certificate_validity_days: Option<i64>,
    pub session_tickets_received: Option<u32>,
    pub handshake_error: Option<String>,
}

/// Downgrade detection result from comparing PQC vs classical handshakes.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DowngradeCheck {
    pub pqc_offered_and_used: bool,
    pub classical_fallback_works: bool,
    pub potential_downgrade: bool,
    pub details: String,
}

/// Construct a failed HandshakeValidation with the given error message.
fn failed_validation(error: impl std::fmt::Display) -> HandshakeValidation {
    HandshakeValidation {
        completed: false,
        negotiated_cipher_suite: None,
        negotiated_version: None,
        negotiated_group: None,
        peer_certificate_subject: None,
        peer_certificate_sig_algo: None,
        peer_certificate_key_type: None,
        peer_certificate_key_bits: None,
        peer_certificate_validity_days: None,
        session_tickets_received: None,
        handshake_error: Some(error.to_string()),
    }
}

/// A certificate verifier that accepts any certificate.
/// We're scanning, not establishing trust — we want the handshake to complete
/// so we can inspect what was negotiated.
#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
            // Post-quantum signature schemes (ML-DSA / FIPS 204)
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]
    }
}

/// Filter PQC/ML-KEM groups out of a crypto provider's key exchange groups.
fn filter_pqc_groups(provider: &mut rustls::crypto::CryptoProvider) {
    provider.kx_groups.retain(|g| {
        let name = format!("{:?}", g.name()).to_uppercase();
        !name.contains("MLKEM") && !name.contains("ML_KEM") && !name.contains("KYBER")
    });
}

/// Build a rustls ClientConfig with the given provider and protocol versions.
fn build_client_config(
    provider: rustls::crypto::CryptoProvider,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ClientConfig>> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| anyhow!("Failed to configure TLS versions: {}", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    // Set ALPN protocols — some servers require this to accept TLS 1.3
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Build a ClientConfig offering ONLY PQC key exchange groups.
/// No classical fallback — if the server doesn't support PQC, the handshake fails.
fn build_pqc_client_config() -> Result<Arc<ClientConfig>> {
    let mut provider = rustls_post_quantum::provider();
    // Remove all classical (non-PQC) groups so the server MUST negotiate PQC
    provider.kx_groups.retain(|g| {
        let name = format!("{:?}", g.name()).to_uppercase();
        name.contains("MLKEM") || name.contains("ML_KEM") || name.contains("KYBER")
    });
    build_client_config(provider, &[&rustls::version::TLS13])
}

/// Build a ClientConfig with only classical (non-PQC) key exchange groups.
fn build_classical_client_config() -> Result<Arc<ClientConfig>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    filter_pqc_groups(&mut provider);
    build_client_config(provider, &[&rustls::version::TLS13])
}

/// Build a ClientConfig that offers only TLS 1.2 to test for legacy fallback.
fn build_tls12_client_config() -> Result<Arc<ClientConfig>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    filter_pqc_groups(&mut provider);
    build_client_config(provider, &[&rustls::version::TLS12])
}

/// Resolve a target hostname:port to a SocketAddr.
fn resolve_target(target: &Target) -> std::result::Result<std::net::SocketAddr, String> {
    let addr_str = format!("{}:{}", target.host, target.port);
    // Try direct parse first (for IP addresses)
    if let Ok(addr) = addr_str.parse() {
        return Ok(addr);
    }
    // Fall back to DNS resolution
    use std::net::ToSocketAddrs;
    addr_str
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed: {}", e))?
        .next()
        .ok_or_else(|| format!("Could not resolve {}", target.host))
}

/// Perform a full TLS handshake with the given config and extract negotiation details.
fn do_handshake(
    tls_config: &Arc<ClientConfig>,
    target: &Target,
    timeout: u64,
) -> HandshakeValidation {
    let server_name = match ServerName::try_from(target.host.as_str()) {
        Ok(name) => name.to_owned(),
        Err(e) => return failed_validation(format!("Invalid server name: {}", e)),
    };

    let mut conn = match ClientConnection::new(tls_config.clone(), server_name) {
        Ok(c) => c,
        Err(e) => return failed_validation(format!("Failed to create TLS connection: {}", e)),
    };

    let addr = match resolve_target(target) {
        Ok(a) => a,
        Err(e) => return failed_validation(e),
    };

    let mut tcp = match TcpStream::connect_timeout(&addr, Duration::from_secs(timeout)) {
        Ok(s) => s,
        Err(e) => return failed_validation(format!("TCP connect failed: {}", e)),
    };

    tcp.set_read_timeout(Some(Duration::from_secs(timeout))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(timeout))).ok();

    if let Err(e) = conn.complete_io(&mut tcp) {
        return failed_validation(format!("Handshake failed: {}", e));
    }

    // Extract negotiated parameters
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()));

    let version = conn
        .protocol_version()
        .map(|v| format!("{:?}", v));

    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));

    let cert_info = match conn.peer_certificates() {
            Some(certs) if !certs.is_empty() => {
                parse_certificate_der(certs[0].as_ref())
            }
            _ => CertInfo {
                subject: None,
                sig_algo: None,
                key_type: None,
                key_bits: None,
                validity_days: None,
                not_after: None,
            },
        };

    // Try to receive NewSessionTicket messages by reading a bit more
    // (TLS 1.3 servers send these right after the handshake completes)
    tcp.set_read_timeout(Some(Duration::from_millis(500))).ok();
    let _ = conn.complete_io(&mut tcp); // ignore errors — we just want tickets

    HandshakeValidation {
        completed: true,
        negotiated_cipher_suite: cipher_suite,
        negotiated_version: version,
        negotiated_group: group,
        peer_certificate_subject: cert_info.subject,
        peer_certificate_sig_algo: cert_info.sig_algo,
        peer_certificate_key_type: cert_info.key_type,
        peer_certificate_key_bits: cert_info.key_bits,
        peer_certificate_validity_days: cert_info.validity_days,
        session_tickets_received: None, // rustls doesn't expose ticket count publicly
        handshake_error: None,
    }
}

/// Parsed certificate metadata.
pub(crate) struct CertInfo {
    pub subject: Option<String>,
    pub sig_algo: Option<String>,
    pub key_type: Option<String>,
    pub key_bits: Option<u32>,
    pub validity_days: Option<i64>,
    /// Expiry as a Unix timestamp, for computing days remaining relative to now.
    pub not_after: Option<i64>,
}

/// Parse a DER-encoded leaf certificate and extract key type, key bits,
/// signature algorithm, subject, and validity period.
pub(crate) fn parse_certificate_der(der: &[u8]) -> CertInfo {
    use x509_parser::prelude::*;

    let (_, cert) = match X509Certificate::from_der(der) {
        Ok(parsed) => parsed,
        Err(e) => {
            log::debug!("Failed to parse X.509 certificate: {}", e);
            return CertInfo {
                subject: None,
                sig_algo: None,
                key_type: None,
                key_bits: None,
                validity_days: None,
                not_after: None,
            };
        }
    };

    // Subject (CN or full subject)
    let subject = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(|s| s.to_string())
        .or_else(|| Some(cert.subject().to_string()));

    // Signature algorithm
    let sig_algo = Some(format!("{}", cert.signature_algorithm.algorithm));

    // Public key type and size
    let spki = cert.public_key();
    let key_algo_oid = &spki.algorithm.algorithm;
    let oid_str = format!("{}", key_algo_oid);
    let (key_type, key_bits) = if key_algo_oid == &oid_registry::OID_PKCS1_RSAENCRYPTION {
        let bits = spki.parsed().ok().map(|pk| match pk {
            x509_parser::public_key::PublicKey::RSA(rsa) => rsa.key_size() as u32,
            _ => 0,
        });
        ("RSA".to_string(), bits)
    } else if key_algo_oid == &oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY {
        let curve_name = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|oid| {
                if oid == oid_registry::OID_EC_P256 {
                    "P-256"
                } else if oid == oid_registry::OID_NIST_EC_P384 {
                    "P-384"
                } else if oid == oid_registry::OID_NIST_EC_P521 {
                    "P-521"
                } else {
                    "unknown-curve"
                }
            })
            .unwrap_or("unknown-curve");
        let bits = match curve_name {
            "P-256" => Some(256),
            "P-384" => Some(384),
            "P-521" => Some(521),
            _ => None,
        };
        (format!("ECDSA-{}", curve_name), bits)
    } else if key_algo_oid == &oid_registry::OID_SIG_ED25519 {
        ("Ed25519".to_string(), Some(256))
    } else if key_algo_oid == &oid_registry::OID_SIG_ED448 {
        ("Ed448".to_string(), Some(448))
    // ML-DSA (FIPS 204) — Module-Lattice-Based Digital Signature Algorithm
    } else if oid_str == "2.16.840.1.101.3.4.3.17" {
        ("ML-DSA-44".to_string(), None)
    } else if oid_str == "2.16.840.1.101.3.4.3.18" {
        ("ML-DSA-65".to_string(), None)
    } else if oid_str == "2.16.840.1.101.3.4.3.19" {
        ("ML-DSA-87".to_string(), None)
    // SLH-DSA (FIPS 205) — Stateless Hash-Based Digital Signature Algorithm
    } else if oid_str.starts_with("2.16.840.1.101.3.4.3.") {
        // OIDs 20-31 cover the 12 SLH-DSA parameter sets (SHA2/SHAKE × 128f/128s/192f/192s/256f/256s)
        let suffix = oid_str.strip_prefix("2.16.840.1.101.3.4.3.").unwrap_or("");
        let variant = match suffix {
            "20" => "SLH-DSA-SHA2-128s",
            "21" => "SLH-DSA-SHA2-128f",
            "22" => "SLH-DSA-SHA2-192s",
            "23" => "SLH-DSA-SHA2-192f",
            "24" => "SLH-DSA-SHA2-256s",
            "25" => "SLH-DSA-SHA2-256f",
            "26" => "SLH-DSA-SHAKE-128s",
            "27" => "SLH-DSA-SHAKE-128f",
            "28" => "SLH-DSA-SHAKE-192s",
            "29" => "SLH-DSA-SHAKE-192f",
            "30" => "SLH-DSA-SHAKE-256s",
            "31" => "SLH-DSA-SHAKE-256f",
            _ => "SLH-DSA",
        };
        (variant.to_string(), None)
    } else {
        (format!("unknown({})", key_algo_oid), None)
    };

    // Validity period in days
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let validity_days = (not_after - not_before) / 86400;

    CertInfo {
        subject,
        sig_algo,
        key_type: Some(key_type),
        key_bits,
        validity_days: Some(validity_days),
        not_after: Some(not_after),
    }
}

/// Check if a negotiated group name indicates PQC key exchange.
pub fn is_pqc_group(group: &str) -> bool {
    let g = group.to_uppercase();
    g.contains("MLKEM") || g.contains("ML_KEM") || g.contains("KYBER")
}

/// Classify a PQC key-exchange group as hybrid — a classical exchange (X25519 or a NIST P-curve)
/// paired with an ML-KEM/Kyber KEM, e.g. `X25519MLKEM768` — versus a standalone PQC group such as
/// `MLKEM768`. Used to bucket a group resolved via the rustls fallback into the correct report
/// list. Returns false for non-PQC groups.
pub fn is_hybrid_pqc_group(group: &str) -> bool {
    if !is_pqc_group(group) {
        return false;
    }
    let g = group.to_uppercase();
    g.contains("X25519")
        || g.contains("SECP")
        || g.contains("NISTP")
        || g.contains("P256")
        || g.contains("P384")
        || g.contains("P521")
}

/// Result of the rustls fallback used when the raw byte probe gets no TLS response at all.
pub enum FallbackResolution {
    /// Server completed a PQC key exchange; carries the negotiated group name.
    PqcSupported(String),
    /// Server completed a classical handshake only — reachable, but no PQC.
    NoPqc,
    /// rustls could not complete any handshake either — genuinely undetermined.
    Unreachable,
}

/// Resolve PQC support with a realistic (browser-like) rustls ClientHello, for use when the raw
/// byte probe received no valid TLS record — typically a CDN or WAF dropping pqcscan's minimal,
/// easily-fingerprinted hello. Tries a PQC-only handshake, then a classical one so that
/// "reachable but no PQC" can be told apart from "unreachable". Only one or two handshakes, and
/// only invoked for the minority of hosts the raw probe could not resolve.
pub fn resolve_via_handshake(config: &Config, target: &Target) -> FallbackResolution {
    if let Ok(cfg) = build_pqc_client_config() {
        let hs = do_handshake(&cfg, target, config.connection_timeout);
        if hs.completed {
            if let Some(group) = hs.negotiated_group.filter(|g| is_pqc_group(g)) {
                return FallbackResolution::PqcSupported(group);
            }
            return FallbackResolution::NoPqc;
        }
    }
    // A completed classical (TLS 1.3) or TLS 1.2 handshake proves the host is reachable and
    // lacks PQC — neither path can carry a post-quantum group.
    for cfg in [build_classical_client_config(), build_tls12_client_config()]
        .into_iter()
        .flatten()
    {
        if do_handshake(&cfg, target, config.connection_timeout).completed {
            return FallbackResolution::NoPqc;
        }
    }
    FallbackResolution::Unreachable
}

/// Result of the full handshake validation suite (PQC, classical, TLS 1.2, downgrade check).
pub struct HandshakeResult {
    pub pqc: HandshakeValidation,
    pub classical: HandshakeValidation,
    pub tls12: HandshakeValidation,
    pub downgrade: DowngradeCheck,
}

/// Run a full handshake validation against a target.
/// Performs three handshakes:
/// 1. With PQC groups enabled — to validate PQC negotiation
/// 2. With only classical groups — to test fallback behavior
/// 3. With TLS 1.2 only — to test legacy protocol fallback
///
/// Compares results to detect potential downgrade scenarios.
pub fn validate_handshake(
    config: &Config,
    target: &Target,
) -> HandshakeResult {
    // Handshake 1: PQC-enabled
    log::info!("Handshake validation: starting PQC handshake for {}", target);

    let pqc_config = match build_pqc_client_config() {
        Ok(c) => c,
        Err(e) => {
            let err = failed_validation(format!("Failed to build PQC config: {}", e));
            let downgrade = DowngradeCheck {
                pqc_offered_and_used: false,
                classical_fallback_works: false,
                potential_downgrade: false,
                details: "Could not build PQC configuration".to_string(),
            };
            return HandshakeResult {
                pqc: err.clone(),
                classical: err.clone(),
                tls12: err,
                downgrade,
            };
        }
    };
    let pqc_result = do_handshake(&pqc_config, target, config.connection_timeout);
    log_handshake_result("PQC", target, &pqc_result);

    // Brief pause between probes to avoid triggering rate limiters
    std::thread::sleep(Duration::from_millis(500));

    // Handshake 2: Classical-only
    log::info!("Handshake validation: starting classical-only handshake for {}", target);

    let classical_config = match build_classical_client_config() {
        Ok(c) => c,
        Err(e) => {
            let err = failed_validation(format!("Failed to build classical config: {}", e));
            let downgrade = DowngradeCheck {
                pqc_offered_and_used: false,
                classical_fallback_works: false,
                potential_downgrade: false,
                details: "Could not build classical configuration".to_string(),
            };
            return HandshakeResult {
                pqc: pqc_result,
                classical: err.clone(),
                tls12: err,
                downgrade,
            };
        }
    };
    let classical_result = do_handshake(&classical_config, target, config.connection_timeout);
    log_handshake_result("classical", target, &classical_result);

    // Downgrade analysis
    let pqc_used = pqc_result.completed
        && pqc_result
            .negotiated_group
            .as_deref()
            .map(is_pqc_group)
            .unwrap_or(false);

    let classical_works = classical_result.completed;
    let potential_downgrade = pqc_result.completed && !pqc_used && classical_works;

    let details = if !pqc_result.completed && !classical_works {
        "Both PQC and classical handshakes failed — server may be unreachable or incompatible".to_string()
    } else if pqc_used && classical_works {
        format!(
            "Server negotiated PQC group ({}) when offered. Classical fallback also works ({}).",
            pqc_result.negotiated_group.as_deref().unwrap_or("unknown"),
            classical_result.negotiated_group.as_deref().unwrap_or("unknown"),
        )
    } else if pqc_used && !classical_works {
        "Server requires PQC — classical-only handshake failed. No fallback available.".to_string()
    } else if potential_downgrade {
        format!(
            "WARNING: Server chose classical group ({}) even though PQC was offered. \
             This may indicate a downgrade or server preference for classical algorithms.",
            pqc_result.negotiated_group.as_deref().unwrap_or("unknown"),
        )
    } else if !pqc_result.completed && classical_works {
        "PQC handshake failed but classical works — server may not support PQC key exchange".to_string()
    } else {
        "Unable to determine downgrade status".to_string()
    };

    let downgrade = DowngradeCheck {
        pqc_offered_and_used: pqc_used,
        classical_fallback_works: classical_works,
        potential_downgrade,
        details,
    };

    log::info!(
        "Handshake validation: downgrade check for {} — pqc_used={}, classical_fallback={}, potential_downgrade={}",
        target, pqc_used, classical_works, potential_downgrade
    );

    // Brief pause between probes to avoid triggering rate limiters
    std::thread::sleep(Duration::from_millis(500));

    // Handshake 3: TLS 1.2 fallback probe
    log::info!("Handshake validation: starting TLS 1.2 fallback probe for {}", target);

    let tls12_result = match build_tls12_client_config() {
        Ok(c) => {
            let result = do_handshake(&c, target, config.connection_timeout);
            log_handshake_result("TLS 1.2", target, &result);
            result
        }
        Err(e) => {
            log::warn!("Handshake validation: could not build TLS 1.2 config: {}", e);
            failed_validation(format!("Failed to build TLS 1.2 config: {}", e))
        }
    };

    HandshakeResult {
        pqc: pqc_result,
        classical: classical_result,
        tls12: tls12_result,
        downgrade,
    }
}

/// Log the result of a handshake probe.
fn log_handshake_result(label: &str, target: &Target, result: &HandshakeValidation) {
    log::info!(
        "Handshake validation: {} handshake {} for {} (cipher={}, group={})",
        label,
        if result.completed { "completed" } else { "failed" },
        target,
        result.negotiated_cipher_suite.as_deref().unwrap_or("none"),
        result.negotiated_group.as_deref().unwrap_or("none"),
    );
}
