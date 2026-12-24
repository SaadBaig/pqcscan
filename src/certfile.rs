//! Offline certificate-file scanning.
//!
//! Reads PEM or DER X.509 certificate files from disk and runs a quantum-risk assessment on
//! each certificate found. No network connection is opened — this is purely local analysis.

use crate::handshake::parse_certificate_der;
use crate::hndl;
use crate::scan::{Scan, ScanResult, ScanType};
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};

/// Files larger than this are skipped — a certificate is never this big.
const MAX_FILE_BYTES: u64 = 2_000_000;
/// Extensions a directory walk treats as certificate files.
const CERT_EXTENSIONS: &[&str] = &["pem", "crt", "cer", "cert", "der"];

/// Scan the given file and directory paths and assess every certificate found.
/// Directories are walked recursively for certificate-like files; explicit file paths are
/// read regardless of extension.
pub fn cert_scan(paths: &[String]) -> Scan {
    let start_time = Utc::now();
    let mut results: Vec<ScanResult> = Vec::new();

    let mut files: Vec<PathBuf> = Vec::new();
    for p in paths {
        let path = Path::new(p);
        if path.is_dir() {
            collect_cert_files(path, &mut files);
        } else {
            // An explicit path is read even without a known extension, so the user gets a
            // clear error instead of silence.
            files.push(path.to_path_buf());
        }
    }

    for file in files {
        results.extend(scan_cert_file(&file));
    }

    if results.is_empty() {
        log::warn!("cert-scan: no certificate files found in the given path(s)");
    }

    Scan {
        results,
        start_time,
        end_time: Utc::now(),
        version: clap::crate_version!().to_string(),
        scan_type: ScanType::Cert,
    }
}

/// Recursively collect files with certificate-like extensions under `dir`.
fn collect_cert_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            log::warn!("cert-scan: cannot read directory {}: {}", dir.display(), e);
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else { continue };
        if file_type.is_dir() {
            // Recurse only into real directories. Symlinked directories are not followed, so a
            // symlink cycle cannot cause unbounded recursion.
            collect_cert_files(&path, out);
        } else if file_type.is_symlink() {
            // Follow a symlink only when it resolves to a regular file — directory trees such as
            // /etc/ssl/certs are built from links to real certificate files. Linked directories
            // are skipped to avoid cycles.
            if path.metadata().map(|m| m.is_file()).unwrap_or(false) && has_cert_extension(&path) {
                out.push(path);
            }
        } else if has_cert_extension(&path) {
            out.push(path);
        }
    }
}

fn has_cert_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| CERT_EXTENSIONS.contains(&ext.to_lowercase().as_str()))
        .unwrap_or(false)
}

/// Parse one file and return one result per certificate found. Unreadable or non-certificate
/// files yield a single errored result so the reason is visible.
fn scan_cert_file(path: &Path) -> Vec<ScanResult> {
    let display = path.display().to_string();
    log::debug!("cert-scan: reading {}", display);

    match path.metadata() {
        Ok(meta) if meta.len() > MAX_FILE_BYTES => {
            return vec![cert_error(&display, format!("file is larger than {MAX_FILE_BYTES} bytes; skipped"))];
        }
        Err(e) => return vec![cert_error(&display, format!("cannot read file: {e}"))],
        _ => {}
    }

    let data = match fs::read(path) {
        Ok(data) => data,
        Err(e) => return vec![cert_error(&display, format!("cannot read file: {e}"))],
    };

    let ders = extract_cert_ders(&data);
    if ders.is_empty() {
        return vec![cert_error(&display, "no X.509 certificate found in file".to_string())];
    }

    let multiple = ders.len() > 1;
    ders.into_iter()
        .enumerate()
        .map(|(index, der)| {
            // Name each certificate in a bundle so a chain is legible in the output.
            let label = if multiple {
                format!("{display} [cert {}]", index + 1)
            } else {
                display.clone()
            };
            assess_der(&label, &der)
        })
        .collect()
}

/// Pull DER certificate blocks from a file that may be PEM (one or more blocks) or raw DER.
fn extract_cert_ders(data: &[u8]) -> Vec<Vec<u8>> {
    // PEM if a BEGIN marker is present anywhere; otherwise treat the bytes as a single DER cert.
    if data.windows(10).any(|w| w == b"-----BEGIN") {
        x509_parser::pem::Pem::iter_from_buffer(data)
            .flatten()
            .filter(|pem| pem.label == "CERTIFICATE")
            .map(|pem| pem.contents)
            .collect()
    } else if data.first() == Some(&0x30) {
        // DER SEQUENCE tag.
        vec![data.to_vec()]
    } else {
        Vec::new()
    }
}

/// Parse one DER certificate and build its result with a quantum-risk assessment.
fn assess_der(label: &str, der: &[u8]) -> ScanResult {
    let info = parse_certificate_der(der);
    if info.key_type.is_none() && info.subject.is_none() {
        return cert_error(label, "could not parse certificate".to_string());
    }

    let days_until_expiry = info
        .not_after
        .map(|ts| (ts - Utc::now().timestamp()) / 86400);

    let assessment = hndl::assess_cert_file_risk(
        info.key_type.as_deref(),
        info.key_bits,
        info.validity_days,
        days_until_expiry,
    );

    ScanResult::Cert {
        path: label.to_string(),
        error: None,
        subject: info.subject,
        key_type: info.key_type,
        key_bits: info.key_bits,
        sig_algo: info.sig_algo,
        validity_days: info.validity_days,
        days_until_expiry,
        hndl_assessment: Some(assessment),
    }
}

fn cert_error(path: &str, error: String) -> ScanResult {
    ScanResult::Cert {
        path: path.to_string(),
        error: Some(error),
        subject: None,
        key_type: None,
        key_bits: None,
        sig_algo: None,
        validity_days: None,
        days_until_expiry: None,
        hndl_assessment: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A one-block "cert" whose base64 body decodes to the DER bytes [0x30,0x03,0x01,0x02,0x03].
    // extract_cert_ders only does PEM framing + base64 decode, so the body need not be a real
    // certificate for these parsing tests.
    const PEM_BLOCK: &str = "-----BEGIN CERTIFICATE-----\nMAMBAgM=\n-----END CERTIFICATE-----\n";

    #[test]
    fn extract_der_from_raw_der() {
        // Raw DER begins with the SEQUENCE tag 0x30 and is returned as a single block.
        let der = vec![0x30, 0x03, 0x01, 0x02, 0x03];
        let out = extract_cert_ders(&der);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], der);
    }

    #[test]
    fn extract_nothing_from_non_certificate_bytes() {
        assert!(extract_cert_ders(b"not a certificate at all").is_empty());
        assert!(extract_cert_ders(&[]).is_empty());
    }

    #[test]
    fn extract_single_pem_block() {
        let out = extract_cert_ders(PEM_BLOCK.as_bytes());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![0x30, 0x03, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn extract_multiple_pem_blocks_from_bundle() {
        let bundle = format!("{PEM_BLOCK}{PEM_BLOCK}{PEM_BLOCK}");
        assert_eq!(extract_cert_ders(bundle.as_bytes()).len(), 3);
    }

    #[test]
    fn non_certificate_pem_blocks_are_ignored() {
        let key = "-----BEGIN PRIVATE KEY-----\nMAMBAgM=\n-----END PRIVATE KEY-----\n";
        assert!(extract_cert_ders(key.as_bytes()).is_empty());
    }

    #[test]
    fn cert_extension_matching_is_case_insensitive() {
        assert!(has_cert_extension(Path::new("a/b/server.pem")));
        assert!(has_cert_extension(Path::new("CHAIN.CRT")));
        assert!(has_cert_extension(Path::new("leaf.cer")));
        assert!(has_cert_extension(Path::new("bundle.cert")));
        assert!(has_cert_extension(Path::new("raw.der")));
        assert!(!has_cert_extension(Path::new("notes.txt")));
        assert!(!has_cert_extension(Path::new("noextension")));
    }

    #[test]
    fn collect_walks_subdirs_and_filters_by_extension() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let base = std::env::temp_dir().join(format!("pqcscan_certtest_{}_{nanos}", std::process::id()));
        let sub = base.join("sub");
        fs::create_dir_all(&sub).expect("create temp test dir");
        fs::write(base.join("a.pem"), b"x").unwrap();
        fs::write(base.join("b.crt"), b"x").unwrap();
        fs::write(base.join("c.txt"), b"x").unwrap(); // ignored: wrong extension
        fs::write(sub.join("d.cer"), b"x").unwrap(); // found via recursion

        let mut found = Vec::new();
        collect_cert_files(&base, &mut found);

        let mut names: Vec<&str> = found
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap())
            .collect();
        names.sort_unstable();

        let _ = fs::remove_dir_all(&base); // best-effort cleanup

        assert_eq!(names, vec!["a.pem", "b.crt", "d.cer"]);
    }
}
