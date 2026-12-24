use crate::hndl;
use crate::scan::ScanResult;
use crate::utils::Target;
use crate::config::Config;
use anyhow::{anyhow, Result};
use byteorder::{BigEndian, ReadBytesExt};
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::io::{ErrorKind, Seek, SeekFrom};
use std::sync::Arc;
use tokio::net::TcpStream;

use crate::utils::socket_create_and_connect;

#[derive(RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/support"]
#[include = "kex_algos.json"]
struct EmbeddedResources;

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct KexAlgo {
    pqc: bool,
    broken: bool,
    #[allow(dead_code)]
    hybrid: Option<bool>,
    #[allow(dead_code)]
    desc: Option<String>,
    #[allow(dead_code)]
    href: Option<String>,
}

#[derive(Default)]
pub struct SshConfig {
    kex_algos: HashMap<String, KexAlgo>,
    pub default_port: u16,
}

impl SshConfig {
    pub fn new() -> SshConfig {
        SshConfig {
            kex_algos: Self::load_kex_algos(),
            default_port: 22,
        }
    }

    fn load_kex_algos() -> HashMap<String, KexAlgo> {
        let json_file = EmbeddedResources::get("kex_algos.json").unwrap();
        let json_data = std::str::from_utf8(json_file.data.as_ref()).unwrap();
        serde_json::from_str(json_data).unwrap()
    }
}

struct KexInitMsg {
    kex_algos: Vec<String>,
    #[allow(dead_code)]
    host_key_algos: Vec<String>,
}

fn parse_ssh_name_list(c: &mut Cursor<&Vec<u8>>) -> Result<Vec<String>> {
    let sz: usize = c.read_u32::<BigEndian>()?.try_into()?;

    // Bound the advertised length against the bytes actually left in the packet before
    // allocating, so a malformed or malicious KEXINIT cannot trigger a huge allocation or a
    // read past the buffer.
    let remaining = c.get_ref().len().saturating_sub(c.position() as usize);
    if sz > remaining {
        return Err(anyhow!(
            "SSH name-list length {sz} exceeds {remaining} bytes remaining in packet"
        ));
    }

    let mut buf = vec![0u8; sz];
    c.read_exact(&mut buf)?;
    let algo_str = String::from_utf8(buf)?;

    Ok(algo_str.split(',').map(str::to_string).collect())
}

fn parse_ssh_msg_kexinit(buf: &Vec<u8>) -> Result<KexInitMsg> {
    let bl: u32 = buf.len() as u32;
    if bl < 4 {
        return Err(anyhow!("less than 4 bytes in kexinit buf"));
    }
    let mut c = Cursor::new(buf);
    let pkt_size = c.read_u32::<BigEndian>()?;
    if bl - 4 < pkt_size {
        return Err(anyhow!("invalid packet length in kexinit buf"));
    }

    let padding_len: u64 = c.read_u8()?.into();

    /* check if SSH_MSG_KEXINIT (20) */
    let msg_type = c.read_u8()?;
    if msg_type != 20 {
        return Err(anyhow!("invalid SSH packet type"));
    }
    c.seek(SeekFrom::Current(16))?;

    let kex_algos = parse_ssh_name_list(&mut c)?;
    let srv_host_key_algos = parse_ssh_name_list(&mut c)?;
    // The remaining name-lists are parsed only to advance the cursor for the length check below;
    // cipher, MAC, compression, and language negotiation are out of pqcscan's scope.
    let _enc_algos_c2s = parse_ssh_name_list(&mut c)?;
    let _enc_algos_s2c = parse_ssh_name_list(&mut c)?;
    let _mac_algos_c2s = parse_ssh_name_list(&mut c)?;
    let _mac_algos_s2c = parse_ssh_name_list(&mut c)?;
    let _compress_algos_c2s = parse_ssh_name_list(&mut c)?;
    let _compress_algos_s2c = parse_ssh_name_list(&mut c)?;
    let _lang_c2s = parse_ssh_name_list(&mut c)?;
    let _lang_s2c = parse_ssh_name_list(&mut c)?;

    let end_of_pkt = c.position() + padding_len + 5;
    if bl as u64 != end_of_pkt {
        return Err(anyhow!("invalid SSH_KEXINIT packet"));
    }

    Ok(KexInitMsg {
        kex_algos,
        host_key_algos: srv_host_key_algos,
    })
}

/// Weak SSH key exchange: anything the algorithm table marks broken, SHA-1-based exchanges,
/// and the 768-bit (group1) and 2048-bit (group14) MODP groups. Key exchange is the one SSH
/// primitive that bears on post-quantum risk — it is the harvest-now-decrypt-later surface and
/// a downgrade target. Cipher, MAC, and host-key hygiene is left to tools like ssh-audit.
fn is_weak_kex(name: &str, broken: bool) -> bool {
    broken
        || name.ends_with("-sha1")
        || name.contains("group-exchange-sha1")
        || name.contains("group1-")
        || name.contains("group14")
}

async fn ssh_recv_kexinit(stream: &TcpStream) -> Result<KexInitMsg> {
    use tokio::time::{timeout, Duration};

    log::trace!("Receiving SSH_MSG_KEXINIT");

    let read_timeout = Duration::from_secs(10);

    let result = timeout(read_timeout, async {
        let mut buf = [0; 4096];
        loop {
            // Wait for the stream to become readable
            stream
                .readable()
                .await
                .map_err(|e| anyhow!("Stream not readable: {}", e))?;

            match stream.try_read(&mut buf) {
                Ok(0) => {
                    log::trace!("Zero bytes read. Connection closed.");
                    return Err(anyhow!("Connection closed"));
                }
                Ok(n) => {
                    log::trace!("Received {} bytes for KEXINIT", n);
                    return parse_ssh_msg_kexinit(&buf[0..n].to_vec());
                }
                /* try again if we get EAGAIN */
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    log::trace!("WouldBlock - will retry");
                    continue;
                }
                Err(e) => {
                    log::trace!("Error while trying to read kexinit: {}", e);
                    return Err(anyhow!("Read error: {}", e));
                }
            }
        }
    })
    .await;

    match result {
        Ok(Ok(msg)) => Ok(msg),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            log::debug!("Timeout waiting for SSH_MSG_KEXINIT");
            Err(anyhow!("Timeout waiting for SSH_MSG_KEXINIT"))
        }
    }
}

async fn ssh_echoback_idstring(stream: &TcpStream) -> Result<()> {
    /* read SSH identification string and just echo it back to the server so we are always
     * considered compatible. SSH servers MUST send an identification string starting with
     * "SSH-" as per RFC 4253 */

    use tokio::time::{timeout, Duration};

    let read_timeout = Duration::from_secs(5);

    let result = timeout(read_timeout, async {
        loop {
            let readable = stream.readable().await;
            if readable.is_err() {
                log::trace!("Stream not readable");
                return Err(anyhow!("Stream not readable"));
            }

            let mut buf = [0; 4096];
            match stream.try_read(&mut buf) {
                Ok(0) => {
                    log::trace!("Connection closed by peer");
                    return Err(anyhow!("Connection closed"));
                }
                Ok(n) => {
                    log::trace!("SSH: received {} bytes for ID string", n);

                    // Validate that this looks like an SSH server
                    // SSH identification string must start with "SSH-" (RFC 4253)
                    if n < 4 || !buf.starts_with(b"SSH-") {
                        let preview = String::from_utf8_lossy(&buf[0..n.min(50)]);
                        log::debug!("Not an SSH server - received: {:?}", preview);
                        return Err(anyhow!(
                            "Not an SSH server - identification string does not start with 'SSH-'"
                        ));
                    }

                    log::trace!("SSH: validated identification string starts with 'SSH-'");

                    stream
                        .writable()
                        .await
                        .map_err(|e| anyhow!("Stream not writable: {}", e))?;
                    let written = stream
                        .try_write(&buf[0..n])
                        .map_err(|e| anyhow!("Write failed: {}", e))?;
                    log::trace!("SSH: echoed back {} bytes", written);
                    return Ok(());
                }
                /* try again if we get EAGAIN */
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    continue;
                }
                Err(e) => {
                    log::trace!("Error reading ID string: {}", e);
                    return Err(anyhow!("Read error: {}", e));
                }
            }
        }
    })
    .await;

    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            log::debug!("Timeout waiting for SSH ID string");
            Err(anyhow!("Timeout waiting for SSH identification string"))
        }
    }
}

/// Build an errored SSH result with every algorithm field empty.
fn ssh_error_result(target: &Target, addr: Option<String>, error: String) -> ScanResult {
    ScanResult::Ssh {
        targetspec: target.clone(),
        addr,
        error: Some(error),
        pqc_supported: false,
        pqc_algos: None,
        nonpqc_algos: None,
        weak_kex: None,
        hndl_assessment: None,
    }
}

pub async fn ssh_scan_target(config: &Arc<Config>, target: &Target) -> ScanResult {
    log::debug!("SSH scan: connecting to {}", target);

    let (addr, stream) = match socket_create_and_connect(target, config.connection_timeout).await {
        Ok(result) => result,
        Err(err) => {
            let err_msg = err.to_string();
            log::warn!("SSH scan: connection failed for {} - {}", target, err_msg);
            return ssh_error_result(target, None, err_msg);
        }
    };
    log::debug!("SSH scan: connected to {} ({})", target, addr);

    match ssh_echoback_idstring(&stream).await {
        Ok(_) => {
            log::trace!("SSH scan: ID string exchanged with {}", target);
        }
        Err(e) => {
            log::warn!(
                "SSH scan: failed to exchange ID string with {} - {}",
                target,
                e
            );
            return ssh_error_result(
                target,
                Some(addr.to_string()),
                format!("Failed to exchange SSH ID string: {}", e),
            );
        }
    }

    let mut pqc_supported = false;
    let mut pqc_algos: Vec<String> = vec![];
    let mut nonpqc_algos: Vec<String> = vec![];
    let mut weak_kex: Vec<String> = vec![];

    match ssh_recv_kexinit(&stream).await {
        Err(e) => {
            log::warn!("SSH scan: unexpected response from {} - {}", target, e);
        }
        Ok(ki) => {
            log::debug!(
                "SSH scan: received KEXINIT from {}, {} algorithms advertised",
                target,
                ki.kex_algos.len()
            );
            let kex_algos = &config.ssh_config.kex_algos;

            for k in ki.kex_algos {
                // Skip SSH protocol extensions — these aren't KEX algorithms
                if k.starts_with("kex-strict-") || k.starts_with("ext-info-") {
                    log::trace!("SSH scan: skipping protocol extension {} on {}", k, target);
                    continue;
                }

                let known = kex_algos.get(&k);
                let broken = known.map(|a| a.broken).unwrap_or(false);
                if is_weak_kex(&k, broken) {
                    weak_kex.push(k.clone());
                }

                match known {
                    None => {
                        log::warn!("Unknown SSH algorithm {} found on {}", k, target);
                    }
                    Some(a) => {
                        if a.pqc {
                            log::info!("SSH scan: {} supports PQC algorithm: {}", target, k);
                            pqc_supported = true;
                            pqc_algos.push(k);
                        } else {
                            log::trace!("SSH scan: {} supports non-PQC algorithm: {}", target, k);
                            nonpqc_algos.push(k);
                        }
                    }
                }
            }
        }
    }

    log::debug!(
        "SSH scan: finished scanning {} (PQC supported: {}, weak kex: {})",
        target,
        pqc_supported,
        weak_kex.len(),
    );
    let assessment =
        hndl::assess_ssh_hndl_risk(pqc_supported, &pqc_algos, &nonpqc_algos, &weak_kex);
    log::info!(
        "SSH risk assessment for {}: {} — {}",
        target, assessment.risk_level, assessment.summary
    );

    ScanResult::Ssh {
        targetspec: target.clone(),
        addr: Some(addr.to_string()),
        error: None,
        pqc_supported,
        pqc_algos: Some(pqc_algos),
        nonpqc_algos: Some(nonpqc_algos),
        weak_kex: Some(weak_kex),
        hndl_assessment: Some(assessment),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_list_length_is_bounded() {
        // A length prefix larger than the bytes remaining must error — never allocate or panic.
        let data: Vec<u8> = vec![0xFF, 0xFF, 0xFF, 0xFF];
        let mut c = Cursor::new(&data);
        assert!(parse_ssh_name_list(&mut c).is_err());
    }

    #[test]
    fn name_list_truncated_length_errors() {
        // Fewer than four bytes for the length prefix must error, not panic.
        let data: Vec<u8> = vec![0x00, 0x01];
        let mut c = Cursor::new(&data);
        assert!(parse_ssh_name_list(&mut c).is_err());
    }

    #[test]
    fn weak_kex_flags_sha1_and_small_groups() {
        assert!(is_weak_kex("diffie-hellman-group1-sha1", true));
        assert!(is_weak_kex("diffie-hellman-group14-sha1", false));
        assert!(is_weak_kex("diffie-hellman-group14-sha256", false));
        assert!(is_weak_kex("diffie-hellman-group-exchange-sha1", false));
        // Strong exchanges, including larger MODP groups, are not flagged.
        assert!(!is_weak_kex("curve25519-sha256", false));
        assert!(!is_weak_kex("diffie-hellman-group16-sha512", false));
        assert!(!is_weak_kex("diffie-hellman-group18-sha512", false));
        assert!(!is_weak_kex("sntrup761x25519-sha512", false));
    }

    #[test]
    fn kexinit_parser_extracts_kex_and_host_keys() {
        // Build a minimal KEXINIT with the 10 name-lists SSH requires.
        let lists = [
            "curve25519-sha256",  // kex
            "ssh-ed25519",        // host keys
            "aes128-ctr",         // enc c2s
            "aes128-ctr",         // enc s2c
            "hmac-sha2-256",      // mac c2s
            "hmac-sha2-256",      // mac s2c
            "none",               // compress c2s
            "none",               // compress s2c
            "",                   // lang c2s
            "",                   // lang s2c
        ];
        let mut body = vec![20u8];
        body.extend([0u8; 16]); // cookie
        for name in lists {
            body.extend((name.len() as u32).to_be_bytes());
            body.extend(name.as_bytes());
        }
        body.extend([0u8, 0, 0, 0, 0]); // first_kex_packet_follows (1) + reserved (4)
        // Frame it as an SSH binary packet: length prefix, padding length, payload, padding.
        let padding = vec![0u8; 8];
        let mut packet = Vec::new();
        let packet_len = (body.len() + padding.len() + 1) as u32;
        packet.extend(packet_len.to_be_bytes());
        packet.push(padding.len() as u8);
        packet.extend(&body);
        packet.extend(&padding);

        let parsed = parse_ssh_msg_kexinit(&packet).unwrap();
        assert_eq!(parsed.kex_algos, vec!["curve25519-sha256"]);
        assert_eq!(parsed.host_key_algos, vec!["ssh-ed25519"]);
    }
}
