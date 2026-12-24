use std::sync::Arc;

use crate::config::Config;
use crate::handshake;
use crate::hndl;
use crate::scan::ScanResult;
use crate::utils::Target;

use anyhow::{anyhow, Result};
use byteorder::{NetworkEndian, ReadBytesExt, WriteBytesExt};
use rand::{rng, Rng};
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::tlsconstants::TlsAlerts;
use crate::utils::socket_create_and_connect;

#[derive(RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/support"]
#[include = "tls_groups.json"]
#[include = "tls_cipher_suites.json"]
#[include = "tls_sig_schemes.json"]
struct EmbeddedResources;

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct TlsGroup {
    group_id: u16,
    pqc: bool,
    hybrid: bool,
    pub obsolete: bool,
    #[allow(dead_code)]
    insecure: bool,
    #[allow(dead_code)]
    desc: String,
    #[allow(dead_code)]
    href: String,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct TlsCipherSuite {
    pub cipher_suite_id: u16,
    #[allow(dead_code)] // currently not used
    obsolete: bool,
    #[allow(dead_code)] // currently not used
    insecure: bool,
    #[allow(dead_code)] // currently not used
    desc: String,
    #[allow(dead_code)] // currently not used
    href: String,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct TlsSigScheme {
    pub sig_scheme_id: u16,
    #[allow(dead_code)] // currently not used
    obsolete: bool,
    #[allow(dead_code)] // currently not used
    insecure: bool,
    #[allow(dead_code)] // currently not used
    desc: String,
    #[allow(dead_code)] // currently not used
    href: String,
}

struct Extension {
    pub ext_type: u16,
    pub ext_len: u16,
    pub payload: Vec<u8>,
}

struct KeyShareEntry {
    group: u16,
    exchange_len: u16,
    exchange: Vec<u8>,
}

pub(crate) struct ServerHelloResult {
    pub(crate) negotiated_cipher_suite: u16,
    pub(crate) negotiated_version: u16,
    pub(crate) negotiated_group: Option<u16>,
    pub(crate) is_hello_retry_request: bool,
}

/// Outcome of probing a server with a single key-exchange group.
pub(crate) enum ProbeOutcome {
    /// Server accepted or HelloRetryRequest'd the offered group.
    Supported(ServerHelloResult),
    /// Server replied with a valid TLS alert — it speaks TLS but declined the offered group.
    /// Distinct from an error (no valid TLS record at all), which leaves PQC status undetermined.
    Rejected,
}

pub struct TlsConfig {
    pub default_port: u16,
    pub groups: HashMap<String, TlsGroup>,
    #[allow(dead_code)] // will be used in future
    pub cipher_suites: HashMap<String, TlsCipherSuite>,
    #[allow(dead_code)] // will be used in future
    pub sig_schemes: HashMap<String, TlsSigScheme>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsConfig {
    pub fn new() -> TlsConfig {
        TlsConfig {
            default_port: 443,
            groups: Self::load_groups(),
            cipher_suites: Self::load_cipher_suites(),
            sig_schemes: Self::load_sig_schemes(),
        }
    }

    fn load_groups() -> HashMap<String, TlsGroup> {
        let json_file = EmbeddedResources::get("tls_groups.json").unwrap();
        let json_data = std::str::from_utf8(json_file.data.as_ref()).unwrap();
        serde_json::from_str(json_data).unwrap()
    }

    fn load_cipher_suites() -> HashMap<String, TlsCipherSuite> {
        let json_file = EmbeddedResources::get("tls_cipher_suites.json").unwrap();
        let json_data = std::str::from_utf8(json_file.data.as_ref()).unwrap();
        serde_json::from_str(json_data).unwrap()
    }

    fn load_sig_schemes() -> HashMap<String, TlsSigScheme> {
        let json_file = EmbeddedResources::get("tls_sig_schemes.json").unwrap();
        let json_data = std::str::from_utf8(json_file.data.as_ref()).unwrap();
        serde_json::from_str(json_data).unwrap()
    }

    pub fn group_name_by_id(&self, id: u16) -> Option<String> {
        self.groups.iter()
            .find(|(_, g)| g.group_id == id)
            .map(|(name, _)| name.clone())
    }

    pub fn cipher_suite_name_by_id(&self, id: u16) -> Option<String> {
        self.cipher_suites.iter()
            .find(|(_, cs)| cs.cipher_suite_id == id)
            .map(|(name, _)| name.clone())
    }
}

impl KeyShareEntry {
    #![allow(dead_code)]
    pub fn new(group: u16, exchange: Vec<u8>) -> KeyShareEntry {
        let exchange_len = exchange.len() as u16;
        KeyShareEntry {
            group,
            exchange_len,
            exchange,
        }
    }
}

impl Extension {
    fn server_name(hostname: &str) -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];

        let hb = hostname.as_bytes();
        let hblen: u16 = hb.len().try_into()?;

        buf.write_u16::<NetworkEndian>(hblen + 3)?;
        buf.write_u8(0)?;
        buf.write_u16::<NetworkEndian>(hblen)?;
        buf.write_all(hb)?;

        Ok(Extension {
            ext_type: 0,
            ext_len: buf.len().try_into()?,
            payload: buf,
        })
    }

    fn supported_versions() -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];
        buf.write_u8(2)?;
        buf.write_u16::<NetworkEndian>(0x0304)?; /* TLS 1.3 */
        Ok(Extension {
            ext_type: 43,
            ext_len: 3,
            payload: buf,
        })
    }

    fn record_size_limit(limit: u16) -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];
        buf.write_u16::<NetworkEndian>(limit)?;
        Ok(Extension {
            ext_type: 28,
            ext_len: 2,
            payload: buf,
        })
    }

    fn supported_groups(groups: Vec<u16>) -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];
        let g_len: u16 = (groups.len() * 2).try_into()?;
        buf.write_u16::<NetworkEndian>(g_len)?;
        for group in groups {
            buf.write_u16::<NetworkEndian>(group)?;
        }
        Ok(Extension {
            ext_type: 10,
            ext_len: buf.len().try_into()?,
            payload: buf,
        })
    }

    fn signature_algorithms(algos: Vec<u16>) -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];
        let ha_len: u16 = (algos.len() * 2).try_into()?;
        buf.write_u16::<NetworkEndian>(ha_len)?;
        for algo in algos {
            buf.write_u16::<NetworkEndian>(algo)?;
        }
        Ok(Extension {
            ext_type: 13,
            ext_len: buf.len().try_into()?,
            payload: buf,
        })
    }

    fn empty_extension(ext_type: u16) -> Result<Extension> {
        let buf: Vec<u8> = vec![];
        Ok(Extension {
            ext_type,
            ext_len: 0,
            payload: buf,
        })
    }

    fn signed_certificate_timestamp() -> Result<Extension> {
        Self::empty_extension(18)
    }

    fn extended_master_secret() -> Result<Extension> {
        Self::empty_extension(23)
    }

    fn compress_certificate() -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];
        buf.write_u8(6)?;
        buf.write_u16::<NetworkEndian>(0x1)?; /* zlib */
        buf.write_u16::<NetworkEndian>(0x2)?; /* brotli */
        buf.write_u16::<NetworkEndian>(0x3)?; /* zstd */

        Ok(Extension {
            ext_type: 27,
            ext_len: buf.len().try_into()?,
            payload: buf,
        })
    }

    fn renegotiation_info() -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];
        buf.write_u8(0)?;

        Ok(Extension {
            ext_type: 65281,
            ext_len: buf.len().try_into()?,
            payload: buf,
        })
    }

    fn ec_point_formats() -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];
        buf.write_u8(1)?;
        buf.write_u8(0)?;

        Ok(Extension {
            ext_type: 11,
            ext_len: buf.len().try_into()?,
            payload: buf,
        })
    }

    fn status_request() -> Result<Extension> {
        /*
         * Default is to ask for status_request of:
         * - OCSP certificate status: OCSP (1)
         * - Responder ID list length: 0
         * - Request Extensions Length: 0
         */
        Ok(Extension {
            ext_type: 5,
            ext_len: 5,
            payload: vec![1, 0, 0, 0, 0],
        })
    }

    fn key_share(keyshares: &[KeyShareEntry]) -> Result<Extension> {
        let mut buf: Vec<u8> = vec![];

        let mut keyshare_len: u16 = 0;
        for keyshare in keyshares {
            keyshare_len = keyshare_len + keyshare.exchange_len + 4;
        }

        buf.write_u16::<NetworkEndian>(keyshare_len)?;
        for keyshare in keyshares {
            buf.write_u16::<NetworkEndian>(keyshare.group)?;
            buf.write_u16::<NetworkEndian>(keyshare.exchange_len)?;
            buf.write_all(&keyshare.exchange)?;
        }

        Ok(Extension {
            ext_type: 51,
            ext_len: buf.len().try_into()?,
            payload: buf,
        })
    }
}

pub struct ClientHelloBuilder {
    legacy_version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    compression_methods: Vec<u8>,
    extensions_len: u16,
    extensions: Vec<Extension>,
}

impl ClientHelloBuilder {
    fn new() -> ClientHelloBuilder {
        let mut random: [u8; 32] = [0; 32];
        rng().fill(&mut random[..]);

        /*
          generate 32 bytes of random session id data. In TLS 1.3 session
          resume works via PSK (pre-shared keys), but this keeps some annoying middleware
          kboxes of our back as it will "disguise" 1.3 sessions as resumed 1.2 sessions.
        */
        const SESSION_ID_LEN: usize = 32;
        let mut session_id: [u8; SESSION_ID_LEN] = [0; SESSION_ID_LEN];
        rng().fill(&mut session_id);

        ClientHelloBuilder {
            legacy_version: 0x0303,
            random,
            session_id: session_id.to_vec(),
            cipher_suites: Vec::new(),
            compression_methods: Vec::new(),
            extensions_len: 0,
            extensions: Vec::new(),
        }
    }

    fn to_buf(&self) -> Result<Vec<u8>> {
        let mut buf: Vec<u8> = vec![];

        buf.write_u16::<NetworkEndian>(self.legacy_version)?;
        buf.write_all(&self.random)?;
        buf.write_u8(self.session_id.len().try_into()?)?;
        buf.write_all(&self.session_id)?;

        let cslen: u16 = (self.cipher_suites.len() * 2).try_into()?;
        buf.write_u16::<NetworkEndian>(cslen)?;
        for cs in &self.cipher_suites {
            buf.write_u16::<NetworkEndian>(*cs)?;
        }

        buf.write_u8(self.compression_methods.len().try_into()?)?;
        for cm in &self.compression_methods {
            buf.write_u8(*cm)?;
        }

        buf.write_u16::<NetworkEndian>(self.extensions_len)?;
        for ext in &self.extensions {
            buf.write_u16::<NetworkEndian>(ext.ext_type)?;
            buf.write_u16::<NetworkEndian>(ext.ext_len)?;
            buf.write_all(&ext.payload)?;
        }

        let buflen: u16 = buf.len().try_into()?;

        let mut preamble: Vec<u8> = vec![];
        preamble.write_u8(22)?;
        preamble.write_u16::<NetworkEndian>(0x0301)?;
        preamble.write_u16::<NetworkEndian>(buflen + 4)?;
        preamble.write_u8(1)?; /* Client Hello */
        preamble.write_u8(0)?;
        preamble.write_u16::<NetworkEndian>(buflen)?;
        preamble.write_all(&buf)?;

        Ok(preamble)
    }

    fn add_extension(&mut self, extension: Extension) {
        self.extensions_len = self.extensions_len + extension.ext_len + 4;
        self.extensions.push(extension);
    }

    fn add_compression_method(&mut self, method: u8) {
        self.compression_methods.push(method);
    }

    fn add_cipher_suite(&mut self, cipher_suite: u16) {
        self.cipher_suites.push(cipher_suite);
    }
}

fn tls_connect_with_group(
    stream: &mut TcpStream,
    host: &str,
    group: u16,
    group_name: &str,
    config: &Arc<Config>,
) -> Result<ProbeOutcome> {
    log::trace!("TLS: attempting handshake with group {}", group_name);

    // Load cipher suites from JSON configuration
    let ciphers: Vec<u16> = config
        .tls_config
        .cipher_suites
        .values()
        .map(|cs| cs.cipher_suite_id)
        .collect();

    let groups = vec![group];

    // Load signature schemes from JSON configuration
    let sigschemes: Vec<u16> = config
        .tls_config
        .sig_schemes
        .values()
        .map(|ss| ss.sig_scheme_id)
        .collect();

    let keyshares: Vec<KeyShareEntry> = vec![];

    let mut chb = ClientHelloBuilder::new();
    for cipher in ciphers {
        chb.add_cipher_suite(cipher);
    }
    chb.add_compression_method(0);
    chb.add_extension(Extension::server_name(host)?);
    chb.add_extension(Extension::supported_versions()?);
    chb.add_extension(Extension::signature_algorithms(sigschemes)?);
    chb.add_extension(Extension::status_request()?);
    chb.add_extension(Extension::supported_groups(groups)?);
    chb.add_extension(Extension::key_share(&keyshares)?);
    chb.add_extension(Extension::record_size_limit(16385)?);
    chb.add_extension(Extension::signed_certificate_timestamp()?);
    chb.add_extension(Extension::extended_master_secret()?);
    chb.add_extension(Extension::compress_certificate()?);
    chb.add_extension(Extension::renegotiation_info()?);
    chb.add_extension(Extension::ec_point_formats()?);

    log::trace!("TLS: sending ClientHello");
    stream.write_all(&chb.to_buf()?)?;

    log::trace!("TLS: waiting for ServerHello");
    // Read the 5-byte TLS record header, then exactly the record body, so a ServerHello split
    // across TCP segments is reassembled rather than parsed against uninitialized padding.
    let mut tls_header = [0u8; 5];
    stream.read_exact(&mut tls_header)?;
    let record_len = u16::from_be_bytes([tls_header[3], tls_header[4]]) as usize;
    if record_len > 16384 {
        return Err(anyhow!("TLS record length {record_len} exceeds the 16384-byte maximum"));
    }
    let mut record_body = vec![0u8; record_len];
    stream.read_exact(&mut record_body)?;
    log::trace!("TLS: received record header + {} byte body", record_len);
    let mut full_record = Vec::with_capacity(5 + record_len);
    full_record.extend_from_slice(&tls_header);
    full_record.extend_from_slice(&record_body);

    parse_server_hello(&full_record)
}

/// Parse an assembled TLS record (5-byte header followed by its body) into a `ProbeOutcome`.
/// Split out from `tls_connect_with_group` so the ServerHello/alert parsing can be unit-tested
/// without a live socket.
pub(crate) fn parse_server_hello(full_record: &[u8]) -> Result<ProbeOutcome> {
    let mut cursor = Cursor::new(full_record);

    let content_type = cursor.read_u8()?;

    if content_type == 0x16 {
        /* TLS Handshake message received */
        let version = cursor.read_u16::<NetworkEndian>()?;
        if version != 0x0303 {
            return Err(anyhow!("Expected TLS 1.2 (0x0303) version number"));
        }
        let record_length = cursor.read_u16::<NetworkEndian>()?;
        let handshake_type = cursor.read_u8()?;
        if handshake_type != 0x2 {
            return Err(anyhow!("Expected Server Hello as first record"));
        }
        let handshake_length = cursor.read_u24::<NetworkEndian>()?;
        if handshake_length + 4 != record_length as u32 {
            return Err(anyhow!("record length != handshake length + 4"));
        }
        let version = cursor.read_u16::<NetworkEndian>()?;
        if version != 0x0303 {
            return Err(anyhow!("Expected TLS 1.2 (0x0303) version number"));
        }
        let mut server_random = [0u8; 32];
        cursor.read_exact(&mut server_random)?;

        // RFC 8446 Section 4.1.3: HelloRetryRequest uses a special sentinel random value
        const HRR_RANDOM: [u8; 32] = [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
            0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
            0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
        ];
        let is_hello_retry_request = server_random == HRR_RANDOM;
        if is_hello_retry_request {
            log::info!("TLS: received HelloRetryRequest (not a real ServerHello)");
        }
        let session_id_len = cursor.read_u8()? as i64;
        cursor.seek(SeekFrom::Current(session_id_len))?;
        let negotiated_cipher_suite = cursor.read_u16::<NetworkEndian>()?;
        let _compression = cursor.read_u8()?;
        let extensions_length = cursor.read_u16::<NetworkEndian>()?;
        let extensions_end = cursor.position() + extensions_length as u64;

        let mut negotiated_version: u16 = 0;
        let mut negotiated_group: Option<u16> = None;

        while cursor.position() < extensions_end {
            let ext_type = cursor.read_u16::<NetworkEndian>()?;
            let ext_len = cursor.read_u16::<NetworkEndian>()?;

            match ext_type {
                43 => {
                    // supported_versions — single u16
                    negotiated_version = cursor.read_u16::<NetworkEndian>()?;
                }
                51 => {
                    // key_share — first u16 is the selected group
                    negotiated_group = Some(cursor.read_u16::<NetworkEndian>()?);
                    // skip the rest (key exchange length + key exchange data)
                    let remaining = ext_len as i64 - 2;
                    if remaining > 0 {
                        cursor.seek(SeekFrom::Current(remaining))?;
                    }
                }
                _ => {
                    // skip unknown extensions
                    cursor.seek(SeekFrom::Current(ext_len as i64))?;
                }
            }
        }
        log::trace!("TLS: ServerHello handshake successful");
        Ok(ProbeOutcome::Supported(ServerHelloResult {
            negotiated_cipher_suite,
            negotiated_version,
            negotiated_group,
            is_hello_retry_request,
        }))
    } else if content_type == 0x15 {
        log::trace!("TLS: received Alert message");
        /* TLS Alert record received*/
        let version = cursor.read_u16::<NetworkEndian>()?;
        if version != 0x0303 {
            return Err(anyhow!("Expected TLS 1.2 (0x0303) version number"));
        }
        let length = cursor.read_u16::<NetworkEndian>()?;
        if length != 0x2 {
            return Err(anyhow!("Expected TLS Alert record length of 2"));
        }
        let level = cursor.read_u8()?;
        let desc = cursor.read_u8()?;
        let reason = TlsAlerts.get(&desc).copied().unwrap_or("unknown alert");
        log::trace!("TLS: alert level={} desc={:#04x} ({})", level, desc, reason);
        // A well-formed alert means the server spoke TLS and declined our offer: a determinate
        // rejection, not an undetermined/unreachable result.
        Ok(ProbeOutcome::Rejected)
    } else {
        Err(anyhow!("Unexpected TLS content type != [0x15, 0x16]"))
    }
}

pub async fn tls_scan_target(
    config: &Arc<Config>,
    target: &Target,
    hybrid_algos_only: bool,
    scan_nonpqc_algos: bool,
    validate_handshake_flag: bool,
) -> ScanResult {
    log::debug!("TLS scan: starting scan of {}", target);

    let mut pqc_supported = false;
    let mut pqc_algos: Vec<String> = vec![];
    let mut hybrid_algos: Vec<String> = vec![];
    let mut nonpqc_algos: Vec<String> = vec![];
    // Representative negotiated parameters. Each probe offers exactly one group, so every probe
    // "negotiates" whatever we offered; without a priority the reported values would just reflect
    // whichever group happened to be probed last (HashMap order). Keep the highest-priority
    // probe's result instead — a PQC group (priority 2) outranks a classical one (priority 1).
    let mut last_negotiated_cipher_suite: Option<String> = None;
    let mut last_negotiated_group: Option<String> = None;
    let mut last_negotiated_version: Option<String> = None;
    let mut last_is_hello_retry_request: bool = false;
    let mut negotiated_priority: u8 = 0;
    // True once any probe gets a valid TLS response (ServerHello/HRR or alert). If this stays
    // false after a successful TCP connect, the server refused every probe and PQC is undetermined.
    let mut tls_responded = false;

    // Build list of groups to test from the configuration
    let mut groups_to_test: Vec<(String, &TlsGroup)> = vec![];

    for (name, group) in &config.tls_config.groups {
        // If hybrid_algos_only is set, only test hybrid algorithms
        if hybrid_algos_only && !group.hybrid {
            continue;
        }
        // Only test PQC algorithms
        if group.pqc {
            groups_to_test.push((name.clone(), group));
        } else if scan_nonpqc_algos {
            // If scan_nonpqc_algos is set, also test non-PQC algorithms
            groups_to_test.push((name.clone(), group));
        }
    }

    // Probe in a deterministic order (the source is a HashMap) so the representative negotiated
    // values and the reported algorithm lists do not vary run to run.
    groups_to_test.sort_by(|a, b| a.0.cmp(&b.0));

    log::debug!(
        "TLS scan: testing {} group(s) on {}",
        groups_to_test.len(),
        target
    );

    let mut addr: Option<String> = None;

    for (group_name, group_info) in groups_to_test {
        log::trace!("TLS scan: testing group {} on {}", group_name, target);
        let (_addr, stream) = match socket_create_and_connect(target, config.connection_timeout).await {
            Ok(result) => result,
            Err(err) => {
                let err_msg = err.to_string();
                log::warn!("TLS scan: connection failed for {} - {}", target, err_msg);
                return ScanResult::Tls {
                    targetspec: target.clone(),
                    addr: None,
                    error: Some(err_msg),
                    pqc_supported: false,
                    pqc_algos: None,
                    hybrid_algos: None,
                    nonpqc_algos: None,
                    negotiated_cipher_suite: None,
                    negotiated_group: None,
                    negotiated_version: None,
                    is_hello_retry_request: false,
                    indeterminate: false,
                    handshake_pqc: None,
                    handshake_classical: None,
                    handshake_tls12: None,
                    downgrade_check: None,
                    hndl_assessment: None,
                };
            }
        };
        if addr.is_none() {
            addr = Some(_addr.to_string());
            log::debug!("TLS scan: connected to {} ({})", target, _addr);
        }
        let mut stream = match stream.into_std() {
            Ok(s) => s,
            Err(e) => {
                log::warn!(
                    "TLS scan: {} could not convert socket to a blocking stream for group {} - {}",
                    target, group_name, e
                );
                continue;
            }
        };
        if let Err(e) = stream.set_nonblocking(false) {
            log::warn!(
                "TLS scan: {} could not set socket to blocking mode for group {} - {}",
                target, group_name, e
            );
            continue;
        }
        let res = stream.set_read_timeout(Some(Duration::from_secs(config.read_timeout)));
        if res.is_err() {
            log::warn!(
                "Error while setting read timeout for socket to {0}s",
                config.read_timeout
            );
        } else {
            log::trace!("Set read timeout for socket to {0}s", config.read_timeout);
        }

        let ret = tls_connect_with_group(
            &mut stream,
            &target.host,
            group_info.group_id,
            &group_name,
            config,
        );
        match ret {
            Ok(ProbeOutcome::Supported(result)) => {
                tls_responded = true;
                if result.is_hello_retry_request {
                    log::info!(
                        "TLS scan: {} sent HelloRetryRequest for group {} (server supports but needs key share)",
                        target, group_name
                    );
                }
                // Per-probe negotiated values — this probe offered exactly `group_name`.
                let probe_cipher = config.tls_config
                    .cipher_suite_name_by_id(result.negotiated_cipher_suite)
                    .or_else(|| Some(format!("unknown(0x{:04x})", result.negotiated_cipher_suite)));
                let probe_group = result.negotiated_group.map(|g| {
                    config.tls_config.group_name_by_id(g)
                        .unwrap_or_else(|| format!("unknown(0x{:04x})", g))
                });
                let probe_version = Some(format!("0x{:04x}", result.negotiated_version));

                log::info!(
                    "TLS scan: {} negotiated cipher={}, group={}, version={}",
                    target,
                    probe_cipher.as_deref().unwrap_or("none"),
                    probe_group.as_deref().unwrap_or("none"),
                    probe_version.as_deref().unwrap_or("none"),
                );

                // Keep this probe as the representative only if its group outranks the best so far,
                // so `negotiated_*` reflects a deliberate choice rather than the last group probed:
                // a current PQC group is preferred over a deprecated one, and any PQC over classical.
                let probe_priority = if group_info.pqc {
                    if group_info.obsolete { 2u8 } else { 3u8 }
                } else {
                    1u8
                };
                if probe_priority > negotiated_priority {
                    negotiated_priority = probe_priority;
                    last_negotiated_cipher_suite = probe_cipher;
                    last_negotiated_group = probe_group;
                    last_negotiated_version = probe_version;
                    last_is_hello_retry_request = result.is_hello_retry_request;
                }

                // Validate: negotiated group should match what we offered
                if let Some(neg_group) = result.negotiated_group {
                    if neg_group != group_info.group_id {
                        log::warn!(
                            "TLS scan: {} protocol violation - offered group {} (0x{:04x}) but server negotiated 0x{:04x}",
                            target, group_name, group_info.group_id, neg_group
                        );
                    }
                }

                // Validate: negotiated version should be TLS 1.3 (0x0304) since we only offer that
                if result.negotiated_version != 0x0304 {
                    log::warn!(
                        "TLS scan: {} unexpected negotiated version 0x{:04x} (expected TLS 1.3 / 0x0304)",
                        target, result.negotiated_version
                    );
                }

                // Validate: negotiated cipher suite should be one we offered
                if config.tls_config.cipher_suite_name_by_id(result.negotiated_cipher_suite).is_none() {
                    log::warn!(
                        "TLS scan: {} negotiated cipher suite 0x{:04x} was not in our offered set",
                        target, result.negotiated_cipher_suite
                    );
                }

                if group_info.pqc && !group_info.hybrid {
                    log::info!(
                        "TLS scan: {} supports PQC algorithm: {}",
                        target,
                        group_name
                    );
                    pqc_supported = true;
                    pqc_algos.push(group_name.clone());
                } else if group_info.pqc {
                    log::info!(
                        "TLS scan: {} supports hybrid PQC algorithm: {}",
                        target,
                        group_name
                    );
                    pqc_supported = true;
                    hybrid_algos.push(group_name.clone());
                } else {
                    log::info!(
                        "TLS scan: {} supports non-PQC algorithm: {}",
                        target,
                        group_name
                    );
                    nonpqc_algos.push(group_name.clone());
                }
            }
            Ok(ProbeOutcome::Rejected) => {
                // Server spoke TLS and declined this group — reachable and determinate.
                tls_responded = true;
                log::trace!("TLS scan: {} rejected group {} via TLS alert", target, group_name);
            }
            Err(e) => {
                log::trace!(
                    "TLS scan: {} no TLS response for {} - {}",
                    target,
                    group_name,
                    e
                );
            }
        }
    }

    log::debug!(
        "TLS scan: finished scanning {} (PQC supported: {})",
        target,
        pqc_supported
    );

    // TCP connected but no probe produced a valid TLS response: the raw byte probe was refused.
    // Fall back to a realistic rustls handshake (unless full validation is already running), which
    // gets past CDN/WAF fingerprint filters that drop pqcscan's minimal ClientHello. Only fires
    // for hosts the raw probe could not resolve, so it does not add connections elsewhere.
    let mut indeterminate = addr.is_some() && !tls_responded;
    if indeterminate && !validate_handshake_flag {
        log::info!("TLS scan: {} indeterminate from raw probe — trying rustls fallback", target);
        let config_clone = config.clone();
        let target_clone = target.clone();
        let resolution = tokio::task::block_in_place(move || {
            handshake::resolve_via_handshake(&config_clone, &target_clone)
        });
        match resolution {
            handshake::FallbackResolution::PqcSupported(group) => {
                log::info!("TLS scan: {} rustls fallback resolved PQC support ({})", target, group);
                pqc_supported = true;
                if handshake::is_hybrid_pqc_group(&group) {
                    hybrid_algos.push(group);
                } else {
                    pqc_algos.push(group);
                }
                indeterminate = false;
            }
            handshake::FallbackResolution::NoPqc => {
                log::info!("TLS scan: {} rustls fallback resolved: reachable, no PQC", target);
                indeterminate = false;
            }
            handshake::FallbackResolution::Unreachable => {
                log::info!(
                    "TLS scan: {} reachable over TCP but no handshake completed — undetermined",
                    target
                );
            }
        }
    }

    // Run full handshake validation if requested (on a blocking thread to avoid
    // starving the tokio async runtime with synchronous TLS I/O)
    let (handshake_pqc, handshake_classical, handshake_tls12, downgrade_check, hndl_assessment) =
        if validate_handshake_flag {
            let config_clone = config.clone();
            let target_clone = target.clone();
            let pqc_supported_val = pqc_supported;

            let result = tokio::task::block_in_place(move || {
                let hs_result =
                    handshake::validate_handshake(&config_clone, &target_clone);

                let hndl_input = hndl::HndlInput {
                    pqc_supported: pqc_supported_val,
                    handshake_pqc: Some(&hs_result.pqc),
                    handshake_classical: Some(&hs_result.classical),
                    handshake_tls12: Some(&hs_result.tls12),
                    downgrade_check: Some(&hs_result.downgrade),
                    cert_key_type: hs_result.pqc
                        .peer_certificate_key_type
                        .as_deref()
                        .or(hs_result.classical.peer_certificate_key_type.as_deref())
                        .or(hs_result.tls12.peer_certificate_key_type.as_deref()),
                    cert_key_bits: hs_result.pqc
                        .peer_certificate_key_bits
                        .or(hs_result.classical.peer_certificate_key_bits)
                        .or(hs_result.tls12.peer_certificate_key_bits),
                    cert_validity_days: hs_result.pqc
                        .peer_certificate_validity_days
                        .or(hs_result.classical.peer_certificate_validity_days)
                        .or(hs_result.tls12.peer_certificate_validity_days),
                };
                let assessment = hndl::assess_hndl_risk(&hndl_input);

                log::info!(
                    "Risk assessment for {}: {} — {}",
                    target_clone,
                    assessment.risk_level,
                    assessment.summary
                );

                (hs_result.pqc, hs_result.classical, hs_result.tls12, hs_result.downgrade, assessment)
            });

            (
                Some(result.0),
                Some(result.1),
                Some(result.2),
                Some(result.3),
                Some(result.4),
            )
        } else {
            (None, None, None, None, None)
        };

    // Detect client fingerprinting: if raw scanner confirmed TLS 1.3 works
    // but rustls handshakes failed with HandshakeFailure, the server is likely
    // rejecting non-browser TLS clients.
    let raw_confirmed_tls13 = last_negotiated_version.as_deref() == Some("0x0304");

    let handshake_pqc = handshake_pqc.map(|mut hs| {
        if !hs.completed && raw_confirmed_tls13 {
            if let Some(ref err) = hs.handshake_error {
                if err.contains("HandshakeFailure") {
                    hs.handshake_error = Some(
                        "Server supports TLS 1.3 (confirmed via probe) but rejected \
                         our PQC-only handshake — likely client fingerprinting or \
                         PQC groups not supported".to_string()
                    );
                }
            }
        }
        hs
    });

    let handshake_classical = handshake_classical.map(|mut hs| {
        if !hs.completed && raw_confirmed_tls13 {
            if let Some(ref err) = hs.handshake_error {
                if err.contains("HandshakeFailure") {
                    hs.handshake_error = Some(
                        "Server supports TLS 1.3 (confirmed via probe) but rejected \
                         our classical handshake — likely client fingerprinting \
                         blocking non-browser TLS clients".to_string()
                    );
                }
            }
        }
        hs
    });

    // Override downgrade details if fingerprinting detected
    let downgrade_check = downgrade_check.map(|mut dc| {
        if raw_confirmed_tls13 && !dc.pqc_offered_and_used && !dc.classical_fallback_works {
            dc.details = "Server supports TLS 1.3 (confirmed via raw probe) but \
                         rejected full handshake attempts — likely due to TLS client \
                         fingerprinting. PQC support status determined from raw probe only."
                .to_string();
        }
        dc
    });

    // In handshake-validation mode the quick-scan fallback does not run, so `indeterminate` still
    // reflects the raw probe. If any rustls handshake completed, the host is reachable and the
    // verdict is determinate — clear the flag so it cannot contradict the risk assessment.
    if validate_handshake_flag && indeterminate {
        let reached = [handshake_pqc.as_ref(), handshake_classical.as_ref(), handshake_tls12.as_ref()]
            .into_iter()
            .flatten()
            .any(|h| h.completed);
        if reached {
            indeterminate = false;
        }
    }

    ScanResult::Tls {
        targetspec: target.clone(),
        addr,
        error: None,
        pqc_supported,
        pqc_algos: Some(pqc_algos),
        hybrid_algos: Some(hybrid_algos),
        nonpqc_algos: Some(nonpqc_algos),
        negotiated_cipher_suite: last_negotiated_cipher_suite,
        negotiated_group: last_negotiated_group,
        negotiated_version: last_negotiated_version,
        is_hello_retry_request: last_is_hello_retry_request,
        indeterminate,
        handshake_pqc: handshake_pqc.map(Box::new),
        handshake_classical: handshake_classical.map(Box::new),
        handshake_tls12: handshake_tls12.map(Box::new),
        downgrade_check,
        hndl_assessment,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // HelloRetryRequest sentinel random from RFC 8446 §4.1.3.
    const HRR_RANDOM: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ];

    /// Assemble a minimal but well-formed TLS 1.3 ServerHello record carrying a
    /// supported_versions (TLS 1.3) and a key_share extension naming `group`.
    fn build_server_hello(cipher: u16, group: u16, random: [u8; 32]) -> Vec<u8> {
        // Extensions: supported_versions (43) = 0x0304, key_share (51) = selected group only.
        let mut ext = Vec::new();
        ext.extend([0x00, 0x2B]); // supported_versions type
        ext.extend([0x00, 0x02]); // length
        ext.extend([0x03, 0x04]); // TLS 1.3
        ext.extend([0x00, 0x33]); // key_share type
        ext.extend([0x00, 0x02]); // length (group only, no key payload)
        ext.extend(group.to_be_bytes());

        // Handshake body (everything after the 4-byte handshake header).
        let mut body = Vec::new();
        body.extend([0x03, 0x03]); // legacy_version
        body.extend(random); // 32-byte server random
        body.push(0x00); // session_id length 0
        body.extend(cipher.to_be_bytes());
        body.push(0x00); // compression method
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(&ext);

        let handshake_len = body.len() as u32; // fits comfortably in u24
        let record_len = handshake_len + 4;

        let mut rec = Vec::new();
        rec.push(0x16); // handshake content type
        rec.extend([0x03, 0x03]); // record version
        rec.extend((record_len as u16).to_be_bytes());
        rec.push(0x02); // ServerHello
        rec.extend(&handshake_len.to_be_bytes()[1..4]); // u24 handshake length
        rec.extend(&body);
        rec
    }

    #[test]
    fn parses_serverhello_group_cipher_version() {
        let rec = build_server_hello(0x1301, 0x11EC, [0xAB; 32]);
        match parse_server_hello(&rec).unwrap() {
            ProbeOutcome::Supported(r) => {
                assert_eq!(r.negotiated_cipher_suite, 0x1301);
                assert_eq!(r.negotiated_group, Some(0x11EC));
                assert_eq!(r.negotiated_version, 0x0304);
                assert!(!r.is_hello_retry_request);
            }
            ProbeOutcome::Rejected => panic!("expected Supported, got Rejected"),
        }
    }

    #[test]
    fn detects_hello_retry_request() {
        let rec = build_server_hello(0x1301, 0x11EC, HRR_RANDOM);
        match parse_server_hello(&rec).unwrap() {
            ProbeOutcome::Supported(r) => assert!(r.is_hello_retry_request),
            ProbeOutcome::Rejected => panic!("expected Supported, got Rejected"),
        }
    }

    #[test]
    fn alert_record_is_a_determinate_rejection() {
        // content_type 0x15, version 0x0303, length 2, fatal(2) handshake_failure(40).
        let rec = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        assert!(matches!(parse_server_hello(&rec), Ok(ProbeOutcome::Rejected)));
    }

    #[test]
    fn unknown_content_type_errors() {
        let rec = vec![0x99, 0x03, 0x03, 0x00, 0x00];
        assert!(parse_server_hello(&rec).is_err());
    }

    #[test]
    fn record_length_mismatch_errors() {
        let mut rec = build_server_hello(0x1301, 0x11EC, [0u8; 32]);
        // Corrupt the record length so handshake_length + 4 no longer matches it.
        rec[3] = 0xFF;
        rec[4] = 0xFF;
        assert!(parse_server_hello(&rec).is_err());
    }

    #[test]
    fn truncated_record_errors_without_panic() {
        // Header claims a ServerHello but the body is cut short: must error, never panic.
        let rec = vec![0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00];
        assert!(parse_server_hello(&rec).is_err());
    }
}
