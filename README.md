<p align="center">
  <img src="images/pqcscan.jpg" alt="...">
</p>


*Scan SSH/TLS servers for PQC support, validate real handshake behavior, and assess quantum risk*

> **Fork note:** This fork extends [pqcscan](https://github.com/anvilsecure/pqcscan) by Anvil Secure with full TLS handshake validation, downgrade attack detection, quantum risk assessment, X.509 certificate analysis, SSH weak key-exchange detection, and offline certificate-file scanning (`cert-scan`). It goes beyond checking what servers advertise to validating what they actually negotiate — and flags whether captured traffic is decryptable by a future quantum computer.

## Table of Contents

- [Installation](#installation)
- [Usage](#usage)
  - [Quick Scan](#quick-scan-advertisement-detection)
  - [Full Handshake Validation with Risk Assessment](#full-handshake-validation-with-risk-assessment)
  - [Scan Certificate Files](#scan-certificate-files)
  - [Example Output](#example-output)
  - [All Options](#all-options)
- [What PQCscan does](#what-pqcscan-does)
  - [Advertisement Detection](#advertisement-detection-default)
  - [Certificate File Scanning](#certificate-file-scanning-cert-scan)
  - [Full Handshake Validation](#full-handshake-validation---validate-handshake)
  - [Risk Assessment](#risk-assessment)
- [Validated PQC Algorithms](#validated-pqc-algorithms)
- [How It Works](#how-it-works)
- [Contributing](#contributing)

---

# Installation

## Binary Releases
Binary releases for Linux, macOS, and Windows are available on the [releases](https://github.com/anvilsecure/pqcscan/releases) page.

## Building from Source

Requires Rust 1.83 or later (for rustls compatibility).

```
git clone https://github.com/anvilsecure/pqcscan.git
cd pqcscan
cargo build --release
./target/release/pqcscan --help
```

---

# Usage

## Quick Scan (Advertisement Detection)

```bash
# Scan a single TLS target
pqcscan tls-scan -t cloudflare.com

# Scan a single SSH target
pqcscan ssh-scan -t github.com

# Scan from a target list with JSON output
pqcscan tls-scan -T targets.txt -o results.json
```

## Full Handshake Validation with Risk Assessment

```bash
pqcscan tls-scan -t cloudflare.com --validate-handshake
```

This performs three real handshakes, parses the server certificate, and produces a risk rating.

## Scan Certificate Files

Assess X.509 certificates on disk — no network connection is opened.

```bash
# Scan a single certificate (PEM or DER)
pqcscan cert-scan -p server.crt

# Scan a directory tree; .pem/.crt/.cer/.cert/.der files are discovered and multi-cert
# PEM bundles are split into their individual certificates
pqcscan cert-scan -p /etc/ssl/certs -o certs.json
```

Each certificate is parsed for key type, key size, signature algorithm, and validity, then
rated for quantum risk (RSA/ECDSA keys are quantum-forgeable; ML-DSA/SLH-DSA pass) and for
expiry (expired is critical, within 30 days is high).

## Example Output

```
$ pqcscan tls-scan -t cloudflare.com --validate-handshake

═══════════════════════════════════════════════════════════════
  PQCscan Summary
═══════════════════════════════════════════════════════════════

  Scanned cloudflare.com:443 in 1.86s

  ┌─ 🟡 Risk: MEDIUM — cloudflare.com:443
  │
  │  ✅ PQC Key Exchange:
  │        - X25519Kyber768Draft00 (deprecated)
  │        - X25519MLKEM768
  │
  │  ⚠️ Quantum-vulnerable key exchange algorithms:
  │        - ECDHE (TLS 1.2)
  │        - X25519 (TLS 1.3)
  │
  │  ⚠️ Quantum-vulnerable certificate algorithms:
  │        - ECDSA-P-256
  │
  │  🔧 Remediation:
  │     Key Exchange:
  │        - Disable X25519Kyber768Draft00 — use X25519MLKEM768
  │        - Plan TLS 1.2 deprecation per NIST SP 800-52 Rev. 2
  │
  │     Certificates:
  │        - Migrate to ML-DSA certificates for quantum-safe authentication
  └────────────────────────────────────────

═══════════════════════════════════════════════════════════════
```

Scanning a certificate file:

```
$ pqcscan cert-scan -p server.crt

═══════════════════════════════════════════════════════════════
  PQCscan Summary
═══════════════════════════════════════════════════════════════

  Scanned server.crt in 0.00s

  ┌─ 🟠 Risk: HIGH — server.crt (Certificate)
  │
  │  Subject:   rsa.example.com
  │  Key:       RSA (2048-bit)
  │  Signature: 1.2.840.113549.1.1.11
  │  Expiry:    in 364 day(s)
  │
  │  ⚠  RSA-2048 Certificate
  │
  │  ✅ Short-Lived Certificate
  │
  │  🔧 Remediation:
  │        - Migrate to an ML-DSA certificate for quantum-safe authentication
  └────────────────────────────────────────

═══════════════════════════════════════════════════════════════
```

## All Options

```
pqcscan --help
```

Key flags for `tls-scan`:
- `-t HOST:PORT` — single target (port 443 is default)
- `-T FILE` — target list (one per line, `#` comments supported)
- `-o FILE` — JSON output
- `--csv FILE` — CSV output
- `--xml FILE` — XML output
- `--report FILE` — HTML report output
- `--validate-handshake` — full handshake validation + risk assessment
- `--only-hybrid-algos` — limit to hybrid PQC algorithms
- `--test-nonpqc-algos` — also test classical groups
- `--num-threads N` — parallel scan threads (default: 8)

Key flags for `ssh-scan`:
- `-t HOST:PORT` — single target (port 22 is default)
- `-T FILE` — target list
- `-o FILE` — JSON output
- `--report FILE` — HTML report output
- `--num-threads N` — parallel scan threads (default: 8)

Key flags for `cert-scan`:
- `-p FILE|DIR` — certificate file or directory to scan (repeatable; directories are walked)
- `-o FILE` — JSON output

Verbose logging: `RUST_LOG=debug pqcscan tls-scan -t example.com --validate-handshake`

---

# What PQCscan does

**pqcscan** scans SSH and TLS servers for post-quantum cryptography support.

### Advertisement Detection (default)
Sends raw TLS ClientHello messages to probe which PQC key exchange groups a server accepts. Parses the ServerHello to extract the negotiated cipher suite, key exchange group, TLS version, and detects HelloRetryRequests (RFC 8446). For SSH, reads the server's `SSH_MSG_KEXINIT` to identify PQC KEX algorithms and to flag weak or quantum-vulnerable key exchange — SHA-1 exchanges and the small 768-bit (group1) and 2048-bit (group14) MODP groups that an attacker could downgrade to. Cipher, MAC, and host-key hygiene is out of scope by design; use a dedicated tool such as ssh-audit for that.

The raw ClientHello pqcscan sends is minimal and easy to fingerprint, so some CDNs and WAFs drop it without replying. When a target accepts the TCP connection but returns no valid TLS record to any probe, pqcscan retries once with a realistic, browser-like rustls handshake to resolve the status. A TLS quick scan therefore reports one of three states:

- **Yes** — at least one PQC key exchange group was accepted, via the raw probe or the fallback.
- **No** — a handshake completed but negotiated no PQC group.
- **Unknown** — the host is reachable over TCP but completed no handshake, even with the fallback.

The fallback runs only for the minority of hosts the raw probe cannot resolve, so it adds no extra connections for servers that answer normally. It is skipped under `--validate-handshake`, which already performs full rustls handshakes.

### Certificate File Scanning (`cert-scan`)
Reads X.509 certificates from PEM, DER, and multi-certificate PEM bundles (directories are walked for certificate files), with no network connection. Each certificate's key type, size, signature algorithm, and validity are extracted, then rated for quantum risk and for expiry. This is the same certificate analysis used during handshake validation, applied to files at rest — useful for auditing a certificate store or a build artifact.

### Full Handshake Validation (`--validate-handshake`)
Completes three real TLS handshakes per target using [rustls](https://github.com/rustls/rustls):

1. **PQC-only** (TLS 1.3) — offers only PQC key exchange groups; if the server doesn't support PQC, the handshake fails
2. **Classical-only** (TLS 1.3) — excludes all PQC groups to test fallback behavior
3. **TLS 1.2 probe** — tests whether the server accepts the legacy protocol

Each handshake goes through the full lifecycle: key exchange, encrypted extensions, certificate exchange, and Finished messages.

The handshakes intentionally accept any server certificate so pqcscan can inspect what was negotiated. It does **not** validate the certificate chain, hostname, or expiry during a network scan — "handshake completed" means the cryptography was exercised, not that a browser would trust the server. Certificate trust and other classical TLS hygiene are out of scope; use a tool such as testssl.sh for that.

### Risk Assessment
Compares handshake results to detect **downgrade attacks** (server chose classical when PQC was offered) and runs a quantum risk assessment. The overall rating uses a 5-tier severity scale:

| Rating | Icon | Meaning |
|---|---|---|
| CRITICAL | 🔴 | No PQC — all traffic is quantum-decryptable |
| HIGH | 🟠 | PQC advertised but not negotiated, or active downgrade risk |
| MEDIUM | 🟡 | PQC active, residual classical concerns (TLS 1.2 fallback, classical certificates) |
| LOW | 🟢 | PQC active, no TLS 1.2 fallback, minor concerns only |
| INFO | ✅ | Fully quantum-safe (PQC key exchange + ML-DSA certificate) |

X.509 certificates are parsed to extract key type (RSA, ECDSA-P-256, Ed25519), key size, and validity period. Certificate findings are capped at MEDIUM when PQC key exchange is active — cert forgery requires an active MitM, not passive harvest. SSH servers get their own risk assessment based on advertised KEX algorithms and classical fallback risk.

---

# Validated PQC Algorithms

The tool covers all NIST FIPS 203 (ML-KEM) key exchange variants deployed in TLS today:

| Algorithm | Type |
|---|---|
| ML-KEM-512 | Standalone |
| ML-KEM-768 | Standalone |
| ML-KEM-1024 | Standalone |
| X25519MLKEM768 | Hybrid (X25519 + ML-KEM-768) |
| SECP256R1MLKEM768 | Hybrid (P-256 + ML-KEM-768) |
| SECP384R1MLKEM1024 | Hybrid (P-384 + ML-KEM-1024) |

The tool also detects deprecated pre-FIPS Kyber draft algorithms and flags them with a migration warning:

| Algorithm | Type | Status |
|---|---|---|
| X25519Kyber768Draft00 | Hybrid (X25519 + Kyber-768) | ⚠️ Deprecated — migrate to X25519MLKEM768 |
| SecP256r1Kyber768Draft00 | Hybrid (P-256 + Kyber-768) | ⚠️ Deprecated — migrate to SECP256R1MLKEM768 |

For SSH, the tool identifies PQC KEX algorithms:

| Algorithm | Type |
|---|---|
| sntrup761x25519-sha512 | Hybrid (NTRU Prime + X25519) |
| mlkem768x25519-sha256 | Hybrid (ML-KEM-768 + X25519) |
| mlkem768nistp256-sha256 | Hybrid (ML-KEM-768 + P-256) |
| mlkem1024nistp384-sha384 | Hybrid (ML-KEM-1024 + P-384) |
| sntrup761-sha512 | Standalone (NTRU Prime) |

It also flags weak or non-post-quantum SSH key exchange that an attacker could downgrade to — SHA-1-based exchanges and the small `diffie-hellman-group1` (768-bit) and `diffie-hellman-group14` (2048-bit) MODP groups. Cipher, MAC, and host-key hygiene is intentionally left to dedicated tools such as ssh-audit.

For certificates, the tool recognizes PQC signature algorithms:

| Algorithm | Standard | Security Level |
|---|---|---|
| ML-DSA-44 | FIPS 204 | NIST Level 2 |
| ML-DSA-65 | FIPS 204 | NIST Level 3 |
| ML-DSA-87 | FIPS 204 | NIST Level 5 |
| SLH-DSA-SHA2-128s/f | FIPS 205 | NIST Level 1 |
| SLH-DSA-SHA2-192s/f | FIPS 205 | NIST Level 3 |
| SLH-DSA-SHA2-256s/f | FIPS 205 | NIST Level 5 |
| SLH-DSA-SHAKE-128s/f | FIPS 205 | NIST Level 1 |
| SLH-DSA-SHAKE-192s/f | FIPS 205 | NIST Level 3 |
| SLH-DSA-SHAKE-256s/f | FIPS 205 | NIST Level 5 |

Servers presenting PQC certificates receive no certificate vulnerability finding, enabling them to reach LOW or INFO risk ratings.

### Scope Note: TLS Signature Schemes

The tool advertises ML-DSA-44, ML-DSA-65, and ML-DSA-87 in its `signature_algorithms` TLS extension. This means servers with dual-cert configurations (classical + PQC) will present their ML-DSA certificate to pqcscan, and the tool will correctly identify it as quantum-safe. Servers without PQC certificates simply ignore the ML-DSA scheme IDs and serve their classical cert as usual.

---

# How It Works

The tool uses the following components:

**Raw byte scanner** (`src/tls.rs`) — Constructs TLS ClientHello messages from scratch using `byteorder`, sends them over TCP, and parses the ServerHello response byte by byte. This is how the original pqcscan works. It tests each PQC group individually by offering it as the only supported group and checking if the server accepts or rejects it.

**rustls-based validator** (`src/handshake.rs`) — Uses the [rustls](https://github.com/rustls/rustls) TLS library with [rustls-post-quantum](https://crates.io/crates/rustls-post-quantum) to complete real handshakes with actual key exchange. This validates that the server doesn't just accept PQC groups but actually completes the full cryptographic handshake with them. It also backs the default quick scan: when the raw byte probe gets no TLS response, pqcscan completes a rustls handshake here to resolve PQC support (Yes/No) instead of leaving it Unknown.

**Risk assessment engine** (`src/hndl.rs`) — Takes all collected data (PQC support, handshake results, TLS 1.2 fallback, certificate details, downgrade detection) and produces a severity-rated risk assessment. The same engine assesses SSH targets (weak and non-PQC key exchange) and certificate files.

**Certificate file reader** (`src/certfile.rs`) — Reads PEM, DER, and multi-certificate PEM bundles from disk, reusing the handshake validator's X.509 parser so a certificate at rest is rated the same way as one served over the wire.

---

# Contributing

The code is idiomatic Rust with zero warnings. Pull requests and issues are welcome.

The original pqcscan was created by Vincent Berg at [Anvil Secure](https://anvilsecure.com). This fork adds handshake validation, risk assessment, and related features.
