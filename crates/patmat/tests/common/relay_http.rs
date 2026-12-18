#![allow(dead_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, format_id, hex};
use patmat_core::transport::{
    RELAY_PROTOCOL_VERSION, RelayDescriptor, RelayRequestEnvelope, RelayResponseEnvelope,
    relay_request_signing_input,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn write_config_toml(state_dir: &Path, content: &str) {
    let cfg_dir = state_dir.join("config");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_path = cfg_dir.join("config.toml");
    fs::write(&cfg_path, content).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
}

pub fn now_utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn random_16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("CSPRNG");
    buf
}

pub fn new_relay_id() -> String {
    format_id(IdKind::Relay, random_16())
}

pub fn new_nonce() -> String {
    hex(&random_16())
}

pub fn decode_hex_32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64, "expected 64-char hex key, got len {}", s.len());
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
        let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

pub fn hmac_sha256_hex(key: &[u8; 32], message: &[u8]) -> String {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex(&outer.finalize())
}

pub fn read_relay_descriptor(runtime_dir: &Path) -> RelayDescriptor {
    let path = runtime_dir.join("relay").join("relay.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap()
}

pub fn sign_relay_envelope(env: &mut RelayRequestEnvelope, mac_key: &[u8; 32]) {
    let params_bytes = serde_json::to_vec(&env.params).unwrap();
    let params_sha = hex(&Sha256::digest(&params_bytes));
    let input = relay_request_signing_input(env, &params_sha);
    env.auth_mac = hmac_sha256_hex(mac_key, &input);
}

#[allow(clippy::too_many_arguments)]
pub fn build_signed_relay_envelope(
    desc: &RelayDescriptor,
    relay_id: String,
    nonce: String,
    client_kind: &str,
    method: &str,
    host: HostKind,
    pane_id: Option<String>,
    session_endpoint: Option<String>,
    created_at_ms: i64,
    expires_at_ms: i64,
    params: Value,
) -> RelayRequestEnvelope {
    let key = decode_hex_32(&desc.mac_key_hex);
    let mut env = RelayRequestEnvelope {
        version: RELAY_PROTOCOL_VERSION,
        relay_id,
        nonce,
        daemon_id: desc.daemon_id.clone(),
        client_kind: client_kind.to_string(),
        method: method.to_string(),
        host,
        pane_id,
        session_endpoint,
        created_at_ms,
        expires_at_ms,
        params,
        auth_mac: String::new(),
    };
    sign_relay_envelope(&mut env, &key);
    env
}

pub struct RelayLeaseHold {
    _file: File,
    path: PathBuf,
}

impl RelayLeaseHold {
    pub fn acquire(runtime_dir: &Path, relay_id: &str) -> Self {
        let leases_dir = runtime_dir.join("relay").join("leases");
        let tmp = leases_dir.join(format!(".tmp.test.{}", new_nonce()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .unwrap();
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "test flock failed");
        let target = leases_dir.join(format!("{relay_id}.lease"));
        fs::rename(&tmp, &target).unwrap();
        RelayLeaseHold {
            _file: file,
            path: target,
        }
    }
}

impl Drop for RelayLeaseHold {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn send_raw_relay_bytes(
    runtime_dir: &Path,
    relay_id: &str,
    bytes: &[u8],
    mode: u32,
    with_lease: bool,
    timeout: Duration,
) -> Option<RelayResponseEnvelope> {
    let _lease = with_lease.then(|| RelayLeaseHold::acquire(runtime_dir, relay_id));
    let req_dir = runtime_dir.join("relay").join("requests");
    let resp_path = runtime_dir
        .join("relay")
        .join("responses")
        .join(format!("{relay_id}.resp.json"));

    let tmp_req = req_dir.join(format!(".tmp.test.{}", new_nonce()));
    fs::write(&tmp_req, bytes).unwrap();
    fs::set_permissions(&tmp_req, fs::Permissions::from_mode(mode)).unwrap();
    let req_path = req_dir.join(format!("{relay_id}.req.json"));
    fs::rename(&tmp_req, &req_path).unwrap();

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if resp_path.exists() {
            let raw = fs::read_to_string(&resp_path).unwrap();
            let _ = fs::remove_file(&resp_path);
            return Some(serde_json::from_str(&raw).unwrap());
        }
        thread::sleep(Duration::from_millis(15));
    }
    None
}

pub fn send_relay_envelope(
    runtime_dir: &Path,
    env: &RelayRequestEnvelope,
    with_lease: bool,
    timeout: Duration,
) -> RelayResponseEnvelope {
    let bytes = serde_json::to_vec(env).unwrap();
    send_raw_relay_bytes(
        runtime_dir,
        &env.relay_id,
        &bytes,
        0o600,
        with_lease,
        timeout,
    )
    .unwrap_or_else(|| panic!("timed out waiting for relay response to {}", env.relay_id))
}

pub fn relay_residue_files(runtime_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for sub in ["requests", "responses", "leases"] {
        let dir = runtime_dir.join("relay").join(sub);
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.filter_map(Result::ok) {
                found.push(e.path());
            }
        }
    }
    found
}

pub fn wait_relay_dirs_empty(runtime_dir: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if relay_residue_files(runtime_dir).is_empty() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    relay_residue_files(runtime_dir).is_empty()
}

pub fn http_raw_exchange(addr: &str, raw_request: &[u8]) -> (u16, String, String) {
    let mut stream =
        TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect loopback HTTP {addr}: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = stream.write_all(raw_request);
    let _ = stream.flush();

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .map_or((text.as_str(), ""), |(h, b)| (h, b));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn http_rpc_call(
    addr: &str,
    http_method: &str,
    path: &str,
    host_hdr: Option<&str>,
    origin_hdr: Option<&str>,
    auth_hdr: Option<&str>,
    content_type: Option<&str>,
    body: &str,
    content_length_override: Option<usize>,
) -> (u16, Value) {
    let mut req = format!("{http_method} {path} HTTP/1.1\r\n");
    if let Some(h) = host_hdr {
        req.push_str(&format!("Host: {h}\r\n"));
    }
    if let Some(o) = origin_hdr {
        req.push_str(&format!("Origin: {o}\r\n"));
    }
    if let Some(a) = auth_hdr {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    let cl = content_length_override.unwrap_or(body.len());
    req.push_str(&format!(
        "Content-Length: {cl}\r\nConnection: close\r\n\r\n"
    ));
    req.push_str(body);

    let (status, _head, resp_body) = http_raw_exchange(addr, req.as_bytes());
    let json = serde_json::from_str(&resp_body).unwrap_or(Value::Null);
    (status, json)
}
