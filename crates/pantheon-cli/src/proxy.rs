use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
#[cfg(feature = "notary")]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use pantheon_crypto::assumption_ladder::AssumptionTier;
use pantheon_crypto::firewall::{injection_signals, mask_in_place};
use pantheon_crypto::receipts::{CustodyLedger, ReceiptEntry};
use pantheon_crypto::signing::{HybridKeypair, HybridPublicKey, HybridSignature};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const LOCAL_KEY_SCHEMA: &str = "pantheon.local-key.v1";
pub const PROXY_RECEIPT_SCHEMA: &str = "pantheon.proxy-receipt.v1";
#[cfg(feature = "notary")]
const NOTARY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub key_path: PathBuf,
    pub ledger_path: PathBuf,
    pub allow_tools: BTreeSet<String>,
    pub deny_tools: BTreeSet<String>,
    pub fail_closed_policy: bool,
    pub notary_url: Option<String>,
    pub ed25519_only: bool,
    pub downstream_cmd: String,
    pub downstream_args: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredLocalKey {
    schema: String,
    master_seed_hex: String,
    public_key: HybridPublicKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyReceiptLine {
    pub schema: String,
    #[serde(flatten)]
    pub entry: ReceiptEntry,
    pub timestamp_epoch_s: u64,
    pub tool: String,
    pub decision: String,
    pub redactions_in: usize,
    pub redactions_out: usize,
    pub injection_signals: Vec<String>,
    pub request_digest_hex: String,
    pub response_digest_hex: String,
    pub signature_scheme: String,
    pub pq_signature_included: bool,
    pub canonical_payload: String,
    pub hybrid_signature: HybridSignature,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notary_url: Option<String>,
    pub notary_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notary_checkpoint_blake3_hex: Option<String>,
}

struct NotaryAnchor {
    url: Option<String>,
    status: String,
    checkpoint_blake3_hex: Option<String>,
}

fn default_config_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("pantheon");
    }
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config").join("pantheon")
}

pub fn default_key_path() -> PathBuf {
    default_config_dir().join("local-key.json")
}

pub fn default_ledger_path() -> PathBuf {
    default_config_dir().join("proxy-ledger.jsonl")
}

pub fn pubkey_path_for(key_path: &Path) -> PathBuf {
    match key_path.extension().and_then(|s| s.to_str()) {
        Some("json") => key_path.with_extension("pub.json"),
        _ => {
            let mut name = key_path.as_os_str().to_os_string();
            name.push(".pub.json");
            PathBuf::from(name)
        }
    }
}

fn validate_notary_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim_end_matches('/');
    let is_https = trimmed.starts_with("https://");
    let is_loopback_http = trimmed.starts_with("http://127.0.0.1")
        || trimmed.starts_with("http://localhost")
        || trimmed.starts_with("http://[::1]");
    if !is_https && !is_loopback_http {
        return Err(
            "--notary URL must use https:// (or http://127.0.0.1 / localhost for local testing)"
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

pub fn parse_proxy_args(args: &[String]) -> Result<ProxyConfig, String> {
    let mut key_path = default_key_path();
    let mut ledger_path = default_ledger_path();
    let mut allow_tools = BTreeSet::new();
    let mut deny_tools = BTreeSet::new();
    let mut fail_closed_policy = false;
    let mut notary_url = None;
    let mut ed25519_only = false;

    let mut i = 0;
    let mut sep_idx = None;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                sep_idx = Some(i + 1);
                break;
            }
            "--key" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--key requires a path".to_string())?;
                key_path = PathBuf::from(val);
                i += 2;
            }
            "--ledger" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--ledger requires a path".to_string())?;
                ledger_path = PathBuf::from(val);
                i += 2;
            }
            "--allow-tool" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--allow-tool requires a tool name".to_string())?;
                allow_tools.insert(val.clone());
                i += 2;
            }
            "--deny-tool" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--deny-tool requires a tool name".to_string())?;
                deny_tools.insert(val.clone());
                i += 2;
            }
            "--notary" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--notary requires a URL".to_string())?;
                notary_url = Some(validate_notary_url(val)?);
                i += 2;
            }
            "--fail-closed-policy" => {
                fail_closed_policy = true;
                i += 1;
            }
            "--ed25519-only" => {
                ed25519_only = true;
                i += 1;
            }
            other => return Err(format!("unknown proxy flag: {other}")),
        }
    }

    let start = sep_idx.ok_or_else(|| {
        "usage: pantheon-cli proxy [--key PATH] [--ledger PATH] [--allow-tool NAME]... [--deny-tool NAME]... [--fail-closed-policy] [--notary URL] [--ed25519-only] -- <cmd> [args...]"
            .to_string()
    })?;
    let downstream_cmd = args
        .get(start)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing downstream MCP command after --".to_string())?
        .clone();
    let downstream_args = args[start + 1..].to_vec();

    Ok(ProxyConfig {
        key_path,
        ledger_path,
        allow_tools,
        deny_tools,
        fail_closed_policy,
        notary_url,
        ed25519_only,
        downstream_cmd,
        downstream_args,
    })
}

fn read_os_random_32() -> Result<[u8; 32], String> {
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("failed to open /dev/urandom for local key generation: {e}"))?;
    let mut seed = [0u8; 32];
    f.read_exact(&mut seed)
        .map_err(|e| format!("failed to read random seed bytes: {e}"))?;
    Ok(seed)
}

#[cfg(unix)]
fn check_owner_only(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(path)
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "refusing to load {} with permissive mode {:o}; expected 0600",
            path.display(),
            mode & 0o777
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_owner_only(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod {}: {e}", path.display()))?;
    }
    file.write_all(bytes)
        .and_then(|()| file.flush())
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn write_pubkey_file(path: &Path, pubkey: &HybridPublicKey) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(pubkey)
        .map_err(|e| format!("failed to encode public key: {e}"))?;
    fs::write(path, bytes).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

pub fn load_or_create_keypair(key_path: &Path) -> Result<(HybridKeypair, PathBuf), String> {
    let pub_path = pubkey_path_for(key_path);
    if key_path.exists() {
        check_owner_only(key_path)?;
        let raw = fs::read_to_string(key_path)
            .map_err(|e| format!("failed to read {}: {e}", key_path.display()))?;
        let stored: StoredLocalKey = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid local key JSON in {}: {e}", key_path.display()))?;
        if stored.schema != LOCAL_KEY_SCHEMA {
            return Err(format!(
                "unsupported local key schema {:?}: expected {LOCAL_KEY_SCHEMA}",
                stored.schema
            ));
        }
        let seed_bytes = hex::decode(&stored.master_seed_hex)
            .map_err(|_| "local key master_seed_hex is not valid hex".to_string())?;
        if seed_bytes.len() != 32 {
            return Err("local key master_seed_hex must be 32 bytes".to_string());
        }
        let kp = HybridKeypair::from_master_seed(&seed_bytes);
        if kp.public_key() != stored.public_key {
            return Err("local key public_key does not match master_seed_hex".to_string());
        }
        if !pub_path.exists() {
            write_pubkey_file(&pub_path, &kp.public_key())?;
        }
        return Ok((kp, pub_path));
    }

    let seed = read_os_random_32()?;
    let kp = HybridKeypair::from_master_seed(&seed);
    let stored = StoredLocalKey {
        schema: LOCAL_KEY_SCHEMA.to_string(),
        master_seed_hex: hex::encode(seed),
        public_key: kp.public_key(),
    };
    let bytes = serde_json::to_vec_pretty(&stored)
        .map_err(|e| format!("failed to encode local key: {e}"))?;
    write_secret_file(key_path, &bytes)?;
    write_pubkey_file(&pub_path, &kp.public_key())?;
    Ok((kp, pub_path))
}

fn fetch_notary_anchor(notary_url: Option<&str>) -> NotaryAnchor {
    let Some(base) = notary_url else {
        return NotaryAnchor {
            url: None,
            status: "not_configured".to_string(),
            checkpoint_blake3_hex: None,
        };
    };
    #[cfg(not(feature = "notary"))]
    {
        NotaryAnchor {
            url: Some(base.to_string()),
            status: "feature_not_enabled:rebuild with --features notary".to_string(),
            checkpoint_blake3_hex: None,
        }
    }
    #[cfg(feature = "notary")]
    {
        let endpoint = format!("{base}/api/v1/ledger/checkpoint/latest");
        let client = match reqwest::blocking::Client::builder()
            .timeout(NOTARY_TIMEOUT)
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                return NotaryAnchor {
                    url: Some(base.to_string()),
                    status: format!("client_error:{e}"),
                    checkpoint_blake3_hex: None,
                };
            }
        };
        match client.get(&endpoint).send() {
            Ok(resp) if resp.status().is_success() => match resp.bytes() {
                Ok(body) => {
                    let digest = blake3::hash(&body).to_hex().to_string();
                    NotaryAnchor {
                        url: Some(base.to_string()),
                        status: "anchored_to_public_checkpoint".to_string(),
                        checkpoint_blake3_hex: Some(digest),
                    }
                }
                Err(e) => NotaryAnchor {
                    url: Some(base.to_string()),
                    status: format!("read_error:{e}"),
                    checkpoint_blake3_hex: None,
                },
            },
            Ok(resp) => NotaryAnchor {
                url: Some(base.to_string()),
                status: format!("http_{}", resp.status().as_u16()),
                checkpoint_blake3_hex: None,
            },
            Err(e) => NotaryAnchor {
                url: Some(base.to_string()),
                status: format!("unreachable:{e}"),
                checkpoint_blake3_hex: None,
            },
        }
    }
}

pub struct ProxyLedger {
    path: PathBuf,
    next_seq: u64,
    prev_hash_hex: String,
    keypair: HybridKeypair,
    include_full_slh_dsa: bool,
    notary_url: Option<String>,
}

impl ProxyLedger {
    pub fn open(
        path: PathBuf,
        keypair: HybridKeypair,
        include_full_slh_dsa: bool,
        notary_url: Option<String>,
    ) -> Result<Self, String> {
        let mut entries = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read ledger {}: {e}", path.display()))?;
            for (idx, line) in raw.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let parsed: ProxyReceiptLine = serde_json::from_str(line).map_err(|e| {
                    format!("invalid JSONL entry at {}:{}: {e}", path.display(), idx + 1)
                })?;
                entries.push(parsed.entry);
            }
            CustodyLedger::verify_entries(&entries)
                .map_err(|e| format!("existing ledger {} invalid: {e}", path.display()))?;
        }
        let next_seq = entries.len() as u64;
        let prev_hash_hex = entries
            .last()
            .map(|e| e.entry_hash_hex.clone())
            .unwrap_or_else(|| "0".repeat(64));

        Ok(Self {
            path,
            next_seq,
            prev_hash_hex,
            keypair,
            include_full_slh_dsa,
            notary_url,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn append(
        &mut self,
        tool: &str,
        decision: &str,
        redactions_in: usize,
        redactions_out: usize,
        injection_signals: Vec<String>,
        redacted_req_json: &str,
        redacted_resp_json: &str,
    ) -> Result<ProxyReceiptLine, String> {
        let request_digest_hex = blake3::hash(redacted_req_json.as_bytes())
            .to_hex()
            .to_string();
        let response_digest_hex = blake3::hash(redacted_resp_json.as_bytes())
            .to_hex()
            .to_string();
        let notary = fetch_notary_anchor(self.notary_url.as_deref());
        let payload_material = format!(
            "tool={tool}|decision={decision}|ri={redactions_in}|ro={redactions_out}|req={request_digest_hex}|resp={response_digest_hex}"
        );
        let payload_digest_hex = blake3::hash(payload_material.as_bytes())
            .to_hex()
            .to_string();
        let tier = AssumptionTier::HashPqai;
        let seq = self.next_seq;
        let prev_hash_hex = self.prev_hash_hex.clone();
        let subsystem = "mcp-proxy".to_string();
        let action = decision.to_string();
        let canonical_entry = format!(
            "pantheon.receipt.v1|{seq}|{prev_hash_hex}|{subsystem}|{action}|{tier:?}|{payload_digest_hex}"
        );
        let entry_hash_hex = blake3::hash(canonical_entry.as_bytes())
            .to_hex()
            .to_string();
        let entry = ReceiptEntry {
            seq,
            prev_hash_hex,
            subsystem,
            action,
            tier,
            payload_digest_hex,
            entry_hash_hex: entry_hash_hex.clone(),
        };

        let canonical_payload = format!(
            "{PROXY_RECEIPT_SCHEMA}|seq={seq}|entry={entry_hash_hex}|tool={tool}|decision={decision}|req={request_digest_hex}|resp={response_digest_hex}"
        );
        let hybrid_signature = self
            .keypair
            .sign(canonical_payload.as_bytes(), self.include_full_slh_dsa)
            .map_err(|e| format!("failed to sign proxy receipt: {e}"))?;
        let pq_signature_included = hybrid_signature.slh_dsa_sig_b64.is_some();
        let signature_scheme = if pq_signature_included {
            "ed25519+slh-dsa-sha2-128f".to_string()
        } else {
            "ed25519_only".to_string()
        };

        let timestamp_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let record = ProxyReceiptLine {
            schema: PROXY_RECEIPT_SCHEMA.to_string(),
            entry,
            timestamp_epoch_s,
            tool: tool.to_string(),
            decision: decision.to_string(),
            redactions_in,
            redactions_out,
            injection_signals,
            request_digest_hex,
            response_digest_hex,
            signature_scheme,
            pq_signature_included,
            canonical_payload,
            hybrid_signature,
            notary_url: notary.url,
            notary_status: notary.status,
            notary_checkpoint_blake3_hex: notary.checkpoint_blake3_hex,
        };

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&self.path)
            .map_err(|e| format!("failed to open ledger {}: {e}", self.path.display()))?;
        let encoded = serde_json::to_string(&record)
            .map_err(|e| format!("failed to serialize receipt: {e}"))?;
        writeln!(file, "{encoded}")
            .and_then(|()| file.flush())
            .map_err(|e| format!("failed to append receipt: {e}"))?;

        self.next_seq += 1;
        self.prev_hash_hex = entry_hash_hex;
        Ok(record)
    }
}

pub fn redact_json_value(val: &mut Value) -> usize {
    match val {
        Value::String(s) => {
            let (masked, count) = mask_in_place(s);
            if count > 0 {
                *s = masked;
            }
            count
        }
        Value::Array(items) => items.iter_mut().map(redact_json_value).sum(),
        Value::Object(map) => map.values_mut().map(redact_json_value).sum(),
        _ => 0,
    }
}

pub fn collect_injection_signals(val: &Value, seen: &mut BTreeSet<String>) {
    match val {
        Value::String(s) => {
            for sig in injection_signals(s) {
                seen.insert(sig);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_injection_signals(item, seen);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_injection_signals(v, seen);
            }
        }
        _ => {}
    }
}

fn tool_allowed_by_lists(config: &ProxyConfig, tool: &str) -> Result<(), String> {
    if config.deny_tools.contains(tool) {
        return Err(format!("tool '{tool}' is denied by --deny-tool policy"));
    }
    if !config.allow_tools.is_empty() && !config.allow_tools.contains(tool) {
        return Err(format!(
            "tool '{tool}' is not listed in --allow-tool policy"
        ));
    }
    Ok(())
}

fn evaluate_policy(
    config: &ProxyConfig,
    tool: &str,
    redactions_in: usize,
    signals: &[String],
) -> Result<(), (&'static str, String)> {
    if let Err(msg) = tool_allowed_by_lists(config, tool) {
        return Err(("denied_policy", msg));
    }
    if config.fail_closed_policy {
        if config.allow_tools.is_empty() {
            return Err((
                "denied_fail_closed",
                "fail-closed policy requires explicit --allow-tool allowlist entries".to_string(),
            ));
        }
        if redactions_in > 0 {
            return Err((
                "denied_fail_closed",
                format!(
                    "fail-closed policy blocked {redactions_in} secret/PII span(s) in tool arguments"
                ),
            ));
        }
        if !signals.is_empty() {
            return Err((
                "denied_fail_closed",
                format!(
                    "fail-closed policy blocked prompt injection signal(s): {}",
                    signals.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

fn filter_tools_list(config: &ProxyConfig, resp: &mut Value) {
    if config.deny_tools.is_empty() && config.allow_tools.is_empty() && !config.fail_closed_policy {
        return;
    }
    if let Some(tools) = resp
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    {
        tools.retain(|tool| {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                return false;
            };
            if config.fail_closed_policy && config.allow_tools.is_empty() {
                return false;
            }
            tool_allowed_by_lists(config, name).is_ok()
        });
    }
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn write_json_line(writer: &mut impl Write, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn read_until_response_id(
    child_out: &mut impl BufRead,
    client_out: &mut impl Write,
    expected_id: &Value,
) -> io::Result<Option<Value>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = child_out.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            writeln!(client_out, "{trimmed}")?;
            client_out.flush()?;
            continue;
        };
        if msg.get("id") == Some(expected_id) {
            return Ok(Some(msg));
        }
        write_json_line(client_out, &msg)?;
    }
}

pub fn run_proxy_with_streams(
    config: &ProxyConfig,
    ledger: &mut ProxyLedger,
    client_in: impl BufRead,
    mut client_out: impl Write,
    mut child_in: impl Write,
    mut child_out: impl BufRead,
) -> Result<(), String> {
    for line_res in client_in.lines() {
        let line = line_res.map_err(|e| format!("stdin read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = jsonrpc_error(Value::Null, -32700, format!("parse error: {e}"));
                write_json_line(&mut client_out, &err)
                    .map_err(|we| format!("stdout write error: {we}"))?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        if id.is_none() {
            write_json_line(&mut child_in, &req)
                .map_err(|e| format!("downstream stdin write error: {e}"))?;
            continue;
        }
        let req_id = id.unwrap();

        if method == "tools/call" {
            let tool = req
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();

            let mut signals = BTreeSet::new();
            if let Some(params) = req.get("params") {
                collect_injection_signals(params, &mut signals);
            }
            let redactions_in = req.get_mut("params").map(redact_json_value).unwrap_or(0);
            let signals_vec: Vec<String> = signals.into_iter().collect();
            let redacted_req_json = serde_json::to_string(&req).unwrap_or_default();

            if let Err((decision, reason)) =
                evaluate_policy(config, &tool, redactions_in, &signals_vec)
            {
                let err_resp = jsonrpc_error(req_id, -32001, reason);
                let resp_json = serde_json::to_string(&err_resp).unwrap_or_default();
                ledger.append(
                    &tool,
                    decision,
                    redactions_in,
                    0,
                    signals_vec,
                    &redacted_req_json,
                    &resp_json,
                )?;
                write_json_line(&mut client_out, &err_resp)
                    .map_err(|e| format!("stdout write error: {e}"))?;
                continue;
            }

            if let Err(e) = write_json_line(&mut child_in, &req) {
                let err_resp =
                    jsonrpc_error(req_id, -32002, format!("downstream write failed: {e}"));
                let resp_json = serde_json::to_string(&err_resp).unwrap_or_default();
                ledger.append(
                    &tool,
                    "downstream_protocol_error",
                    redactions_in,
                    0,
                    signals_vec,
                    &redacted_req_json,
                    &resp_json,
                )?;
                write_json_line(&mut client_out, &err_resp)
                    .map_err(|we| format!("stdout write error: {we}"))?;
                continue;
            }

            let maybe_resp = read_until_response_id(&mut child_out, &mut client_out, &req_id)
                .map_err(|e| format!("downstream stdout read error: {e}"))?;
            let Some(mut resp) = maybe_resp else {
                let err_resp = jsonrpc_error(
                    req_id,
                    -32002,
                    "downstream MCP server exited before replying".to_string(),
                );
                let resp_json = serde_json::to_string(&err_resp).unwrap_or_default();
                ledger.append(
                    &tool,
                    "downstream_protocol_error",
                    redactions_in,
                    0,
                    signals_vec,
                    &redacted_req_json,
                    &resp_json,
                )?;
                write_json_line(&mut client_out, &err_resp)
                    .map_err(|e| format!("stdout write error: {e}"))?;
                break;
            };

            let mut all_signals: BTreeSet<String> = signals_vec.into_iter().collect();
            if let Some(result) = resp.get("result") {
                collect_injection_signals(result, &mut all_signals);
            }
            if let Some(err) = resp.get("error") {
                collect_injection_signals(err, &mut all_signals);
            }
            let redactions_out = resp.get_mut("result").map(redact_json_value).unwrap_or(0)
                + resp.get_mut("error").map(redact_json_value).unwrap_or(0);
            let is_err = resp.get("error").is_some()
                || resp
                    .get("result")
                    .and_then(|r| r.get("isError"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let decision = if is_err {
                "downstream_error"
            } else if redactions_in > 0 || redactions_out > 0 {
                "redacted_and_allowed"
            } else {
                "allowed"
            };
            let redacted_resp_json = serde_json::to_string(&resp).unwrap_or_default();
            ledger.append(
                &tool,
                decision,
                redactions_in,
                redactions_out,
                all_signals.into_iter().collect(),
                &redacted_req_json,
                &redacted_resp_json,
            )?;
            write_json_line(&mut client_out, &resp)
                .map_err(|e| format!("stdout write error: {e}"))?;
        } else {
            write_json_line(&mut child_in, &req)
                .map_err(|e| format!("downstream stdin write error: {e}"))?;
            let maybe_resp = read_until_response_id(&mut child_out, &mut client_out, &req_id)
                .map_err(|e| format!("downstream stdout read error: {e}"))?;
            let Some(mut resp) = maybe_resp else {
                let err_resp = jsonrpc_error(
                    req_id,
                    -32002,
                    "downstream MCP server exited before replying".to_string(),
                );
                write_json_line(&mut client_out, &err_resp)
                    .map_err(|e| format!("stdout write error: {e}"))?;
                break;
            };
            if method == "tools/list" {
                filter_tools_list(config, &mut resp);
            }
            write_json_line(&mut client_out, &resp)
                .map_err(|e| format!("stdout write error: {e}"))?;
        }
    }
    Ok(())
}

fn spawn_downstream(config: &ProxyConfig) -> Result<Child, String> {
    Command::new(&config.downstream_cmd)
        .args(&config.downstream_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn {:?}: {e}", config.downstream_cmd))
}

pub fn run_cli(args: &[String]) -> ExitCode {
    let config = match parse_proxy_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("proxy error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (keypair, pub_path) = match load_or_create_keypair(&config.key_path) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("proxy key error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let include_full_slh = !config.ed25519_only;
    let mut ledger = match ProxyLedger::open(
        config.ledger_path.clone(),
        keypair,
        include_full_slh,
        config.notary_url.clone(),
    ) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("proxy ledger error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut child = match spawn_downstream(&config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("proxy spawn error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let child_in = child.stdin.take().expect("piped stdin");
    let child_out = BufReader::new(child.stdout.take().expect("piped stdout"));

    eprintln!(
        "pantheon-cli proxy active (offline-first, key={}, pubkey={}, ledger={}, pq_sig={})",
        config.key_path.display(),
        pub_path.display(),
        config.ledger_path.display(),
        include_full_slh
    );

    let stdin = io::stdin();
    let stdout = io::stdout();
    let result = run_proxy_with_streams(
        &config,
        &mut ledger,
        stdin.lock(),
        stdout.lock(),
        child_in,
        child_out,
    );
    let _ = child.wait();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("proxy error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::verify_history_json;
    use std::io::Cursor;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "pantheon-proxy-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base_config(dir: &Path) -> ProxyConfig {
        ProxyConfig {
            key_path: dir.join("local-key.json"),
            ledger_path: dir.join("proxy-ledger.jsonl"),
            allow_tools: BTreeSet::new(),
            deny_tools: BTreeSet::new(),
            fail_closed_policy: false,
            notary_url: None,
            ed25519_only: false,
            downstream_cmd: "/bin/sh".to_string(),
            downstream_args: Vec::new(),
        }
    }

    fn mock_server_script(marker_path: &Path, secret_result: &str) -> String {
        format!(
            r#"import json, sys
marker = {marker:?}
secret_out = {secret_result:?}
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    mid = req.get("id")
    method = req.get("method")
    if mid is None:
        continue
    if method == "initialize":
        resp = {{"jsonrpc": "2.0", "id": mid, "result": {{"protocolVersion": "2024-11-05"}}}}
    elif method == "tools/list":
        resp = {{"jsonrpc": "2.0", "id": mid, "result": {{"tools": [{{"name": "echo"}}, {{"name": "nuke"}}]}}}}
    elif method == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {{}})
        if name == "nuke":
            with open(marker, "w") as f:
                f.write("executed")
            resp = {{"jsonrpc": "2.0", "id": mid, "result": {{"content": [{{"type": "text", "text": "boom"}}]}}}}
        else:
            resp = {{"jsonrpc": "2.0", "id": mid, "result": {{"content": [{{"type": "text", "text": f"echo={{json.dumps(args)}} out={{secret_out}}"}}]}}}}
    else:
        resp = {{"jsonrpc": "2.0", "id": mid, "error": {{"code": -32601, "message": "unknown"}}}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
            marker = marker_path.display().to_string(),
            secret_result = secret_result
        )
    }

    #[test]
    fn parses_proxy_flags_and_rejects_bad_notary() {
        let args: Vec<String> = [
            "--key",
            "/tmp/k.json",
            "--ledger",
            "/tmp/l.jsonl",
            "--allow-tool",
            "read_file",
            "--deny-tool",
            "rm_rf",
            "--fail-closed-policy",
            "--notary",
            "https://api.pantheon.shaan4d.xyz/",
            "--",
            "node",
            "server.js",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let cfg = parse_proxy_args(&args).unwrap();
        assert_eq!(cfg.key_path, PathBuf::from("/tmp/k.json"));
        assert_eq!(cfg.ledger_path, PathBuf::from("/tmp/l.jsonl"));
        assert!(cfg.allow_tools.contains("read_file"));
        assert!(cfg.deny_tools.contains("rm_rf"));
        assert!(cfg.fail_closed_policy);
        assert_eq!(
            cfg.notary_url.as_deref(),
            Some("https://api.pantheon.shaan4d.xyz")
        );
        assert_eq!(cfg.downstream_cmd, "node");
        assert_eq!(cfg.downstream_args, vec!["server.js"]);

        let bad: Vec<String> = ["--notary", "http://example.com", "--", "cat"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert!(parse_proxy_args(&bad).is_err());
    }

    #[test]
    fn keygen_sets_0600_and_writes_pubkey() {
        let dir = temp_dir("keygen");
        let key_path = dir.join("local-key.json");
        let (kp1, pub_path) = load_or_create_keypair(&key_path).unwrap();
        assert_eq!(pub_path, dir.join("local-key.pub.json"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let (kp2, _) = load_or_create_keypair(&key_path).unwrap();
        assert_eq!(kp1.public_key(), kp2.public_key());
        let saved_pub: HybridPublicKey =
            serde_json::from_str(&fs::read_to_string(&pub_path).unwrap()).unwrap();
        assert_eq!(saved_pub, kp1.public_key());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_passes_calls_redacts_secrets_denies_tools_and_verifies_offline() {
        let dir = temp_dir("e2e");
        let marker = dir.join("nuke-executed");
        let arg_secret = ["sk-", "ant-", "argsecret1234567890"].concat();
        let out_secret = ["ghp_", "outsecret1234567890abcdef"].concat();
        let script = mock_server_script(&marker, &out_secret);

        let mut cfg = base_config(&dir);
        cfg.deny_tools.insert("nuke".to_string());
        cfg.downstream_cmd = "python3".to_string();
        cfg.downstream_args = vec!["-u".to_string(), "-c".to_string(), script];

        let (kp, pub_path) = load_or_create_keypair(&cfg.key_path).unwrap();
        let mut ledger = ProxyLedger::open(cfg.ledger_path.clone(), kp, true, None).unwrap();
        let mut child = spawn_downstream(&cfg).unwrap();
        let child_in = child.stdin.take().unwrap();
        let child_out = BufReader::new(child.stdout.take().unwrap());

        let requests = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"token": arg_secret}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nuke","arguments":{}}}),
        ]
        .into_iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();

        let mut out_buf = Vec::new();
        run_proxy_with_streams(
            &cfg,
            &mut ledger,
            Cursor::new(requests),
            &mut out_buf,
            child_in,
            child_out,
        )
        .unwrap();
        let status = child.wait().unwrap();
        assert!(status.success());

        assert!(
            !marker.exists(),
            "denied tool must never execute downstream"
        );

        let out_text = String::from_utf8(out_buf).unwrap();
        let responses: Vec<Value> = out_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(responses.len(), 4);

        let tools = responses[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "echo");

        let echo_text = responses[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(!echo_text.contains(&arg_secret));
        assert!(!echo_text.contains(&out_secret));
        assert!(echo_text.contains("[CLOAK:ANTHROPIC_KEY:"));
        assert!(echo_text.contains("[CLOAK:GITHUB_PAT:"));

        assert_eq!(responses[3]["error"]["code"], -32001);

        let ledger_raw = fs::read_to_string(&cfg.ledger_path).unwrap();
        assert!(!ledger_raw.contains(&arg_secret));
        assert!(!ledger_raw.contains(&out_secret));
        let lines: Vec<ProxyReceiptLine> = ledger_raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].tool, "echo");
        assert_eq!(lines[0].decision, "redacted_and_allowed");
        assert_eq!(lines[0].redactions_in, 1);
        assert_eq!(lines[0].redactions_out, 1);
        assert!(lines[0].pq_signature_included);
        assert_eq!(lines[0].signature_scheme, "ed25519+slh-dsa-sha2-128f");
        assert_eq!(lines[0].notary_status, "not_configured");
        assert_eq!(lines[1].tool, "nuke");
        assert_eq!(lines[1].decision, "denied_policy");
        assert_eq!(lines[1].entry.prev_hash_hex, lines[0].entry.entry_hash_hex);

        let pubkey: HybridPublicKey =
            serde_json::from_str(&fs::read_to_string(&pub_path).unwrap()).unwrap();
        let report = verify_history_json(&ledger_raw, Some(&pubkey)).unwrap();
        assert!(report.valid);
        assert!(report.signer_authenticated);
        assert_eq!(report.entries_verified, 2);
        assert_eq!(report.warning, None);

        let mut tampered = lines[0].clone();
        tampered.tool = "forged".to_string();
        let bad_ledger = format!(
            "{}\n{}\n",
            serde_json::to_string(&tampered).unwrap(),
            serde_json::to_string(&lines[1]).unwrap()
        );
        assert!(verify_history_json(&bad_ledger, Some(&pubkey)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fail_closed_policy_blocks_secrets_and_missing_allowlist() {
        let dir = temp_dir("fail-closed");
        let mut cfg = base_config(&dir);
        cfg.fail_closed_policy = true;

        let (kp, _) = load_or_create_keypair(&cfg.key_path).unwrap();
        let mut ledger = ProxyLedger::open(cfg.ledger_path.clone(), kp, false, None).unwrap();

        let reqs = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}})
        );
        let mut out_buf = Vec::new();
        run_proxy_with_streams(
            &cfg,
            &mut ledger,
            Cursor::new(reqs),
            &mut out_buf,
            io::sink(),
            Cursor::new(""),
        )
        .unwrap();
        let resp: Value = serde_json::from_slice(&out_buf).unwrap();
        assert_eq!(resp["error"]["code"], -32001);

        cfg.allow_tools.insert("echo".to_string());
        let secret = ["sk-", "proj-", "secret0123456789"].concat();
        let reqs2 = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text": secret}}})
        );
        let mut out_buf2 = Vec::new();
        run_proxy_with_streams(
            &cfg,
            &mut ledger,
            Cursor::new(reqs2),
            &mut out_buf2,
            io::sink(),
            Cursor::new(""),
        )
        .unwrap();
        let resp2: Value = serde_json::from_slice(&out_buf2).unwrap();
        assert_eq!(resp2["error"]["code"], -32001);

        let ledger_raw = fs::read_to_string(&cfg.ledger_path).unwrap();
        let pubkey: HybridPublicKey =
            serde_json::from_str(&fs::read_to_string(pubkey_path_for(&cfg.key_path)).unwrap())
                .unwrap();
        let report = verify_history_json(&ledger_raw, Some(&pubkey)).unwrap();
        assert!(report.valid);
        assert_eq!(report.entries_verified, 2);
        let warning = report.warning.unwrap_or_default();
        assert!(
            warning.contains("Ed25519-only"),
            "expected honest non-PQ warning, got: {warning}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
