#![forbid(unsafe_code)]

mod history;
mod mcp;
mod proxy;

use std::io::{self, IsTerminal as _, Read as _};
use std::process::ExitCode;
use std::{env, fs};

use pantheon_crypto::assumption_ladder::AssumptionTier;
use pantheon_crypto::eprocess::evaluate_candidate;
use pantheon_crypto::firewall::{FirewallMode, TrustLabel, inspect_egress};
use pantheon_crypto::receipts::CustodyLedger;
use pantheon_crypto::signing::{
    HybridKeypair, HybridPublicKey, HybridSignature, verify_hybrid_signature,
    verify_hybrid_signature_from,
};
use serde::{Deserialize, Serialize};

const USAGE: &str = "\
pantheon-cli: signed receipts and secret masking for software agents

Usage: pantheon-cli <command>

  keygen                         Print a new random seed (keep it secret)
  pubkey                         Print the public key for PANTHEON_SEED
  sign [TEXT]                    Sign TEXT or stdin, print a receipt
  verify FILE [--signer KEY]     Check a receipt, optionally against a public key file
  mask [--untrusted] [TEXT]      Mask secrets in TEXT or stdin; exit 2 if blocked
  gate FILE                      Decide whether measured gains justify a change
  hook                           Pre-tool hook: read stdin, exit 2 if it holds a secret
  mcp                            Serve mask, verify and gate over stdio MCP
  proxy [OPTIONS] -- CMD         Wrap any stdio MCP server offline with redaction and signed JSONL receipts
  verify-history FILE [--signer KEY]  Verify a receipt journal or history bundle offline
  demo                           Sign, verify and tamper-check a sample, offline
  version                        Print the version

sign and pubkey read the seed from PANTHEON_SEED (at least 32 characters).";

#[derive(Debug, Serialize, Deserialize)]
struct Receipt {
    canonical_payload: String,
    hybrid_signature: HybridSignature,
}

#[derive(Debug, Deserialize)]
struct GateRequest {
    patch_bytes: usize,
    paired_gains: Vec<f64>,
    #[serde(default = "default_level")]
    alpha: f64,
    #[serde(default = "default_level")]
    min_gain_threshold: f64,
}

fn default_level() -> f64 {
    0.05
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("pantheon-cli: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some((command, rest)) = args.split_first() else {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    };
    match command.as_str() {
        "help" | "--help" | "-h" => println!("{USAGE}"),
        "version" | "--version" | "-V" => println!("pantheon-cli {}", env!("CARGO_PKG_VERSION")),
        "keygen" => println!("{}", new_seed()?),
        "pubkey" => print_json(&keypair()?.public_key())?,
        "sign" => print_json(&sign(&keypair()?, text_or_stdin(rest)?)?)?,
        "verify" => print_json(&verify_command(rest)?)?,
        "mask" => return mask_command(rest),
        "gate" => {
            let [path] = rest else {
                return Err("usage: pantheon-cli gate FILE".into());
            };
            print_json(&gate(&read_json(path)?))?;
        }
        "hook" => return hook(),
        "mcp" => mcp::serve(io::stdin().lock(), io::stdout().lock()).map_err(|e| e.to_string())?,
        "proxy" => return Ok(proxy::run_cli(rest)),
        "verify-history" => print_json(&verify_history_command(rest)?)?,
        "demo" => print_json(&demo()?)?,
        other => return Err(format!("unknown command '{other}'; run pantheon-cli help")),
    }
    Ok(ExitCode::SUCCESS)
}

fn new_seed() -> Result<String, String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("no system randomness: {e}"))?;
    Ok(hex::encode(seed))
}

fn keypair() -> Result<HybridKeypair, String> {
    let seed = env::var("PANTHEON_SEED").unwrap_or_default();
    let seed = seed.trim();
    if seed.len() < 32 {
        return Err(
            "set PANTHEON_SEED to at least 32 characters (see: pantheon-cli keygen)".into(),
        );
    }
    Ok(HybridKeypair::from_master_seed(seed.as_bytes()))
}

fn text_or_stdin(args: &[String]) -> Result<String, String> {
    if !args.is_empty() {
        return Ok(args.join(" "));
    }
    let mut stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("give some text, or pipe it on stdin".into());
    }
    let mut text = String::new();
    stdin
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    Ok(text)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("{path} is not valid: {e}"))
}

fn print_json(value: &impl Serialize) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn sign(keys: &HybridKeypair, text: String) -> Result<Receipt, String> {
    let hybrid_signature = keys
        .sign(text.as_bytes(), true)
        .map_err(|e| e.to_string())?;
    Ok(Receipt {
        canonical_payload: text,
        hybrid_signature,
    })
}

fn verify(
    receipt: &Receipt,
    signer: Option<&HybridPublicKey>,
) -> Result<serde_json::Value, String> {
    let message = receipt.canonical_payload.as_bytes();
    let signature = &receipt.hybrid_signature;
    match signer {
        Some(signer) => verify_hybrid_signature_from(message, signature, signer, true),
        None => verify_hybrid_signature(message, signature, true),
    }
    .map_err(|e| format!("receipt rejected: {e}"))?;
    Ok(serde_json::json!({
        "valid": true,
        "key_id": signature.key_id,
        "signer_checked": signer.is_some(),
        "note": if signer.is_some() {
            "signed by the given key"
        } else {
            "signature matches the key inside the receipt; pass --signer to check who signed it"
        },
    }))
}

fn verify_command(args: &[String]) -> Result<serde_json::Value, String> {
    match args {
        [path] => verify(&read_json(path)?, None),
        [path, flag, key] if flag == "--signer" => {
            verify(&read_json(path)?, Some(&read_json(key)?))
        }
        _ => Err("usage: pantheon-cli verify FILE [--signer KEY]".into()),
    }
}

fn mask_command(args: &[String]) -> Result<ExitCode, String> {
    let (source, text) = match args.split_first() {
        Some((flag, rest)) if flag == "--untrusted" => (TrustLabel::UntrustedPeer, rest),
        _ => (TrustLabel::OwnerVerified, args),
    };
    let verdict = inspect_egress(&text_or_stdin(text)?, source, FirewallMode::StandardMask);
    print_json(&verdict)?;
    Ok(if verdict.egress_allowed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn hook() -> Result<ExitCode, String> {
    let mut input = Vec::new();
    if let Err(e) = io::stdin().read_to_end(&mut input) {
        eprintln!("pantheon-cli: blocked, cannot read the tool call: {e}");
        return Ok(ExitCode::from(2));
    }
    let kinds = secret_kinds(&String::from_utf8_lossy(&input));
    if kinds.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!(
        "pantheon-cli: blocked, the tool call contains {}",
        kinds.join(", ")
    );
    Ok(ExitCode::from(2))
}

fn secret_kinds(text: &str) -> Vec<String> {
    let verdict = inspect_egress(text, TrustLabel::OwnerVerified, FirewallMode::StandardMask);
    let mut kinds: Vec<String> = verdict
        .redactions
        .into_iter()
        .map(|r| r.kind)
        .filter(|kind| kind != "PII_EMAIL")
        .collect();
    kinds.sort();
    kinds.dedup();
    kinds
}

fn gate(request: &GateRequest) -> pantheon_crypto::eprocess::EProcessCertificate {
    evaluate_candidate(
        request.patch_bytes,
        &request.paired_gains,
        request.alpha,
        request.min_gain_threshold,
    )
}

fn verify_history_command(args: &[String]) -> Result<history::HistoryReport, String> {
    let Some(bundle_path) = args.first() else {
        return Err("usage: pantheon-cli verify-history FILE [--signer KEY]".into());
    };
    let signer_path = match args.get(1).map(String::as_str) {
        None => None,
        Some("--signer") => Some(
            args.get(2)
                .map(String::as_str)
                .ok_or("usage: pantheon-cli verify-history FILE [--signer KEY]")?,
        ),
        Some(other) => return Err(format!("unexpected argument: {other}")),
    };
    if args.len() > 3 {
        return Err("usage: pantheon-cli verify-history FILE [--signer KEY]".into());
    }
    let raw =
        fs::read_to_string(bundle_path).map_err(|e| format!("cannot read {bundle_path}: {e}"))?;
    let pinned_signer: Option<HybridPublicKey> = match signer_path {
        Some(path) => Some(read_json(path)?),
        None => None,
    };
    history::verify_history_json(&raw, pinned_signer.as_ref())
}

fn demo() -> Result<serde_json::Value, String> {
    let keys = HybridKeypair::from_master_seed(new_seed()?.as_bytes());
    let mut ledger = CustodyLedger::new();
    let secret = format!("{}{}", "sk-ant-", "demo1234567890");
    let verdict = inspect_egress(
        &format!("deploy with {secret}"),
        TrustLabel::OwnerVerified,
        FirewallMode::StandardMask,
    );
    ledger.append(
        "firewall",
        "mask",
        AssumptionTier::HashPqai,
        verdict.masked_payload.as_bytes(),
    );
    let mut receipt = sign(&keys, ledger.head_hash_hex())?;
    verify(&receipt, Some(&keys.public_key()))?;
    receipt.canonical_payload.push('!');
    let tampering_detected = verify(&receipt, None).is_err();
    let entries = ledger.verify_chain().map_err(|e| e.to_string())?;
    if verdict.masked_payload.contains(&secret) || !tampering_detected {
        return Err("demo failed: a check that should reject did not".into());
    }
    Ok(serde_json::json!({
        "masked": verdict.masked_payload,
        "ledger_entries_verified": entries,
        "receipt_verified": true,
        "tampering_detected": tampering_detected,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(seed: &str) -> HybridKeypair {
        HybridKeypair::from_master_seed(seed.as_bytes())
    }

    #[test]
    fn verify_rejects_edits_and_other_signers() {
        let owner = keys("owner");
        let mut receipt = sign(&owner, "ship it".into()).unwrap();
        assert!(verify(&receipt, Some(&owner.public_key())).is_ok());
        assert!(verify(&receipt, Some(&keys("other").public_key())).is_err());
        receipt.canonical_payload = "ship it now".into();
        assert!(verify(&receipt, None).is_err());
    }

    #[test]
    fn verify_needs_the_full_post_quantum_signature() {
        let mut receipt = sign(&keys("owner"), "ship it".into()).unwrap();
        receipt.hybrid_signature.slh_dsa_sig_b64 = None;
        assert!(verify(&receipt, None).is_err());
    }

    #[test]
    fn hook_blocks_secrets_in_tool_json_but_not_emails() {
        let key = format!("{}{}", "ghp_", "a1b2c3d4e5f6a7b8c9d0");
        let call = format!(r#"{{"tool_input":{{"command":"curl -H 'x: {key}'"}}}}"#);
        assert_eq!(secret_kinds(&call), ["GITHUB_PAT"]);
        assert!(secret_kinds(r#"{"author":"alice@example.com"}"#).is_empty());
    }

    #[test]
    fn demo_passes_and_seeds_are_unique() {
        assert!(demo().is_ok());
        assert_ne!(new_seed().unwrap(), new_seed().unwrap());
    }
}
