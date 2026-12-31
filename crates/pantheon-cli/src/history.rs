use std::collections::BTreeMap;

use pantheon_crypto::inclusion::leaf;
use pantheon_crypto::merkle::{Hash, Tree, verify_consistency};
use pantheon_crypto::receipts::{CustodyLedger, ReceiptEntry};
use pantheon_crypto::signing::{HybridPublicKey, HybridSignature, verify_hybrid_signature_from};
use serde::{Deserialize, Serialize};

pub const HISTORY_BUNDLE_SCHEMA: &str = "pantheon.history-bundle.v1";
const PROXY_RECEIPT_SCHEMA: &str = "pantheon.proxy-receipt.v1";

#[derive(Debug, Clone, Deserialize)]
struct ProxyJournalRecord {
    schema: String,
    #[serde(flatten)]
    entry: ReceiptEntry,
    tool: String,
    decision: String,
    redactions_in: usize,
    redactions_out: usize,
    request_digest_hex: String,
    response_digest_hex: String,
    canonical_payload: String,
    hybrid_signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub canonical_payload: String,
    pub hybrid_signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsistencyProofRecord {
    pub first: u64,
    pub second: u64,
    pub first_root: String,
    pub second_root: String,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryBundle {
    pub schema: String,
    #[serde(default)]
    pub signer: Option<HybridPublicKey>,
    pub entries: Vec<ReceiptEntry>,
    #[serde(default)]
    pub expected_head_hash_hex: Option<String>,
    #[serde(default)]
    pub checkpoints: Vec<SignedCheckpoint>,
    #[serde(default)]
    pub consistency_proofs: Vec<ConsistencyProofRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryReport {
    pub valid: bool,
    pub entries_verified: usize,
    pub head_hash_hex: String,
    pub merkle_root_hex: String,
    pub checkpoints_verified: usize,
    pub consistency_proofs_verified: usize,
    pub signer_authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

fn decode_hash(label: &str, value: &str) -> Result<Hash, String> {
    let raw = hex::decode(value).map_err(|_| format!("{label}: invalid hex"))?;
    raw.try_into()
        .map_err(|_| format!("{label}: expected 32-byte digest"))
}

fn parse_checkpoint(payload: &str) -> Result<(u64, Hash, u64), String> {
    let mut parts = payload.split('|');
    if parts.next() != Some("pantheon.ledger-checkpoint.v1") {
        return Err("checkpoint schema mismatch".to_string());
    }
    let size = parts
        .next()
        .and_then(|s| s.strip_prefix("size="))
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "checkpoint missing valid size".to_string())?;
    let root_hex = parts
        .next()
        .and_then(|s| s.strip_prefix("root="))
        .ok_or_else(|| "checkpoint missing root".to_string())?;
    let root = decode_hash("checkpoint root", root_hex)?;
    let epoch = parts
        .next()
        .and_then(|s| s.strip_prefix("epoch="))
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "checkpoint missing valid epoch".to_string())?;
    if parts.next().is_some() {
        return Err("checkpoint has unexpected trailing fields".to_string());
    }
    Ok((size, root, epoch))
}

fn same_pubkey(a: &HybridPublicKey, b: &HybridPublicKey) -> bool {
    a.key_id == b.key_id
        && a.algorithm == b.algorithm
        && a.ed25519_pubkey_hex == b.ed25519_pubkey_hex
        && a.slh_dsa_pubkey_hex == b.slh_dsa_pubkey_hex
}

pub fn verify_history_json(
    raw: &str,
    pinned_signer: Option<&HybridPublicKey>,
) -> Result<HistoryReport, String> {
    if let Ok(bundle) = serde_json::from_str::<HistoryBundle>(raw) {
        return verify_history_bundle(&bundle, pinned_signer);
    }
    let non_empty: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    if non_empty
        .first()
        .is_some_and(|first| serde_json::from_str::<ProxyJournalRecord>(first).is_ok())
    {
        return verify_proxy_jsonl(&non_empty, pinned_signer);
    }
    let bundle: HistoryBundle =
        serde_json::from_str(raw).map_err(|e| format!("invalid history bundle JSON: {e}"))?;
    verify_history_bundle(&bundle, pinned_signer)
}

fn verify_proxy_jsonl(
    lines: &[&str],
    pinned_signer: Option<&HybridPublicKey>,
) -> Result<HistoryReport, String> {
    let mut entries = Vec::with_capacity(lines.len());
    let mut records = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        let rec: ProxyJournalRecord = serde_json::from_str(line)
            .map_err(|e| format!("invalid proxy receipt line {}: {e}", idx + 1))?;
        if rec.schema != PROXY_RECEIPT_SCHEMA {
            return Err(format!(
                "unsupported proxy receipt schema {:?} on line {}: expected {PROXY_RECEIPT_SCHEMA}",
                rec.schema,
                idx + 1
            ));
        }
        entries.push(rec.entry.clone());
        records.push(rec);
    }

    let entries_verified = CustodyLedger::verify_entries(&entries)
        .map_err(|e| format!("ledger chain invalid: {e}"))?;
    let head_hash_hex = entries
        .last()
        .map(|entry| entry.entry_hash_hex.clone())
        .unwrap_or_else(|| "0".repeat(64));

    let mut tree = Tree::default();
    for entry in &entries {
        tree.push(leaf(entry.canonical_line().as_bytes()));
    }
    let merkle_root = tree
        .root(tree.size())
        .ok_or_else(|| "failed to compute Merkle root".to_string())?;
    let merkle_root_hex = hex::encode(merkle_root);

    let mut ed25519_only_count = 0usize;
    let mut key_id_seen: Option<String> = None;
    for (idx, rec) in records.iter().enumerate() {
        let payload_material = format!(
            "tool={}|decision={}|ri={}|ro={}|req={}|resp={}",
            rec.tool,
            rec.decision,
            rec.redactions_in,
            rec.redactions_out,
            rec.request_digest_hex,
            rec.response_digest_hex
        );
        let recomputed_payload_digest = blake3::hash(payload_material.as_bytes())
            .to_hex()
            .to_string();
        if rec.entry.payload_digest_hex != recomputed_payload_digest {
            return Err(format!(
                "proxy receipt line {} metadata does not match payload_digest_hex",
                idx + 1
            ));
        }
        let expected_canonical = format!(
            "{PROXY_RECEIPT_SCHEMA}|seq={}|entry={}|tool={}|decision={}|req={}|resp={}",
            rec.entry.seq,
            rec.entry.entry_hash_hex,
            rec.tool,
            rec.decision,
            rec.request_digest_hex,
            rec.response_digest_hex
        );
        if rec.canonical_payload != expected_canonical {
            return Err(format!(
                "proxy receipt line {} canonical_payload does not match entry fields",
                idx + 1
            ));
        }
        let has_full_slh = rec.hybrid_signature.slh_dsa_sig_b64.is_some();
        if !has_full_slh {
            ed25519_only_count += 1;
        }
        if let Some(signer) = pinned_signer {
            verify_hybrid_signature_from(
                rec.canonical_payload.as_bytes(),
                &rec.hybrid_signature,
                signer,
                has_full_slh,
            )
            .map_err(|e| format!("proxy receipt line {} signature invalid: {e}", idx + 1))?;
        } else {
            pantheon_crypto::signing::verify_hybrid_signature(
                rec.canonical_payload.as_bytes(),
                &rec.hybrid_signature,
                has_full_slh,
            )
            .map_err(|e| format!("proxy receipt line {} signature invalid: {e}", idx + 1))?;
        }
        match &key_id_seen {
            None => key_id_seen = Some(rec.hybrid_signature.key_id.clone()),
            Some(prev) if prev != &rec.hybrid_signature.key_id => {
                return Err(format!(
                    "proxy receipt line {} mixes signer key_id {} with {}",
                    idx + 1,
                    rec.hybrid_signature.key_id,
                    prev
                ));
            }
            Some(_) => {}
        }
    }

    let signer_authenticated = pinned_signer.is_some() && !records.is_empty();
    let mut warnings = Vec::new();
    if !signer_authenticated {
        warnings.push("proxy receipts verified against self-asserted embedded keys; pass --signer with a trusted .pub.json key to authenticate the signer".to_string());
    }
    if ed25519_only_count > 0 {
        warnings.push(format!(
            "{ed25519_only_count} of {entries_verified} entries are Ed25519-only (SLH-DSA signature omitted; NOT post-quantum verified)"
        ));
    }
    let warning = (!warnings.is_empty()).then(|| warnings.join("; "));

    Ok(HistoryReport {
        valid: true,
        entries_verified,
        head_hash_hex,
        merkle_root_hex,
        checkpoints_verified: 0,
        consistency_proofs_verified: 0,
        signer_authenticated,
        signer_key_id: key_id_seen,
        warning,
    })
}

pub fn verify_history_bundle(
    bundle: &HistoryBundle,
    pinned_signer: Option<&HybridPublicKey>,
) -> Result<HistoryReport, String> {
    if bundle.schema != HISTORY_BUNDLE_SCHEMA {
        return Err(format!(
            "unsupported schema {:?}: expected {HISTORY_BUNDLE_SCHEMA}",
            bundle.schema
        ));
    }

    let entries_verified = CustodyLedger::verify_entries(&bundle.entries)
        .map_err(|e| format!("ledger chain invalid: {e}"))?;
    let head_hash_hex = bundle
        .entries
        .last()
        .map(|entry| entry.entry_hash_hex.clone())
        .unwrap_or_else(|| "0".repeat(64));

    if let Some(expected) = bundle.expected_head_hash_hex.as_deref()
        && expected != head_hash_hex
    {
        return Err(format!(
            "head hash mismatch: expected {expected}, computed {head_hash_hex}"
        ));
    }

    let mut tree = Tree::default();
    for entry in &bundle.entries {
        tree.push(leaf(entry.canonical_line().as_bytes()));
    }
    let tree_size = tree.size();
    let merkle_root = tree
        .root(tree_size)
        .ok_or_else(|| "failed to compute Merkle root".to_string())?;
    let merkle_root_hex = hex::encode(merkle_root);

    let effective_signer: Option<&HybridPublicKey> = match (pinned_signer, bundle.signer.as_ref()) {
        (Some(pinned), Some(embedded)) => {
            if !same_pubkey(pinned, embedded) {
                return Err("bundle signer does not match pinned --signer key".to_string());
            }
            Some(pinned)
        }
        (Some(pinned), None) => Some(pinned),
        (None, Some(embedded)) => Some(embedded),
        (None, None) => None,
    };

    let mut seen_checkpoints: BTreeMap<u64, Hash> = BTreeMap::new();
    for (idx, cp) in bundle.checkpoints.iter().enumerate() {
        let signer = effective_signer.ok_or_else(|| {
            format!("checkpoint {idx} present without --signer or embedded signer key")
        })?;
        verify_hybrid_signature_from(
            cp.canonical_payload.as_bytes(),
            &cp.hybrid_signature,
            signer,
            true,
        )
        .map_err(|e| format!("checkpoint {idx} signature invalid: {e}"))?;

        let (size, root, _epoch) = parse_checkpoint(&cp.canonical_payload)
            .map_err(|e| format!("checkpoint {idx}: {e}"))?;
        if size > tree_size {
            return Err(format!(
                "checkpoint {idx} covers {size} entries, but bundle only contains {tree_size} (truncated)"
            ));
        }
        let expected_root = tree
            .root(size)
            .ok_or_else(|| format!("checkpoint {idx} root unavailable for size {size}"))?;
        if root != expected_root {
            return Err(format!(
                "checkpoint {idx} equivocation: signed root {} != computed root {} at size {size}",
                hex::encode(root),
                hex::encode(expected_root)
            ));
        }
        if let Some(prev_root) = seen_checkpoints.insert(size, root)
            && prev_root != root
        {
            return Err(format!(
                "equivocating checkpoints at size {size}: {} != {}",
                hex::encode(prev_root),
                hex::encode(root)
            ));
        }
    }

    for (idx, proof) in bundle.consistency_proofs.iter().enumerate() {
        if proof.first > proof.second || proof.second > tree_size {
            return Err(format!(
                "consistency proof {idx} range ({}, {}) out of bounds for size {tree_size}",
                proof.first, proof.second
            ));
        }
        let first_root = decode_hash("consistency first_root", &proof.first_root)?;
        let second_root = decode_hash("consistency second_root", &proof.second_root)?;
        let path: Vec<Hash> = proof
            .path
            .iter()
            .enumerate()
            .map(|(step, node)| decode_hash(&format!("consistency path[{step}]"), node))
            .collect::<Result<_, _>>()?;
        let computed_first = tree
            .root(proof.first)
            .ok_or_else(|| format!("consistency proof {idx}: missing first root"))?;
        let computed_second = tree
            .root(proof.second)
            .ok_or_else(|| format!("consistency proof {idx}: missing second root"))?;
        if first_root != computed_first {
            return Err(format!(
                "consistency proof {idx} first_root mismatch at size {}",
                proof.first
            ));
        }
        if second_root != computed_second {
            return Err(format!(
                "consistency proof {idx} second_root mismatch at size {}",
                proof.second
            ));
        }
        if !verify_consistency(proof.first, proof.second, first_root, second_root, &path) {
            return Err(format!(
                "consistency proof {idx} failed RFC 9162 verification ({} -> {})",
                proof.first, proof.second
            ));
        }
    }

    let checkpoints_verified = bundle.checkpoints.len();
    let signer_authenticated = pinned_signer.is_some() && checkpoints_verified > 0;
    let warning = if checkpoints_verified == 0 {
        Some(
            "no signed checkpoints present; only internal hash chain and proofs were verified"
                .to_string(),
        )
    } else if !signer_authenticated {
        Some("checkpoints verified against self-asserted bundle.signer; pass --signer with a trusted key to authenticate the signer".to_string())
    } else {
        None
    };

    Ok(HistoryReport {
        valid: true,
        entries_verified,
        head_hash_hex,
        merkle_root_hex,
        checkpoints_verified,
        consistency_proofs_verified: bundle.consistency_proofs.len(),
        signer_authenticated,
        signer_key_id: (checkpoints_verified > 0)
            .then(|| effective_signer.map(|s| s.key_id.clone()))
            .flatten(),
        warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pantheon_crypto::assumption_ladder::AssumptionTier;
    use pantheon_crypto::signing::HybridKeypair;

    fn make_checkpoint(
        kp: &HybridKeypair,
        size: u64,
        root: Hash,
        epoch: u64,
        full_slh: bool,
    ) -> SignedCheckpoint {
        let canonical_payload = format!(
            "pantheon.ledger-checkpoint.v1|size={size}|root={}|epoch={epoch}",
            hex::encode(root)
        );
        let hybrid_signature = kp.sign(canonical_payload.as_bytes(), full_slh).unwrap();
        SignedCheckpoint {
            canonical_payload,
            hybrid_signature,
        }
    }

    fn valid_bundle() -> (HybridKeypair, HistoryBundle) {
        let kp = HybridKeypair::from_master_seed(b"pantheon-history-test-seed");
        let mut ledger = CustodyLedger::new();
        for i in 0..6_u8 {
            ledger.append("test", "event", AssumptionTier::HashPqai, &[i]);
        }
        let entries = ledger.entries().to_vec();
        let mut tree = Tree::default();
        for entry in &entries {
            tree.push(leaf(entry.canonical_line().as_bytes()));
        }
        let cp3 = make_checkpoint(&kp, 3, tree.root(3).unwrap(), 1_760_000_100, true);
        let cp6 = make_checkpoint(&kp, 6, tree.root(6).unwrap(), 1_760_000_700, true);
        let proof_path = tree
            .consistency(3, 6)
            .unwrap()
            .into_iter()
            .map(hex::encode)
            .collect();
        let bundle = HistoryBundle {
            schema: HISTORY_BUNDLE_SCHEMA.to_string(),
            signer: Some(kp.public_key()),
            entries,
            expected_head_hash_hex: Some(ledger.head_hash_hex()),
            checkpoints: vec![cp3, cp6],
            consistency_proofs: vec![ConsistencyProofRecord {
                first: 3,
                second: 6,
                first_root: hex::encode(tree.root(3).unwrap()),
                second_root: hex::encode(tree.root(6).unwrap()),
                path: proof_path,
            }],
        };
        (kp, bundle)
    }

    #[test]
    fn valid_bundle_verifies_with_pinned_signer() {
        let (kp, bundle) = valid_bundle();
        let report = verify_history_bundle(&bundle, Some(&kp.public_key())).unwrap();
        assert!(report.valid);
        assert!(report.signer_authenticated);
        assert_eq!(report.entries_verified, 6);
        assert_eq!(report.checkpoints_verified, 2);
        assert_eq!(report.consistency_proofs_verified, 1);
        assert_eq!(report.warning, None);
    }

    #[test]
    fn unpinned_bundle_reports_unauthenticated_warning() {
        let (_kp, bundle) = valid_bundle();
        let report = verify_history_bundle(&bundle, None).unwrap();
        assert!(report.valid);
        assert!(!report.signer_authenticated);
        assert!(report.warning.is_some());
    }

    #[test]
    fn rejects_tampered_entry_and_head_mismatch() {
        let (kp, mut bundle) = valid_bundle();
        bundle.entries[2].action = "tampered".to_string();
        assert!(verify_history_bundle(&bundle, Some(&kp.public_key())).is_err());

        let (kp2, mut bundle2) = valid_bundle();
        bundle2.expected_head_hash_hex = Some("ff".repeat(32));
        assert!(
            verify_history_bundle(&bundle2, Some(&kp2.public_key()))
                .unwrap_err()
                .contains("head hash mismatch")
        );
    }

    #[test]
    fn rejects_tail_truncation_and_front_truncation() {
        let (kp, mut tail) = valid_bundle();
        tail.entries.pop();
        tail.expected_head_hash_hex = None;
        assert!(
            verify_history_bundle(&tail, Some(&kp.public_key()))
                .unwrap_err()
                .contains("truncated")
        );

        let (kp2, mut front) = valid_bundle();
        front.entries.remove(0);
        front.expected_head_hash_hex = None;
        assert!(
            verify_history_bundle(&front, Some(&kp2.public_key()))
                .unwrap_err()
                .contains("ledger chain invalid")
        );
    }

    #[test]
    fn rejects_equivocating_checkpoint_and_bad_consistency_proof() {
        let (kp, mut bundle) = valid_bundle();
        let forged_root = [9u8; 32];
        bundle
            .checkpoints
            .push(make_checkpoint(&kp, 3, forged_root, 1_760_000_200, true));
        assert!(
            verify_history_bundle(&bundle, Some(&kp.public_key()))
                .unwrap_err()
                .contains("equivocation")
        );

        let (kp2, mut bundle2) = valid_bundle();
        let mut first = bundle2.consistency_proofs[0].path[0].clone();
        first.replace_range(0..2, if first.starts_with("00") { "ff" } else { "00" });
        bundle2.consistency_proofs[0].path[0] = first;
        assert!(
            verify_history_bundle(&bundle2, Some(&kp2.public_key()))
                .unwrap_err()
                .contains("RFC 9162")
        );

        let (kp3, mut bundle3) = valid_bundle();
        bundle3.consistency_proofs[0].first = 6;
        bundle3.consistency_proofs[0].second = 3;
        assert!(
            verify_history_bundle(&bundle3, Some(&kp3.public_key()))
                .unwrap_err()
                .contains("out of bounds")
        );
    }

    #[test]
    fn rejects_wrong_signer_and_digest_only_checkpoint_sig() {
        let (_kp, bundle) = valid_bundle();
        let other = HybridKeypair::from_master_seed(b"other-signer");
        assert!(verify_history_bundle(&bundle, Some(&other.public_key())).is_err());

        let (kp2, mut bundle2) = valid_bundle();
        let mut tree = Tree::default();
        for entry in &bundle2.entries {
            tree.push(leaf(entry.canonical_line().as_bytes()));
        }
        bundle2.checkpoints[0] =
            make_checkpoint(&kp2, 3, tree.root(3).unwrap(), 1_760_000_100, false);
        assert!(verify_history_bundle(&bundle2, Some(&kp2.public_key())).is_err());
    }
}
