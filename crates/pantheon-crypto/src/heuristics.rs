use serde::{Deserialize, Serialize};

use crate::eprocess::{EProcessCertificate, evaluate_candidate};
use crate::signing::{
    HybridKeypair, HybridPublicKey, HybridSignature, SigningError, verify_hybrid_signature,
    verify_hybrid_signature_from,
};

pub const HEURISTIC_DOMAIN: &[u8] = b"pantheon.heuristic.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeuristicDraft {
    pub id: String,
    pub title: String,
    pub strategy: String,
    pub basin_break_pattern: String,
    pub origin_track: String,
    pub context_hash: String,
    pub evidence_samples: usize,
    pub provenance_digest: String,
    pub created_epoch_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicArtifact {
    pub id: String,
    pub title: String,
    pub strategy: String,
    pub basin_break_pattern: String,
    pub origin_track: String,
    pub context_hash: String,
    pub evidence_samples: usize,
    pub provenance_digest: String,
    pub created_epoch_s: u64,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeuristicDecision {
    Promoted,
    Rejected,
    Quarantined,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicAdmission {
    pub artifact_id: String,
    pub decision: HeuristicDecision,
    pub reason: String,
    pub signature_verified: bool,
    pub metadata_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<EProcessCertificate>,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

#[allow(clippy::too_many_arguments)]
fn canonical_heuristic_bytes(
    id: &str,
    title: &str,
    strategy: &str,
    basin_break_pattern: &str,
    origin_track: &str,
    context_hash: &str,
    evidence_samples: usize,
    provenance_digest: &str,
    created_epoch_s: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(HEURISTIC_DOMAIN);
    for field in [
        id,
        title,
        strategy,
        basin_break_pattern,
        origin_track,
        context_hash,
        provenance_digest,
    ] {
        push_len_prefixed(&mut out, field.as_bytes());
    }
    out.extend_from_slice(&(evidence_samples as u64).to_le_bytes());
    out.extend_from_slice(&created_epoch_s.to_le_bytes());
    out
}

impl HeuristicDraft {
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical_heuristic_bytes(
            &self.id,
            &self.title,
            &self.strategy,
            &self.basin_break_pattern,
            &self.origin_track,
            &self.context_hash,
            self.evidence_samples,
            &self.provenance_digest,
            self.created_epoch_s,
        )
    }

    pub fn sign(
        self,
        keypair: &HybridKeypair,
        include_full_slh_sig: bool,
    ) -> Result<HeuristicArtifact, SigningError> {
        let message = self.canonical_bytes();
        let signature = keypair.sign(&message, include_full_slh_sig)?;
        Ok(HeuristicArtifact {
            id: self.id,
            title: self.title,
            strategy: self.strategy,
            basin_break_pattern: self.basin_break_pattern,
            origin_track: self.origin_track,
            context_hash: self.context_hash,
            evidence_samples: self.evidence_samples,
            provenance_digest: self.provenance_digest,
            created_epoch_s: self.created_epoch_s,
            signature,
        })
    }
}

impl HeuristicArtifact {
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical_heuristic_bytes(
            &self.id,
            &self.title,
            &self.strategy,
            &self.basin_break_pattern,
            &self.origin_track,
            &self.context_hash,
            self.evidence_samples,
            &self.provenance_digest,
            self.created_epoch_s,
        )
    }
}

fn is_valid_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_metadata(artifact: &HeuristicArtifact) -> Result<(), &'static str> {
    if artifact.id.trim().is_empty() {
        return Err("artifact id must be non-empty");
    }
    if artifact.title.trim().is_empty() {
        return Err("artifact title must be non-empty");
    }
    if artifact.strategy.trim().is_empty() {
        return Err("artifact strategy must be non-empty");
    }
    if artifact.basin_break_pattern.trim().is_empty() {
        return Err("artifact basin_break_pattern must be non-empty");
    }
    if artifact.origin_track.trim().is_empty() {
        return Err("artifact origin_track must be non-empty");
    }
    if artifact.provenance_digest.trim().is_empty() {
        return Err("artifact provenance_digest must be non-empty");
    }
    if !is_valid_hex_64(&artifact.context_hash) {
        return Err("artifact context_hash must be a 64-character hex string");
    }
    Ok(())
}

fn reject(
    artifact_id: &str,
    signature_verified: bool,
    metadata_valid: bool,
    reason: String,
    certificate: Option<EProcessCertificate>,
) -> HeuristicAdmission {
    HeuristicAdmission {
        artifact_id: artifact_id.to_string(),
        decision: HeuristicDecision::Rejected,
        reason,
        signature_verified,
        metadata_valid,
        certificate,
    }
}

fn quarantine(
    artifact_id: &str,
    reason: String,
    certificate: Option<EProcessCertificate>,
) -> HeuristicAdmission {
    HeuristicAdmission {
        artifact_id: artifact_id.to_string(),
        decision: HeuristicDecision::Quarantined,
        reason,
        signature_verified: true,
        metadata_valid: true,
        certificate,
    }
}

#[must_use]
pub fn admit_heuristic(
    artifact: &HeuristicArtifact,
    expected_signer: Option<&HybridPublicKey>,
    require_full_slh_dsa: bool,
    patch_bytes: usize,
    holdout_gains: &[f64],
    alpha: f64,
    min_gain_threshold: f64,
) -> HeuristicAdmission {
    let message = artifact.canonical_bytes();
    let sig_result = match expected_signer {
        Some(pk) => {
            verify_hybrid_signature_from(&message, &artifact.signature, pk, require_full_slh_dsa)
        }
        None => verify_hybrid_signature(&message, &artifact.signature, require_full_slh_dsa),
    };
    if let Err(err) = sig_result {
        return reject(
            &artifact.id,
            false,
            false,
            format!("signature verification failed: {err}"),
            None,
        );
    }

    if let Err(err) = validate_metadata(artifact) {
        return reject(
            &artifact.id,
            true,
            false,
            format!("invalid metadata: {err}"),
            None,
        );
    }

    let params_valid = alpha > 0.0
        && alpha < 1.0
        && (-1.0..=1.0).contains(&min_gain_threshold)
        && holdout_gains.iter().all(|g| (-1.0..=1.0).contains(g));
    if !params_valid {
        return reject(
            &artifact.id,
            true,
            true,
            "invalid e-process parameters or holdout observations out of [-1, 1]".to_string(),
            None,
        );
    }

    if artifact.evidence_samples == 0 || holdout_gains.is_empty() {
        return quarantine(
            &artifact.id,
            "quarantined: valid signature and metadata but insufficient evidence samples"
                .to_string(),
            None,
        );
    }

    let certificate = evaluate_candidate(patch_bytes, holdout_gains, alpha, min_gain_threshold);
    if certificate.admitted {
        HeuristicAdmission {
            artifact_id: artifact.id.clone(),
            decision: HeuristicDecision::Promoted,
            reason: certificate.reason.clone(),
            signature_verified: true,
            metadata_valid: true,
            certificate: Some(certificate),
        }
    } else if certificate.empirical_mean >= min_gain_threshold {
        quarantine(
            &artifact.id,
            format!(
                "quarantined: empirical mean ({:.4}) meets gate ({min_gain_threshold:.4}) but anytime LCB ({:.4}) is insufficient",
                certificate.empirical_mean, certificate.certified_lcb
            ),
            Some(certificate),
        )
    } else {
        reject(
            &artifact.id,
            true,
            true,
            certificate.reason.clone(),
            Some(certificate),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_draft() -> HeuristicDraft {
        HeuristicDraft {
            id: "kyber-001".to_string(),
            title: "Adaptive restart schedule".to_string(),
            strategy: "Reset step size when validation curvature stagnates".to_string(),
            basin_break_pattern: "plateau-oscillation".to_string(),
            origin_track: "track-alpha".to_string(),
            context_hash: "a".repeat(64),
            evidence_samples: 250,
            provenance_digest: "b".repeat(64),
            created_epoch_s: 1_750_000_000,
        }
    }

    fn keypair(seed: &[u8]) -> HybridKeypair {
        HybridKeypair::from_master_seed(seed)
    }

    #[test]
    fn promotes_valid_signed_heuristic_with_certified_lift() {
        let kp = keypair(b"heuristics-promote-seed");
        let pk = kp.public_key();
        let artifact = sample_draft().sign(&kp, true).expect("signing succeeds");
        let gains = vec![0.42; 250];

        let outcome = admit_heuristic(&artifact, Some(&pk), true, 128, &gains, 0.05, 0.10);
        assert_eq!(outcome.decision, HeuristicDecision::Promoted);
        assert!(outcome.signature_verified);
        assert!(outcome.metadata_valid);
        assert!(outcome.certificate.expect("certificate present").admitted);
    }

    #[test]
    fn rejects_goodhart_noise_and_quarantines_insufficient_evidence() {
        let kp = keypair(b"heuristics-goodhart-seed");
        let pk = kp.public_key();
        let artifact = sample_draft().sign(&kp, true).expect("signing succeeds");

        let noise: Vec<f64> = (0..100)
            .map(|i| if i % 2 == 0 { 0.04 } else { -0.02 })
            .collect();
        let rejected = admit_heuristic(&artifact, Some(&pk), true, 1024, &noise, 0.05, 0.05);
        assert_eq!(rejected.decision, HeuristicDecision::Rejected);
        assert!(rejected.signature_verified);
        assert!(rejected.metadata_valid);
        assert!(!rejected.certificate.expect("certificate present").admitted);

        let small_positive = vec![0.42; 5];
        let quarantined =
            admit_heuristic(&artifact, Some(&pk), true, 128, &small_positive, 0.05, 0.10);
        assert_eq!(quarantined.decision, HeuristicDecision::Quarantined);
        assert!(quarantined.signature_verified);
        assert!(quarantined.metadata_valid);
        assert!(
            !quarantined
                .certificate
                .expect("certificate present")
                .admitted
        );

        let empty = admit_heuristic(&artifact, Some(&pk), true, 128, &[], 0.05, 0.10);
        assert_eq!(empty.decision, HeuristicDecision::Quarantined);
        assert!(empty.certificate.is_none());

        let mut zero_evidence = sample_draft();
        zero_evidence.evidence_samples = 0;
        let zero_artifact = zero_evidence.sign(&kp, true).expect("signing succeeds");
        let zero_res = admit_heuristic(
            &zero_artifact,
            Some(&pk),
            true,
            128,
            &vec![0.42; 250],
            0.05,
            0.10,
        );
        assert_eq!(zero_res.decision, HeuristicDecision::Quarantined);
        assert!(zero_res.certificate.is_none());
    }

    #[test]
    fn rejects_tampered_artifact_signature_and_untrusted_signer() {
        let kp = keypair(b"heuristics-signer-a");
        let other = keypair(b"heuristics-signer-b");
        let pk = kp.public_key();
        let mut artifact = sample_draft().sign(&kp, true).expect("signing succeeds");
        let gains = vec![0.42; 250];

        let mut tampered_payload = artifact.clone();
        tampered_payload.strategy.push('!');
        let res = admit_heuristic(&tampered_payload, Some(&pk), true, 128, &gains, 0.05, 0.10);
        assert_eq!(res.decision, HeuristicDecision::Rejected);
        assert!(!res.signature_verified);

        artifact.signature.ed25519_sig_hex = "00".repeat(64);
        let res = admit_heuristic(&artifact, Some(&pk), true, 128, &gains, 0.05, 0.10);
        assert_eq!(res.decision, HeuristicDecision::Rejected);
        assert!(!res.signature_verified);

        let wrong_signer = sample_draft().sign(&other, true).expect("signing succeeds");
        let res = admit_heuristic(&wrong_signer, Some(&pk), true, 128, &gains, 0.05, 0.10);
        assert_eq!(res.decision, HeuristicDecision::Rejected);
        assert!(!res.signature_verified);

        let missing_slh = sample_draft().sign(&kp, false).expect("signing succeeds");
        let res = admit_heuristic(&missing_slh, Some(&pk), true, 128, &gains, 0.05, 0.10);
        assert_eq!(res.decision, HeuristicDecision::Rejected);
        assert!(!res.signature_verified);
    }

    #[test]
    fn rejects_invalid_metadata_context_hash_and_eprocess_inputs() {
        let kp = keypair(b"heuristics-metadata-seed");
        let pk = kp.public_key();
        let gains = vec![0.42; 250];

        let mut empty_title = sample_draft();
        empty_title.title = "   ".to_string();
        let artifact = empty_title.sign(&kp, true).expect("signing succeeds");
        let res = admit_heuristic(&artifact, Some(&pk), true, 128, &gains, 0.05, 0.10);
        assert_eq!(res.decision, HeuristicDecision::Rejected);
        assert!(res.signature_verified);
        assert!(!res.metadata_valid);

        let mut short_hash = sample_draft();
        short_hash.context_hash = "abcd".to_string();
        let artifact = short_hash.sign(&kp, true).expect("signing succeeds");
        let res = admit_heuristic(&artifact, Some(&pk), true, 128, &gains, 0.05, 0.10);
        assert_eq!(res.decision, HeuristicDecision::Rejected);
        assert!(res.signature_verified);
        assert!(!res.metadata_valid);

        let mut non_hex = sample_draft();
        non_hex.context_hash = "g".repeat(64);
        let artifact = non_hex.sign(&kp, true).expect("signing succeeds");
        let res = admit_heuristic(&artifact, Some(&pk), true, 128, &gains, 0.05, 0.10);
        assert_eq!(res.decision, HeuristicDecision::Rejected);
        assert!(res.signature_verified);
        assert!(!res.metadata_valid);

        let valid = sample_draft().sign(&kp, true).expect("signing succeeds");
        let bad_alpha = admit_heuristic(&valid, Some(&pk), true, 128, &gains, 0.0, 0.10);
        assert_eq!(bad_alpha.decision, HeuristicDecision::Rejected);
        let bad_gain = admit_heuristic(&valid, Some(&pk), true, 128, &[f64::NAN; 5], 0.05, 0.10);
        assert_eq!(bad_gain.decision, HeuristicDecision::Rejected);
    }
}
