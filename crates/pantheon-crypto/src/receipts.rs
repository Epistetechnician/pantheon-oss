use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::assumption_ladder::AssumptionTier;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CustodyError {
    #[error("grant attenuation cannot widen capability: {0}")]
    WideningForbidden(&'static str),
    #[error("receipt chain verification failed at seq {seq}: {reason}")]
    ChainTampered { seq: u64, reason: &'static str },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityGrant {
    pub grant_id: String,
    pub room_id: String,
    pub subject: String,
    pub max_cpu_millis: u32,
    pub max_mem_mib: u32,
    pub max_timeout_secs: u32,
    pub allow_egress: bool,
    pub expires_epoch_s: u64,
    pub attenuation_depth: u32,
}

impl CapabilityGrant {
    pub fn attenuate(&self, narrower: &Self) -> Result<Self, CustodyError> {
        if narrower.room_id != self.room_id {
            return Err(CustodyError::WideningForbidden("room_id mismatch"));
        }
        if narrower.max_cpu_millis > self.max_cpu_millis {
            return Err(CustodyError::WideningForbidden("max_cpu_millis widened"));
        }
        if narrower.max_mem_mib > self.max_mem_mib {
            return Err(CustodyError::WideningForbidden("max_mem_mib widened"));
        }
        if narrower.max_timeout_secs > self.max_timeout_secs {
            return Err(CustodyError::WideningForbidden("max_timeout_secs widened"));
        }
        if narrower.allow_egress && !self.allow_egress {
            return Err(CustodyError::WideningForbidden("allow_egress widened"));
        }
        if narrower.expires_epoch_s > self.expires_epoch_s {
            return Err(CustodyError::WideningForbidden("expires_epoch_s widened"));
        }
        let mut out = narrower.clone();
        out.attenuation_depth = self.attenuation_depth + 1;
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptEntry {
    pub seq: u64,
    pub prev_hash_hex: String,
    pub subsystem: String,
    pub action: String,
    pub tier: AssumptionTier,
    pub payload_digest_hex: String,
    pub entry_hash_hex: String,
}

impl ReceiptEntry {
    pub fn canonical_line(&self) -> String {
        format!(
            "pantheon.receipt.v1|{}|{}|{}|{}|{:?}|{}",
            self.seq,
            self.prev_hash_hex,
            self.subsystem,
            self.action,
            self.tier,
            self.payload_digest_hex
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustodyLedger {
    entries: Vec<ReceiptEntry>,
}

impl CustodyLedger {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn entries(&self) -> &[ReceiptEntry] {
        &self.entries
    }

    pub fn head_hash_hex(&self) -> String {
        self.entries
            .last()
            .map(|e| e.entry_hash_hex.clone())
            .unwrap_or_else(|| "0".repeat(64))
    }

    pub fn append(
        &mut self,
        subsystem: impl Into<String>,
        action: impl Into<String>,
        tier: AssumptionTier,
        payload: &[u8],
    ) -> ReceiptEntry {
        let seq = self.entries.len() as u64;
        let prev_hash_hex = self.head_hash_hex();
        let subsystem = subsystem.into();
        let action = action.into();
        let payload_digest_hex = blake3::hash(payload).to_hex().to_string();
        let entry_hash_hex = Self::compute_entry_hash(
            seq,
            &prev_hash_hex,
            &subsystem,
            &action,
            tier,
            &payload_digest_hex,
        );
        let entry = ReceiptEntry {
            seq,
            prev_hash_hex,
            subsystem,
            action,
            tier,
            payload_digest_hex,
            entry_hash_hex,
        };
        self.entries.push(entry.clone());
        entry
    }

    pub fn verify_chain(&self) -> Result<usize, CustodyError> {
        Self::verify_entries(&self.entries)
    }

    pub fn verify_entries(entries: &[ReceiptEntry]) -> Result<usize, CustodyError> {
        let mut expected_prev = "0".repeat(64);
        for (idx, entry) in entries.iter().enumerate() {
            if entry.seq != idx as u64 {
                return Err(CustodyError::ChainTampered {
                    seq: entry.seq,
                    reason: "non-contiguous sequence number",
                });
            }
            if entry.prev_hash_hex != expected_prev {
                return Err(CustodyError::ChainTampered {
                    seq: entry.seq,
                    reason: "broken previous hash link",
                });
            }
            let recomputed = Self::compute_entry_hash(
                entry.seq,
                &entry.prev_hash_hex,
                &entry.subsystem,
                &entry.action,
                entry.tier,
                &entry.payload_digest_hex,
            );
            if entry.entry_hash_hex != recomputed {
                return Err(CustodyError::ChainTampered {
                    seq: entry.seq,
                    reason: "entry digest mismatch",
                });
            }
            expected_prev = entry.entry_hash_hex.clone();
        }
        Ok(entries.len())
    }

    fn compute_entry_hash(
        seq: u64,
        prev_hash_hex: &str,
        subsystem: &str,
        action: &str,
        tier: AssumptionTier,
        payload_digest_hex: &str,
    ) -> String {
        let canonical = format!(
            "pantheon.receipt.v1|{seq}|{prev_hash_hex}|{subsystem}|{action}|{tier:?}|{payload_digest_hex}"
        );
        blake3::hash(canonical.as_bytes()).to_hex().to_string()
    }
}
