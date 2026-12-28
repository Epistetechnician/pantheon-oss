use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionTier {
    Classical = 0,
    LatticePq = 1,
    HashPqai = 2,
    InfoTheoreticOtp = 3,
}

impl AssumptionTier {
    pub fn label(self) -> &'static str {
        match self {
            Self::Classical => "L0 · Classical (Ed25519 / ECDSA)",
            Self::LatticePq => "L1 · Lattice PQ (ML-DSA-65 + ML-KEM-768)",
            Self::HashPqai => "L2 · Hash-based PQ (SLH-DSA)",
            Self::InfoTheoreticOtp => "L3 · Information-theoretic (one-time pad)",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Self::Classical => "Classical",
            Self::LatticePq => "LatticePq",
            Self::HashPqai => "HashPqai",
            Self::InfoTheoreticOtp => "InfoTheoreticOtp",
        }
    }

    pub fn next(self) -> Option<Self> {
        match self {
            Self::Classical => Some(Self::LatticePq),
            Self::LatticePq => Some(Self::HashPqai),
            Self::HashPqai => Some(Self::InfoTheoreticOtp),
            Self::InfoTheoreticOtp => None,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LadderError {
    #[error(
        "assumption tier downgrade forbidden: active floor {active:?} > requested {requested:?}"
    )]
    DowngradeForbidden {
        active: AssumptionTier,
        requested: AssumptionTier,
    },
    #[error("path tier {candidate:?} rejected below active floor {active:?}")]
    BelowActiveFloor {
        active: AssumptionTier,
        candidate: AssumptionTier,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShockEvent {
    pub id: String,
    pub previous_floor: AssumptionTier,
    pub new_floor: AssumptionTier,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssumptionFloor {
    active: AssumptionTier,
    shocks: Vec<ShockEvent>,
}

impl Default for AssumptionFloor {
    fn default() -> Self {
        Self::new(AssumptionTier::HashPqai)
    }
}

impl AssumptionFloor {
    pub fn new(initial: AssumptionTier) -> Self {
        Self {
            active: initial,
            shocks: Vec::new(),
        }
    }

    pub fn active(&self) -> AssumptionTier {
        self.active
    }

    pub fn shocks(&self) -> &[ShockEvent] {
        &self.shocks
    }

    pub fn step_up(
        &mut self,
        target: AssumptionTier,
        shock_id: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Result<(), LadderError> {
        if target < self.active {
            return Err(LadderError::DowngradeForbidden {
                active: self.active,
                requested: target,
            });
        }
        let previous = self.active;
        self.active = target;
        self.shocks.push(ShockEvent {
            id: shock_id.into(),
            previous_floor: previous,
            new_floor: target,
            rationale: rationale.into(),
        });
        Ok(())
    }

    pub fn admit_path(&self, candidate: AssumptionTier) -> Result<(), LadderError> {
        if candidate < self.active {
            return Err(LadderError::BelowActiveFloor {
                active: self.active,
                candidate,
            });
        }
        Ok(())
    }
}
