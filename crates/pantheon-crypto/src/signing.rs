use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey, Verifier as _, VerifyingKey,
};
use fips205::slh_dsa_sha2_128f::{
    PK_LEN as SLH_PK_LEN, PrivateKey as SlhPrivateKey, PublicKey as SlhPublicKey,
    SIG_LEN as SLH_SIG_LEN,
};
use fips205::traits::{KeyGen as _, SerDes, Signer as _, Verifier as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const SLH_CONTEXT: &[u8] = b"pantheon.lorien.v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SigningError {
    #[error("invalid hex or base64 encoding: {0}")]
    Encoding(&'static str),
    #[error("ed25519 signature verification failed")]
    Ed25519Invalid,
    #[error("FIPS 205 SLH-DSA-SHA2-128f verification failed")]
    SlhDsaInvalid,
    #[error("FIPS 205 signing error: {0}")]
    SlhDsaSign(&'static str),
    #[error("payload digest mismatch")]
    DigestMismatch,
    #[error("signature was not made by the expected signer")]
    UntrustedSigner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pub algorithm: String,
    pub key_id: String,
    pub ed25519_pubkey_hex: String,
    pub slh_dsa_pubkey_hex: String,
    pub slh_dsa_pk_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSignature {
    pub algorithm: String,
    pub key_id: String,
    pub message_sha256_hex: String,
    pub ed25519_pubkey_hex: String,
    pub ed25519_sig_hex: String,
    pub slh_dsa_pubkey_hex: String,
    pub slh_dsa_sig_sha256_hex: String,
    pub slh_dsa_sig_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slh_dsa_sig_b64: Option<String>,
}

pub struct HybridKeypair {
    key_id: String,
    ed_signing: SigningKey,
    ed_verifying: VerifyingKey,
    slh_private: SlhPrivateKey,
    slh_public: SlhPublicKey,
}

fn derive_seed_32(domain: &[u8], master_seed: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(master_seed);
    h.finalize().into()
}

fn derive_seed_16(domain: &[u8], master_seed: &[u8]) -> [u8; 16] {
    let full = derive_seed_32(domain, master_seed);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

impl HybridKeypair {
    pub fn from_master_seed(master_seed: &[u8]) -> Self {
        let ed_seed = derive_seed_32(b"pantheon.hybrid.ed25519.v1|", master_seed);
        let ed_signing = SigningKey::from_bytes(&ed_seed);
        let ed_verifying = ed_signing.verifying_key();

        let sk_seed = derive_seed_16(b"pantheon.hybrid.slh.sk_seed.v1|", master_seed);
        let sk_prf = derive_seed_16(b"pantheon.hybrid.slh.sk_prf.v1|", master_seed);
        let pk_seed = derive_seed_16(b"pantheon.hybrid.slh.pk_seed.v1|", master_seed);
        let (slh_public, slh_private) =
            fips205::slh_dsa_sha2_128f::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);

        let key_id_hash = blake3::hash(
            &[
                ed_verifying.to_bytes().as_slice(),
                slh_public.clone().into_bytes().as_slice(),
            ]
            .concat(),
        );
        let key_id = format!("lorien-{}", &key_id_hash.to_hex()[..16]);

        Self {
            key_id,
            ed_signing,
            ed_verifying,
            slh_private,
            slh_public,
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            algorithm: "Ed25519+SLH-DSA-SHA2-128f".to_string(),
            key_id: self.key_id.clone(),
            ed25519_pubkey_hex: hex::encode(self.ed_verifying.to_bytes()),
            slh_dsa_pubkey_hex: hex::encode(self.slh_public.clone().into_bytes()),
            slh_dsa_pk_bytes: SLH_PK_LEN,
        }
    }

    pub fn sign(
        &self,
        message: &[u8],
        include_full_slh_sig: bool,
    ) -> Result<HybridSignature, SigningError> {
        let mut h = Sha256::new();
        h.update(message);
        let msg_hash: [u8; 32] = h.finalize().into();

        let ed_sig = self.ed_signing.sign(message);
        let slh_bytes: [u8; SLH_SIG_LEN] = self
            .slh_private
            .try_sign(message, SLH_CONTEXT, false)
            .map_err(SigningError::SlhDsaSign)?;

        let mut sh = Sha256::new();
        sh.update(slh_bytes);
        let slh_digest: [u8; 32] = sh.finalize().into();

        Ok(HybridSignature {
            algorithm: "Ed25519+SLH-DSA-SHA2-128f".to_string(),
            key_id: self.key_id.clone(),
            message_sha256_hex: hex::encode(msg_hash),
            ed25519_pubkey_hex: hex::encode(self.ed_verifying.to_bytes()),
            ed25519_sig_hex: hex::encode(ed_sig.to_bytes()),
            slh_dsa_pubkey_hex: hex::encode(self.slh_public.clone().into_bytes()),
            slh_dsa_sig_sha256_hex: hex::encode(slh_digest),
            slh_dsa_sig_bytes: SLH_SIG_LEN,
            slh_dsa_sig_b64: if include_full_slh_sig {
                Some(BASE64.encode(slh_bytes))
            } else {
                None
            },
        })
    }
}

pub fn verify_hybrid_signature_from(
    message: &[u8],
    sig: &HybridSignature,
    signer: &HybridPublicKey,
    require_full_slh_dsa: bool,
) -> Result<(), SigningError> {
    if sig.key_id != signer.key_id
        || sig.ed25519_pubkey_hex != signer.ed25519_pubkey_hex
        || sig.slh_dsa_pubkey_hex != signer.slh_dsa_pubkey_hex
    {
        return Err(SigningError::UntrustedSigner);
    }
    verify_hybrid_signature(message, sig, require_full_slh_dsa)
}

pub fn verify_hybrid_signature(
    message: &[u8],
    sig: &HybridSignature,
    require_full_slh_dsa: bool,
) -> Result<(), SigningError> {
    let mut h = Sha256::new();
    h.update(message);
    let expected_msg_hex = hex::encode(h.finalize());
    if expected_msg_hex != sig.message_sha256_hex {
        return Err(SigningError::DigestMismatch);
    }

    let ed_pk_bytes: [u8; 32] = hex::decode(&sig.ed25519_pubkey_hex)
        .map_err(|_| SigningError::Encoding("ed25519_pubkey_hex"))?
        .try_into()
        .map_err(|_| SigningError::Encoding("ed25519 pubkey length"))?;
    let ed_sig_bytes: [u8; 64] = hex::decode(&sig.ed25519_sig_hex)
        .map_err(|_| SigningError::Encoding("ed25519_sig_hex"))?
        .try_into()
        .map_err(|_| SigningError::Encoding("ed25519 sig length"))?;
    let ed_pk = VerifyingKey::from_bytes(&ed_pk_bytes).map_err(|_| SigningError::Ed25519Invalid)?;
    let ed_sig = EdSignature::from_bytes(&ed_sig_bytes);
    ed_pk
        .verify(message, &ed_sig)
        .map_err(|_| SigningError::Ed25519Invalid)?;

    let slh_pk_bytes: [u8; SLH_PK_LEN] = hex::decode(&sig.slh_dsa_pubkey_hex)
        .map_err(|_| SigningError::Encoding("slh_dsa_pubkey_hex"))?
        .try_into()
        .map_err(|_| SigningError::Encoding("slh_dsa pubkey length"))?;
    let slh_pk =
        SlhPublicKey::try_from_bytes(slh_pk_bytes).map_err(|_| SigningError::SlhDsaInvalid)?;

    if let Some(b64) = &sig.slh_dsa_sig_b64 {
        let raw = BASE64
            .decode(b64)
            .map_err(|_| SigningError::Encoding("slh_dsa_sig_b64"))?;
        let arr: [u8; SLH_SIG_LEN] = raw
            .try_into()
            .map_err(|_| SigningError::Encoding("slh_dsa sig length"))?;
        let mut sh = Sha256::new();
        sh.update(arr);
        if hex::encode(sh.finalize()) != sig.slh_dsa_sig_sha256_hex {
            return Err(SigningError::SlhDsaInvalid);
        }
        if !slh_pk.verify(message, &arr, SLH_CONTEXT) {
            return Err(SigningError::SlhDsaInvalid);
        }
    } else if require_full_slh_dsa {
        return Err(SigningError::SlhDsaInvalid);
    }

    Ok(())
}
