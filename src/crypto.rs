//! Cryptographic building blocks.
//!
//! RAMPART does not implement primitives. Hashing is SHA-256 from `sha2`;
//! signatures are Ed25519 from `ed25519-dalek`. This module owns the small
//! amount of glue: digest types, key identifiers, signature blocks, and strict
//! verification.

use std::fmt;
use std::str::FromStr;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::canonical::{domain_separated, Canonical};

/// A SHA-256 digest. Serialized as 64 lowercase hex characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Digest32([u8; 32]);

impl Digest32 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn of(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

impl fmt::Debug for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest32({})", hex::encode(self.0))
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl FromStr for Digest32 {
    type Err = CryptoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != 64 {
            return Err(CryptoError::MalformedDigest);
        }
        let bytes = hex::decode(value).map_err(|_| CryptoError::MalformedDigest)?;
        let array: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::MalformedDigest)?;
        Ok(Self(array))
    }
}

impl Serialize for Digest32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for Digest32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Digest32::from_str(&value).map_err(serde::de::Error::custom)
    }
}

impl Canonical for Digest32 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

/// Hash arbitrary bytes with SHA-256.
pub fn sha256(data: &[u8]) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update(data);
    Digest32(hasher.finalize().into())
}

/// Hash a domain-separated canonical encoding.
pub fn sha256_domain<T: Canonical>(domain: &str, value: &T) -> Digest32 {
    sha256(&domain_separated(domain, value))
}

/// Identifier for an Ed25519 public key: SHA-256 of the 32 raw public-key bytes.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(String);

impl KeyId {
    pub fn from_public_key(key: &VerifyingKey) -> Self {
        Self(sha256(key.as_bytes()).to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.0.len() != 64 || !self.0.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CryptoError::MalformedKeyId);
        }
        Ok(())
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({}…)", &self.0[..self.0.len().min(12)])
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for KeyId {
    type Err = CryptoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let id = Self(value.to_ascii_lowercase());
        id.validate()?;
        Ok(id)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("malformed SHA-256 digest (expected 64 hex characters)")]
    MalformedDigest,
    #[error("malformed key identifier (expected 64 hex characters)")]
    MalformedKeyId,
    #[error("malformed Ed25519 public key")]
    MalformedPublicKey,
    #[error("unsupported signature algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("malformed Ed25519 signature")]
    MalformedSignature,
    #[error("signature verification failed")]
    InvalidSignature,
}

/// The only signature algorithm accepted by this version of RAMPART.
pub const ED25519: &str = "ed25519";

/// A detached signature plus the identity of the key that made it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureBlock {
    pub algorithm: String,
    pub key_id: KeyId,
    /// 128 lowercase hex characters (64 signature bytes).
    pub signature: String,
}

impl SignatureBlock {
    pub fn sign(key_id: &KeyId, signing_key: &SigningKey, message: &[u8]) -> Self {
        let signature = signing_key.sign(message);
        Self {
            algorithm: ED25519.to_string(),
            key_id: key_id.clone(),
            signature: hex::encode(signature.to_bytes()),
        }
    }

    /// Structural validation that does not require a key.
    pub fn validate_shape(&self) -> Result<(), CryptoError> {
        if self.algorithm != ED25519 {
            return Err(CryptoError::UnsupportedAlgorithm(self.algorithm.clone()));
        }
        self.key_id.validate()?;
        if self.signature.len() != 128 {
            return Err(CryptoError::MalformedSignature);
        }
        hex::decode(&self.signature).map_err(|_| CryptoError::MalformedSignature)?;
        Ok(())
    }

    pub fn verify(&self, public_key: &VerifyingKey, message: &[u8]) -> Result<(), CryptoError> {
        self.validate_shape()?;
        let signature_bytes =
            hex::decode(&self.signature).map_err(|_| CryptoError::MalformedSignature)?;
        let signature =
            Signature::from_slice(&signature_bytes).map_err(|_| CryptoError::MalformedSignature)?;
        public_key
            .verify_strict(message, &signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

/// Decode a 64-character hex Ed25519 public key.
pub fn parse_public_key(value: &str) -> Result<VerifyingKey, CryptoError> {
    if value.len() != 64 {
        return Err(CryptoError::MalformedPublicKey);
    }
    let bytes = hex::decode(value).map_err(|_| CryptoError::MalformedPublicKey)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CryptoError::MalformedPublicKey)?;
    VerifyingKey::from_bytes(&array).map_err(|_| CryptoError::MalformedPublicKey)
}

/// Decode a 32-byte Ed25519 seed from hex.
pub fn parse_signing_key(value: &str) -> Result<SigningKey, CryptoError> {
    if value.len() != 64 {
        return Err(CryptoError::MalformedPublicKey);
    }
    let bytes = hex::decode(value).map_err(|_| CryptoError::MalformedPublicKey)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CryptoError::MalformedPublicKey)?;
    Ok(SigningKey::from_bytes(&array))
}

/// Generate a fresh Ed25519 key from the operating system CSPRNG.
pub fn generate_signing_key() -> SigningKey {
    use rand::rngs::OsRng;
    SigningKey::generate(&mut OsRng)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_hex_round_trip() {
        let digest = sha256(b"rampart");
        let text = digest.to_string();
        assert_eq!(text.parse::<Digest32>().unwrap(), digest);
    }

    #[test]
    fn digest_rejects_wrong_length() {
        assert!("abcd".parse::<Digest32>().is_err());
        assert!(format!("{}zz", "0".repeat(62)).parse::<Digest32>().is_err());
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let key = generate_signing_key();
        let key_id = KeyId::from_public_key(&key.verifying_key());
        let block = SignatureBlock::sign(&key_id, &key, b"message");
        block.validate_shape().unwrap();
        block.verify(&key.verifying_key(), b"message").unwrap();
        assert_eq!(
            block.verify(&key.verifying_key(), b"other"),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn signature_rejects_unsupported_algorithm() {
        let key = generate_signing_key();
        let key_id = KeyId::from_public_key(&key.verifying_key());
        let mut block = SignatureBlock::sign(&key_id, &key, b"message");
        block.algorithm = "rsa-pkcs1".into();
        assert!(matches!(
            block.validate_shape(),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));
    }
}
