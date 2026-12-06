//! Typed signature keys (wire v0.6).
//!
//! A public key is `<identifier>:<hex>`; a signature is bare hex and takes
//! its algorithm from the key it is checked under. Two algorithms:
//!
//! | Identifier | Scheme | Key | Signature |
//! |---|---|---|---|
//! | `mldsa44` | ML-DSA-44 (FIPS 204), pure, empty context | 1312 | 2420 |
//! | `rsa3072-pss-sha256` | RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt, e = 65537 | 384 (modulus) | 384 |
//!
//! The same bytes under the same identifier are the browserid typed key
//! `<identifier>:<base64url>`.
//!
//! This module is `#[path]`-included by `sbo-wasm`, so it depends only on
//! what compiles to wasm32. RSA verification uses `ring`, which is not
//! built for wasm32: there [`verify`] refuses an RSA key. The browser signs
//! with WebCrypto and never verifies.

use crate::error::CryptoError;
use ml_dsa::{KeyExport, Keypair, MlDsa44, SignatureEncoding, Signer as _};

/// A signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Algorithm {
    MlDsa44,
    Rsa3072PssSha256,
}

impl Algorithm {
    /// The wire identifier.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::MlDsa44 => "mldsa44",
            Algorithm::Rsa3072PssSha256 => "rsa3072-pss-sha256",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mldsa44" => Some(Algorithm::MlDsa44),
            "rsa3072-pss-sha256" => Some(Algorithm::Rsa3072PssSha256),
            _ => None,
        }
    }

    /// The JWS `alg` value of this algorithm (browserid v2 §2).
    pub fn jws_alg(self) -> &'static str {
        match self {
            Algorithm::MlDsa44 => "ML-DSA-44",
            Algorithm::Rsa3072PssSha256 => "PS256",
        }
    }

    /// Exact public key length in bytes.
    pub fn public_key_len(self) -> usize {
        match self {
            Algorithm::MlDsa44 => 1312,
            Algorithm::Rsa3072PssSha256 => 384,
        }
    }

    /// Exact signature length in bytes.
    pub fn signature_len(self) -> usize {
        match self {
            Algorithm::MlDsa44 => 2420,
            Algorithm::Rsa3072PssSha256 => 384,
        }
    }
}

/// A public key and its algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    pub algorithm: Algorithm,
    pub bytes: Vec<u8>,
}

/// Seed of an ML-DSA-44 signing key.
pub struct SecretKey {
    pub bytes: [u8; 32],
}

/// An ML-DSA-44 signing key, held as its 32-byte seed.
pub struct SigningKey {
    seed: [u8; 32],
    inner: Box<ml_dsa::SigningKey<MlDsa44>>,
}

/// A signature. Its algorithm is that of the key it is verified under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(pub Vec<u8>);

impl SigningKey {
    /// Generate a new random signing key
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::from_bytes(&seed)
    }

    /// Create a signing key from its 32-byte seed
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let sk = ml_dsa::SigningKey::<MlDsa44>::from_seed(&(*bytes).into());
        Self { seed: *bytes, inner: Box::new(sk) }
    }

    /// Get the 32-byte seed (secret key bytes)
    pub fn to_bytes(&self) -> [u8; 32] {
        self.seed
    }

    /// Get the public key
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            algorithm: Algorithm::MlDsa44,
            bytes: self.inner.verifying_key().to_bytes().to_vec(),
        }
    }

    /// Sign a message. Deterministic.
    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.inner.sign(message).to_bytes().to_vec())
    }
}

/// Verify a signature under `public_key`, with that key's algorithm.
pub fn verify(public_key: &PublicKey, message: &[u8], signature: &Signature) -> Result<(), CryptoError> {
    let alg = public_key.algorithm;
    if public_key.bytes.len() != alg.public_key_len() {
        return Err(CryptoError::InvalidPublicKey);
    }
    if signature.0.len() != alg.signature_len() {
        return Err(CryptoError::InvalidSignature);
    }
    let ok = match alg {
        Algorithm::MlDsa44 => {
            let enc: &ml_dsa::EncodedVerifyingKey<MlDsa44> =
                public_key.bytes[..].try_into().map_err(|_| CryptoError::InvalidPublicKey)?;
            let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(enc);
            match ml_dsa::Signature::<MlDsa44>::try_from(&signature.0[..]) {
                Ok(sig) => vk.verify_with_context(message, &[], &sig),
                Err(_) => false,
            }
        }
        Algorithm::Rsa3072PssSha256 => rsa_pss_verify(&public_key.bytes, message, &signature.0)?,
    };
    if ok { Ok(()) } else { Err(CryptoError::InvalidSignature) }
}

#[cfg(not(target_arch = "wasm32"))]
fn rsa_pss_verify(modulus: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
    // ring's PSS verification fixes the salt length to the hash length (32)
    // and MGF1 to the same hash.
    Ok(ring::signature::RsaPublicKeyComponents { n: modulus, e: &[1u8, 0, 1][..] }
        .verify(&ring::signature::RSA_PSS_2048_8192_SHA256, message, signature)
        .is_ok())
}

#[cfg(target_arch = "wasm32")]
fn rsa_pss_verify(_modulus: &[u8], _message: &[u8], _signature: &[u8]) -> Result<bool, CryptoError> {
    Err(CryptoError::UnknownAlgorithm("rsa3072-pss-sha256 verification is not built for wasm32".to_string()))
}

/// Sign a message (convenience function)
pub fn sign(secret_key: &SecretKey, message: &[u8]) -> Signature {
    SigningKey::from_bytes(&secret_key.bytes).sign(message)
}

impl PublicKey {
    /// Parse `<identifier>:<hex>`. The hex is lowercase and exactly the
    /// length the algorithm fixes. An RSA modulus must be exactly 3072 bits
    /// and odd.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let (name, hex_str) = s
            .split_once(':')
            .ok_or_else(|| CryptoError::UnknownAlgorithm(s.chars().take(40).collect()))?;
        let algorithm = Algorithm::from_name(name)
            .ok_or_else(|| CryptoError::UnknownAlgorithm(name.chars().take(40).collect()))?;
        if hex_str.len() != 2 * algorithm.public_key_len()
            || hex_str.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err(CryptoError::InvalidPublicKey);
        }
        let bytes = hex::decode(hex_str).map_err(|_| CryptoError::InvalidPublicKey)?;
        if algorithm == Algorithm::Rsa3072PssSha256 && (bytes[0] & 0x80 == 0 || bytes[bytes.len() - 1] & 1 == 0) {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(Self { algorithm, bytes })
    }

    /// Format as `<identifier>:<hex>`
    #[allow(clippy::inherent_to_string)]
    pub fn to_string(&self) -> String {
        format!("{}:{}", self.algorithm.name(), hex::encode(&self.bytes))
    }
}

impl Signature {
    /// The placeholder carried by a message that has not been signed yet.
    pub fn unsigned() -> Self {
        Signature(Vec::new())
    }

    /// Parse from a lowercase hex string. The length is checked against the
    /// key's algorithm at verification, and by the wire parser (Rule 10).
    pub fn parse(hex_str: &str) -> Result<Self, CryptoError> {
        if hex_str.is_empty() || hex_str.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(CryptoError::InvalidSignature);
        }
        hex::decode(hex_str).map(Signature).map_err(|_| CryptoError::InvalidSignature)
    }

    /// Format as hex string
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa_round_trip_and_typing() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pk = key.public_key();
        assert_eq!(pk.bytes.len(), 1312);
        let s = pk.to_string();
        assert!(s.starts_with("mldsa44:"));
        assert_eq!(PublicKey::parse(&s).unwrap(), pk);
        let sig = key.sign(b"msg");
        assert_eq!(sig.0.len(), 2420);
        assert_eq!(key.sign(b"msg"), sig, "signing is deterministic");
        verify(&pk, b"msg", &sig).unwrap();
        assert!(verify(&pk, b"msh", &sig).is_err());
        assert_eq!(Signature::parse(&sig.to_hex()).unwrap(), sig);
    }

    #[test]
    fn untyped_unknown_and_malformed_keys_are_rejected() {
        let hex32 = "00".repeat(32);
        assert!(matches!(PublicKey::parse(&hex32), Err(CryptoError::UnknownAlgorithm(_))));
        assert!(matches!(PublicKey::parse(&format!("ed25519:{hex32}")), Err(CryptoError::UnknownAlgorithm(_))));
        assert!(PublicKey::parse(&format!("mldsa44:{hex32}")).is_err());
        let pk = SigningKey::from_bytes(&[1u8; 32]).public_key().to_string();
        assert!(PublicKey::parse(&pk.to_uppercase().replace("MLDSA44", "mldsa44")).is_err());
        // RSA: wrong size, top bit clear, even.
        assert!(PublicKey::parse(&format!("rsa3072-pss-sha256:{}", "ff".repeat(256))).is_err());
        assert!(PublicKey::parse(&format!("rsa3072-pss-sha256:7f{}", "ff".repeat(383))).is_err());
        assert!(PublicKey::parse(&format!("rsa3072-pss-sha256:{}fe", "ff".repeat(383))).is_err());
        assert!(PublicKey::parse(&format!("rsa3072-pss-sha256:{}", "ff".repeat(384))).is_ok());
    }

    #[test]
    fn a_signature_of_the_wrong_length_never_verifies() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let mut sig = key.sign(b"m");
        sig.0.pop();
        assert!(matches!(verify(&key.public_key(), b"m", &sig), Err(CryptoError::InvalidSignature)));
        assert!(verify(&key.public_key(), b"m", &Signature::unsigned()).is_err());
    }
}
