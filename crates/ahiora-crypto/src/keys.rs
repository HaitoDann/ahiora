//! Clés et signatures typées (SPEC §2).
//!
//! Une clé publique ou une signature est encodée `octet d'algorithme ‖
//! octets bruts`. Aujourd'hui, un seul algorithme : ed25519 (`0x01`).
//! Un algorithme post-quantique s'ajoutera par une nouvelle variante ; le
//! compilateur signalera alors chaque endroit à compléter.
//!
//! Invariant : on ne signe jamais des données brutes, mais l'empreinte
//! `hash(domaine, message)`. Une signature faite pour un usage n'est donc
//! jamais valide pour un autre.

use crate::hash::{Domain, hash};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::fmt;

/// Taille d'une clé publique ed25519, en octets.
const ED25519_PUBLIC_LEN: usize = 32;
/// Taille d'une signature ed25519, en octets.
const ED25519_SIGNATURE_LEN: usize = 64;

/// Erreurs de lecture ou de vérification d'une clé ou d'une signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// Aucun octet : l'octet d'algorithme manque.
    #[error("encodage vide")]
    Empty,
    /// Octet d'algorithme inconnu de cette version du protocole.
    #[error("algorithme inconnu : {0:#04x}")]
    UnknownAlgorithm(u8),
    /// Nombre d'octets incorrect pour l'algorithme annoncé.
    #[error("longueur incorrecte : {got} octets au lieu de {expected}")]
    BadLength {
        /// Longueur attendue.
        expected: usize,
        /// Longueur reçue.
        got: usize,
    },
    /// Les octets ne forment pas une clé publique acceptable.
    #[error("clé publique invalide ou faible")]
    InvalidKey,
    /// La signature ne correspond pas au message et à la clé.
    #[error("signature invalide")]
    InvalidSignature,
}

/// Algorithme de signature, identifié par un octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// ed25519 (RFC 8032).
    Ed25519,
}

impl Algorithm {
    /// Octet qui identifie l'algorithme dans les encodages.
    pub const fn byte(self) -> u8 {
        match self {
            Algorithm::Ed25519 => 0x01,
        }
    }

    /// Retrouve l'algorithme à partir de son octet.
    pub const fn from_byte(byte: u8) -> Result<Self, KeyError> {
        match byte {
            0x01 => Ok(Algorithm::Ed25519),
            other => Err(KeyError::UnknownAlgorithm(other)),
        }
    }
}

/// Sépare l'octet d'algorithme du reste et vérifie la longueur du reste.
fn split_typed<const N: usize>(bytes: &[u8]) -> Result<(Algorithm, [u8; N]), KeyError> {
    let (first, rest) = bytes.split_first().ok_or(KeyError::Empty)?;
    let algorithm = Algorithm::from_byte(*first)?;
    let raw: [u8; N] = rest.try_into().map_err(|_| KeyError::BadLength {
        expected: N,
        got: rest.len(),
    })?;
    Ok((algorithm, raw))
}

/// Clé publique typée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// Clé publique ed25519.
    Ed25519(VerifyingKey),
}

impl PublicKey {
    /// Algorithme de la clé.
    pub const fn algorithm(&self) -> Algorithm {
        match self {
            PublicKey::Ed25519(_) => Algorithm::Ed25519,
        }
    }

    /// Encodage typé : `octet d'algorithme ‖ clé`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.algorithm().byte()];
        match self {
            PublicKey::Ed25519(key) => out.extend_from_slice(key.as_bytes()),
        }
        out
    }

    /// Lit une clé typée. Refuse un algorithme inconnu, une mauvaise
    /// longueur, un point invalide et les clés faibles.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        match split_typed::<ED25519_PUBLIC_LEN>(bytes)? {
            (Algorithm::Ed25519, raw) => {
                let key = VerifyingKey::from_bytes(&raw).map_err(|_| KeyError::InvalidKey)?;
                if key.is_weak() {
                    return Err(KeyError::InvalidKey);
                }
                Ok(PublicKey::Ed25519(key))
            }
        }
    }

    /// Vérifie que `signature` a été produite par cette clé pour
    /// `message` dans le domaine `domain`.
    pub fn verify(
        &self,
        domain: Domain,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), KeyError> {
        let digest = hash(domain, message);
        match (self, signature) {
            (PublicKey::Ed25519(key), Signature::Ed25519(sig)) => key
                .verify_strict(digest.as_bytes(), sig)
                .map_err(|_| KeyError::InvalidSignature),
        }
    }
}

/// Signature typée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signature {
    /// Signature ed25519.
    Ed25519(ed25519_dalek::Signature),
}

impl Signature {
    /// Encodage typé : `octet d'algorithme ‖ signature`.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Signature::Ed25519(sig) => {
                let mut out = vec![Algorithm::Ed25519.byte()];
                out.extend_from_slice(&sig.to_bytes());
                out
            }
        }
    }

    /// Lit une signature typée.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        match split_typed::<ED25519_SIGNATURE_LEN>(bytes)? {
            (Algorithm::Ed25519, raw) => Ok(Signature::Ed25519(
                ed25519_dalek::Signature::from_bytes(&raw),
            )),
        }
    }
}

/// Clé privée. Effacée de la mémoire quand elle est détruite.
pub struct SecretKey(SigningKey);

impl SecretKey {
    /// Génère une clé avec le hasard du système d'exploitation.
    pub fn generate() -> Self {
        SecretKey(SigningKey::generate(&mut OsRng))
    }

    /// Reconstruit une clé à partir de sa graine de 32 octets.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        SecretKey(SigningKey::from_bytes(seed))
    }

    /// Clé publique correspondante.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::Ed25519(self.0.verifying_key())
    }

    /// Signe l'empreinte de `message` dans le domaine `domain`.
    #[must_use]
    pub fn sign(&self, domain: Domain, message: &[u8]) -> Signature {
        let digest = hash(domain, message);
        Signature::Ed25519(self.0.sign(digest.as_bytes()))
    }
}

/// N'affiche jamais la clé privée, même dans un message d'erreur.
impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({:?})", self.public_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SecretKey {
        SecretKey::from_seed(&[7; 32])
    }

    #[test]
    fn sign_then_verify() {
        let sk = key();
        let sig = sk.sign(Domain::Tx, b"100 AHIO");
        assert_eq!(
            sk.public_key().verify(Domain::Tx, b"100 AHIO", &sig),
            Ok(())
        );
    }

    #[test]
    fn tampered_message_fails() {
        let sk = key();
        let sig = sk.sign(Domain::Tx, b"100 AHIO");
        assert_eq!(
            sk.public_key().verify(Domain::Tx, b"900 AHIO", &sig),
            Err(KeyError::InvalidSignature)
        );
    }

    #[test]
    fn other_domain_fails() {
        let sk = key();
        let sig = sk.sign(Domain::Tx, b"m");
        assert!(sk.public_key().verify(Domain::Vote, b"m", &sig).is_err());
    }

    #[test]
    fn other_key_fails() {
        let sig = key().sign(Domain::Tx, b"m");
        let other = SecretKey::generate().public_key();
        assert!(other.verify(Domain::Tx, b"m", &sig).is_err());
    }

    #[test]
    fn signatures_are_deterministic() {
        assert_eq!(key().sign(Domain::Tx, b"m"), key().sign(Domain::Tx, b"m"));
    }

    #[test]
    fn bytes_round_trip() {
        let sk = key();
        let pk = sk.public_key();
        let bytes = pk.to_bytes();
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(PublicKey::from_bytes(&bytes), Ok(pk));

        let sig = sk.sign(Domain::Tx, b"m");
        let sig_bytes = sig.to_bytes();
        assert_eq!(sig_bytes.len(), 65);
        assert_eq!(Signature::from_bytes(&sig_bytes), Ok(sig));
    }

    #[test]
    fn rejects_bad_encodings() {
        assert_eq!(PublicKey::from_bytes(&[]), Err(KeyError::Empty));
        assert_eq!(
            PublicKey::from_bytes(&[0x02; 33]),
            Err(KeyError::UnknownAlgorithm(0x02))
        );
        assert_eq!(
            PublicKey::from_bytes(&[0x01; 10]),
            Err(KeyError::BadLength {
                expected: 32,
                got: 9
            })
        );
        // Le point neutre (ordre 1) est une clé faible.
        let mut weak = vec![0x01, 0x01];
        weak.extend_from_slice(&[0; 31]);
        assert_eq!(PublicKey::from_bytes(&weak), Err(KeyError::InvalidKey));
    }

    #[test]
    fn rfc8032_public_key() {
        // RFC 8032, §7.1, test 1.
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let expected: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let bytes = SecretKey::from_seed(&seed).public_key().to_bytes();
        assert_eq!(&bytes[1..], &expected);
    }

    #[test]
    fn debug_hides_secret() {
        let text = format!("{:?}", key());
        assert!(text.starts_with("SecretKey(Ed25519("));
    }
}
