//! Clés et signatures hybrides post-quantiques (SPEC §2).
//!
//! Une clé publique ou une signature est encodée `octet d'algorithme ‖
//! octets`. Un seul algorithme : `0x02`, l'hybride **ed25519 + ML-DSA-65**
//! (FIPS 204, niveau 3 du NIST). Une signature n'est valide que si **les
//! deux** parties sont valides : il faudrait casser les deux algorithmes à
//! la fois pour signer à la place de quelqu'un.
//!
//! Invariant : on ne signe jamais des données brutes, mais l'empreinte
//! `hash(domaine, message)`. Une signature faite pour un usage n'est donc
//! jamais valide pour un autre.

use crate::hash::{Domain, hash};
use borsh::{BorshDeserialize, BorshSerialize};
use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65};
use rand_core::{OsRng, RngCore};
use std::fmt;
use std::io;

/// Taille d'une clé publique ed25519.
const ED25519_PUBLIC_LEN: usize = 32;
/// Taille d'une signature ed25519.
const ED25519_SIGNATURE_LEN: usize = 64;
/// Taille d'une clé publique ML-DSA-65.
const MLDSA_PUBLIC_LEN: usize = 1952;
/// Taille d'une signature ML-DSA-65.
const MLDSA_SIGNATURE_LEN: usize = 3309;

/// Taille d'une clé publique hybride, sans l'octet d'algorithme.
const HYBRID_PUBLIC_LEN: usize = ED25519_PUBLIC_LEN + MLDSA_PUBLIC_LEN;
/// Taille d'une signature hybride, sans l'octet d'algorithme.
const HYBRID_SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + MLDSA_SIGNATURE_LEN;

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
    /// Les octets ne forment pas une signature lisible.
    #[error("signature mal formée")]
    MalformedSignature,
    /// La signature ne correspond pas au message et à la clé.
    #[error("signature invalide")]
    InvalidSignature,
}

/// Algorithme de signature, identifié par un octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// Hybride ed25519 + ML-DSA-65 : les deux signatures sont exigées.
    HybridEd25519MlDsa65,
}

impl Algorithm {
    /// Octet qui identifie l'algorithme dans les encodages.
    pub const fn byte(self) -> u8 {
        match self {
            Algorithm::HybridEd25519MlDsa65 => 0x02,
        }
    }

    /// Retrouve l'algorithme à partir de son octet.
    pub const fn from_byte(byte: u8) -> Result<Self, KeyError> {
        match byte {
            0x02 => Ok(Algorithm::HybridEd25519MlDsa65),
            other => Err(KeyError::UnknownAlgorithm(other)),
        }
    }
}

/// Sépare l'octet d'algorithme et vérifie la longueur du reste.
fn split_typed(bytes: &[u8], expected: usize) -> Result<(Algorithm, &[u8]), KeyError> {
    let (first, rest) = bytes.split_first().ok_or(KeyError::Empty)?;
    let algorithm = Algorithm::from_byte(*first)?;
    if rest.len() != expected {
        return Err(KeyError::BadLength {
            expected,
            got: rest.len(),
        });
    }
    Ok((algorithm, rest))
}

/// Clé publique typée.
#[derive(Clone, Debug, PartialEq)]
pub enum PublicKey {
    /// Clé hybride : une clé ed25519 et une clé ML-DSA-65.
    HybridEd25519MlDsa65 {
        /// Partie classique.
        ed25519: ed25519_dalek::VerifyingKey,
        /// Partie post-quantique.
        mldsa: Box<ml_dsa::VerifyingKey<MlDsa65>>,
    },
}

impl PublicKey {
    /// Algorithme de la clé.
    pub const fn algorithm(&self) -> Algorithm {
        match self {
            PublicKey::HybridEd25519MlDsa65 { .. } => Algorithm::HybridEd25519MlDsa65,
        }
    }

    /// Encodage typé : `0x02 ‖ clé ed25519 ‖ clé ML-DSA-65` (1 985 octets).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.algorithm().byte()];
        match self {
            PublicKey::HybridEd25519MlDsa65 { ed25519, mldsa } => {
                out.extend_from_slice(ed25519.as_bytes());
                out.extend_from_slice(&mldsa.encode());
            }
        }
        out
    }

    /// Lit une clé typée. Refuse un algorithme inconnu, une mauvaise
    /// longueur, une clé ed25519 invalide ou faible.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        match split_typed(bytes, HYBRID_PUBLIC_LEN)? {
            (Algorithm::HybridEd25519MlDsa65, rest) => {
                let (ed_bytes, ml_bytes) = rest
                    .split_at_checked(ED25519_PUBLIC_LEN)
                    .ok_or(KeyError::InvalidKey)?;
                let ed_array: [u8; ED25519_PUBLIC_LEN] =
                    ed_bytes.try_into().map_err(|_| KeyError::InvalidKey)?;
                let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(&ed_array)
                    .map_err(|_| KeyError::InvalidKey)?;
                if ed25519.is_weak() {
                    return Err(KeyError::InvalidKey);
                }
                let ml_encoded = EncodedVerifyingKey::<MlDsa65>::try_from(ml_bytes)
                    .map_err(|_| KeyError::InvalidKey)?;
                let mldsa = Box::new(ml_dsa::VerifyingKey::<MlDsa65>::decode(&ml_encoded));
                Ok(PublicKey::HybridEd25519MlDsa65 { ed25519, mldsa })
            }
        }
    }

    /// Vérifie que `signature` a été produite par cette clé pour
    /// `message` dans le domaine `domain`. Les deux parties doivent être
    /// valides.
    pub fn verify(
        &self,
        domain: Domain,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), KeyError> {
        let digest = hash(domain, message);
        match (self, signature) {
            (
                PublicKey::HybridEd25519MlDsa65 { ed25519, mldsa },
                Signature::HybridEd25519MlDsa65 {
                    ed25519: ed_sig,
                    mldsa: ml_sig,
                },
            ) => {
                ed25519
                    .verify_strict(digest.as_bytes(), ed_sig)
                    .map_err(|_| KeyError::InvalidSignature)?;
                if mldsa.verify_with_context(digest.as_bytes(), &[], ml_sig) {
                    Ok(())
                } else {
                    Err(KeyError::InvalidSignature)
                }
            }
        }
    }
}

/// Signature typée.
#[derive(Clone, Debug, PartialEq)]
pub enum Signature {
    /// Signature hybride : une signature ed25519 et une signature ML-DSA-65.
    HybridEd25519MlDsa65 {
        /// Partie classique.
        ed25519: ed25519_dalek::Signature,
        /// Partie post-quantique.
        mldsa: Box<ml_dsa::Signature<MlDsa65>>,
    },
}

impl Signature {
    /// Encodage typé : `0x02 ‖ signature ed25519 ‖ signature ML-DSA-65`
    /// (3 374 octets).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Signature::HybridEd25519MlDsa65 { ed25519, mldsa } => {
                let mut out = vec![Algorithm::HybridEd25519MlDsa65.byte()];
                out.extend_from_slice(&ed25519.to_bytes());
                out.extend_from_slice(&mldsa.encode());
                out
            }
        }
    }

    /// Lit une signature typée.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        match split_typed(bytes, HYBRID_SIGNATURE_LEN)? {
            (Algorithm::HybridEd25519MlDsa65, rest) => {
                let (ed_bytes, ml_bytes) = rest
                    .split_at_checked(ED25519_SIGNATURE_LEN)
                    .ok_or(KeyError::MalformedSignature)?;
                let ed_array: [u8; ED25519_SIGNATURE_LEN] = ed_bytes
                    .try_into()
                    .map_err(|_| KeyError::MalformedSignature)?;
                let ml_encoded = EncodedSignature::<MlDsa65>::try_from(ml_bytes)
                    .map_err(|_| KeyError::MalformedSignature)?;
                let mldsa = ml_dsa::Signature::<MlDsa65>::decode(&ml_encoded)
                    .ok_or(KeyError::MalformedSignature)?;
                Ok(Signature::HybridEd25519MlDsa65 {
                    ed25519: ed25519_dalek::Signature::from_bytes(&ed_array),
                    mldsa: Box::new(mldsa),
                })
            }
        }
    }
}

/// Encodage `borsh` : les octets typés, précédés de leur longueur.
impl BorshSerialize for PublicKey {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.to_bytes().serialize(writer)
    }
}

/// Décodage `borsh` : refuse toute clé que [`PublicKey::from_bytes`] refuse.
impl BorshDeserialize for PublicKey {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let bytes = Vec::<u8>::deserialize_reader(reader)?;
        PublicKey::from_bytes(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Encodage `borsh` : les octets typés, précédés de leur longueur.
impl BorshSerialize for Signature {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.to_bytes().serialize(writer)
    }
}

/// Décodage `borsh` : refuse toute signature que [`Signature::from_bytes`]
/// refuse.
impl BorshDeserialize for Signature {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let bytes = Vec::<u8>::deserialize_reader(reader)?;
        Signature::from_bytes(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Clé privée hybride, dérivée d'une seule graine maîtresse de 32 octets.
/// Effacée de la mémoire quand elle est détruite.
pub struct SecretKey {
    ed25519: ed25519_dalek::SigningKey,
    mldsa: Box<ml_dsa::SigningKey<MlDsa65>>,
}

impl SecretKey {
    /// Génère une clé avec le hasard du système d'exploitation.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let key = Self::from_seed(&seed);
        seed.fill(0);
        key
    }

    /// Reconstruit la clé à partir de sa graine maîtresse de 32 octets.
    /// Chaque algorithme reçoit sa propre graine, dérivée avec une
    /// étiquette distincte.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ed_seed = hash(Domain::SeedEd25519, seed);
        let ml_seed = hash(Domain::SeedMlDsa65, seed);
        SecretKey {
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed_seed.as_bytes()),
            mldsa: Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(
                &(*ml_seed.as_bytes()).into(),
            )),
        }
    }

    /// Clé publique correspondante.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::HybridEd25519MlDsa65 {
            ed25519: self.ed25519.verifying_key(),
            mldsa: Box::new(self.mldsa.verifying_key()),
        }
    }

    /// Signe l'empreinte de `message` dans le domaine `domain` avec les
    /// deux algorithmes.
    #[must_use]
    pub fn sign(&self, domain: Domain, message: &[u8]) -> Signature {
        let digest = hash(domain, message);
        Signature::HybridEd25519MlDsa65 {
            ed25519: self.ed25519.sign(digest.as_bytes()),
            mldsa: Box::new(ml_dsa::signature::Signer::sign(
                self.mldsa.as_ref(),
                digest.as_bytes(),
            )),
        }
    }
}

/// N'affiche jamais la clé privée, seulement l'adresse de sa clé publique.
impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let public = hash(Domain::Address, &self.public_key().to_bytes());
        write!(f, "SecretKey(public {public})")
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
    fn both_halves_are_required() {
        let sk = key();
        let other = SecretKey::from_seed(&[9; 32]);
        let good = sk.sign(Domain::Tx, b"m");
        let bad = other.sign(Domain::Tx, b"m");
        let (
            Signature::HybridEd25519MlDsa65 {
                ed25519: good_ed,
                mldsa: good_ml,
            },
            Signature::HybridEd25519MlDsa65 {
                ed25519: bad_ed,
                mldsa: bad_ml,
            },
        ) = (good, bad);
        let only_ed = Signature::HybridEd25519MlDsa65 {
            ed25519: good_ed,
            mldsa: bad_ml,
        };
        let only_ml = Signature::HybridEd25519MlDsa65 {
            ed25519: bad_ed,
            mldsa: good_ml,
        };
        let pk = sk.public_key();
        assert!(pk.verify(Domain::Tx, b"m", &only_ed).is_err());
        assert!(pk.verify(Domain::Tx, b"m", &only_ml).is_err());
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
        assert_eq!(bytes.len(), 1985);
        assert_eq!(bytes[0], 0x02);
        assert_eq!(PublicKey::from_bytes(&bytes), Ok(pk));

        let sig = sk.sign(Domain::Tx, b"m");
        let sig_bytes = sig.to_bytes();
        assert_eq!(sig_bytes.len(), 3374);
        assert_eq!(Signature::from_bytes(&sig_bytes), Ok(sig));
    }

    #[test]
    fn rejects_bad_encodings() {
        assert_eq!(PublicKey::from_bytes(&[]), Err(KeyError::Empty));
        assert_eq!(
            PublicKey::from_bytes(&[0x01; 33]),
            Err(KeyError::UnknownAlgorithm(0x01))
        );
        assert_eq!(
            PublicKey::from_bytes(&[0x02; 10]),
            Err(KeyError::BadLength {
                expected: 1984,
                got: 9
            })
        );
        // Partie ed25519 = point neutre : clé faible.
        let mut weak = key().public_key().to_bytes();
        weak[1] = 0x01;
        weak[2..33].fill(0);
        assert_eq!(PublicKey::from_bytes(&weak), Err(KeyError::InvalidKey));
        assert_eq!(
            Signature::from_bytes(&[0x02; 3374]).map(|_| ()),
            Err(KeyError::MalformedSignature)
        );
    }

    #[test]
    fn borsh_round_trip() {
        let sk = key();
        let pk = sk.public_key();
        let bytes = borsh::to_vec(&pk).unwrap();
        assert_eq!(bytes.len(), 4 + 1985);
        assert_eq!(borsh::from_slice::<PublicKey>(&bytes).unwrap(), pk);
        let sig = sk.sign(Domain::Tx, b"m");
        let bytes = borsh::to_vec(&sig).unwrap();
        assert_eq!(borsh::from_slice::<Signature>(&bytes).unwrap(), sig);
        assert!(
            borsh::from_slice::<PublicKey>(&borsh::to_vec(&vec![0x01u8; 33]).unwrap()).is_err()
        );
    }

    #[test]
    fn known_answer() {
        let pk = key().public_key().to_bytes();
        assert_eq!(
            hash(Domain::Address, &pk).to_string(),
            "c3058a6c9fd5527433d48b3fc2db840b20bf2d7264c2946e5ba640b5fe6e78bc"
        );
    }

    #[test]
    fn debug_hides_secret() {
        let text = format!("{:?}", key());
        assert!(text.starts_with("SecretKey(public "));
    }
}
