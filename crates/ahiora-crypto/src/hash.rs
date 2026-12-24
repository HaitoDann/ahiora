//! Hachage SHA3-256 avec séparation de domaines (SPEC §2).
//!
//! Toute empreinte d'Ahiora est calculée par [`hash`], qui exige un
//! [`Domain`]. Il est donc impossible de hacher « sans domaine » : deux
//! usages différents ne peuvent jamais produire la même empreinte pour les
//! mêmes octets.
//!
//! Construction : `SHA3-256(longueur de l'étiquette ‖ étiquette ‖ données)`,
//! la longueur sur 8 octets petit-boutistes. Préfixer la longueur rend le
//! découpage sans ambiguïté : aucune paire (étiquette, données) ne peut
//! imiter une autre.

use sha3::{Digest, Sha3_256};
use std::fmt;

/// Taille d'une empreinte, en octets.
pub const HASH_LEN: usize = 32;

/// Usage d'une empreinte. Chaque variante a son étiquette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    /// Adresse dérivée d'une clé publique typée.
    Address,
    /// Message signé d'un transfert.
    Tx,
    /// Identifiant d'une transaction (son encodage complet).
    TxId,
    /// Empreinte d'un en-tête de bloc.
    Block,
    /// Message signé d'un vote de consensus.
    Vote,
    /// Racine de l'état.
    State,
    /// Feuille d'un arbre de Merkle.
    MerkleLeaf,
    /// Nœud interne d'un arbre de Merkle.
    MerkleNode,
    /// Message signé d'une action d'administration.
    Admin,
    /// Dérivation de la graine ed25519 à partir de la graine maîtresse.
    SeedEd25519,
    /// Dérivation de la graine ML-DSA-65 à partir de la graine maîtresse.
    SeedMlDsa65,
}

impl Domain {
    /// Étiquette préfixée aux données avant hachage.
    ///
    /// Ne jamais modifier une étiquette existante : toutes les empreintes
    /// (adresses, blocs, signatures) changeraient.
    pub const fn tag(self) -> &'static str {
        match self {
            Domain::Address => "ahi/address",
            Domain::Tx => "ahi/tx",
            Domain::TxId => "ahi/txid",
            Domain::Block => "ahi/block",
            Domain::Vote => "ahi/vote",
            Domain::State => "ahi/state",
            Domain::MerkleLeaf => "ahi/merkle/leaf",
            Domain::MerkleNode => "ahi/merkle/node",
            Domain::Admin => "ahi/admin",
            Domain::SeedEd25519 => "ahi/seed/ed25519",
            Domain::SeedMlDsa65 => "ahi/seed/mldsa65",
        }
    }
}

/// Empreinte SHA3-256 de 32 octets.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash([u8; HASH_LEN]);

impl Hash {
    /// Empreinte nulle : sert de « bloc précédent » au premier bloc.
    pub const ZERO: Hash = Hash([0; HASH_LEN]);

    /// Construit une empreinte à partir d'octets déjà calculés
    /// (relus sur le disque ou reçus du réseau).
    pub const fn from_bytes(bytes: [u8; HASH_LEN]) -> Self {
        Hash(bytes)
    }

    /// Accès en lecture aux octets.
    pub const fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }
}

/// Affichage en hexadécimal (64 caractères).
impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({self})")
    }
}

/// Empreinte de `data` dans le domaine `domain`.
///
/// ```
/// use ahiora_crypto::{Domain, hash};
///
/// let a = hash(Domain::Tx, b"ahiora");
/// assert_eq!(a, hash(Domain::Tx, b"ahiora"));
/// assert_ne!(a, hash(Domain::Block, b"ahiora"));
/// ```
#[must_use]
pub fn hash(domain: Domain, data: &[u8]) -> Hash {
    let tag = domain.tag().as_bytes();
    let mut hasher = Sha3_256::new();
    hasher.update((tag.len() as u64).to_le_bytes());
    hasher.update(tag);
    hasher.update(data);
    Hash(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Domain; 11] = [
        Domain::Address,
        Domain::Tx,
        Domain::TxId,
        Domain::Block,
        Domain::Vote,
        Domain::State,
        Domain::MerkleLeaf,
        Domain::MerkleNode,
        Domain::Admin,
        Domain::SeedEd25519,
        Domain::SeedMlDsa65,
    ];

    #[test]
    fn same_input_same_hash() {
        assert_eq!(hash(Domain::Tx, b"ahiora"), hash(Domain::Tx, b"ahiora"));
    }

    #[test]
    fn different_data_different_hash() {
        assert_ne!(hash(Domain::Tx, b"a"), hash(Domain::Tx, b"b"));
    }

    #[test]
    fn domains_separate_hashes() {
        for (i, a) in ALL.iter().enumerate() {
            for b in &ALL[i + 1..] {
                assert_ne!(a.tag(), b.tag());
                assert_ne!(hash(*a, b"x"), hash(*b, b"x"), "{a:?} et {b:?}");
            }
        }
    }

    #[test]
    fn differs_from_plain_sha3() {
        let plain: [u8; HASH_LEN] = Sha3_256::digest(b"x").into();
        assert_ne!(hash(Domain::Tx, b"x").as_bytes(), &plain);
    }

    #[test]
    fn display_is_64_hex_chars() {
        let text = hash(Domain::Block, b"").to_string();
        assert_eq!(text.len(), 64);
        assert!(text.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(Hash::ZERO.to_string(), "0".repeat(64));
    }

    #[test]
    fn known_answers() {
        assert_eq!(
            hash(Domain::Tx, b"ahiora").to_string(),
            "e6bda1092e9e6ed0eb2dc98f8ab849c57598f4d0cbfa912373deeaec4a481454"
        );
        assert_eq!(
            hash(Domain::Address, b"").to_string(),
            "6cebb52b6b650d942c58a69e19ab5392bbb26ae42a8ab3bd76e0d14dd93dba0a"
        );
    }
}
