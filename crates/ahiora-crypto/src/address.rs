//! Adresses (SPEC §2).
//!
//! Une adresse est l'empreinte complète (32 octets) de la clé publique
//! typée : `H("ahi/address", clé typée)`. Elle s'affiche en Bech32m avec
//! le préfixe `ahi`, par exemple `ahi1…`. La somme de contrôle de Bech32m
//! détecte les fautes de frappe.

use crate::hash::{Domain, HASH_LEN, hash};
use crate::keys::PublicKey;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use borsh::{BorshDeserialize, BorshSerialize};
use std::fmt;
use std::str::FromStr;

/// Taille d'une adresse, en octets.
pub const ADDRESS_LEN: usize = HASH_LEN;

/// Préfixe lisible des adresses Ahiora.
const HRP: Hrp = Hrp::parse_unchecked("ahi");

/// Erreurs de lecture d'une adresse texte.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// Texte qui n'est pas du Bech32m valide (caractère interdit, casse
    /// mixte, somme de contrôle fausse…).
    #[error("adresse mal formée : {0}")]
    Malformed(String),
    /// Préfixe différent de `ahi`.
    #[error("préfixe inattendu : {0}")]
    WrongPrefix(String),
    /// Nombre d'octets différent de 32.
    #[error("longueur incorrecte : {0} octets au lieu de 32")]
    BadLength(usize),
}

/// Adresse d'un compte : 32 octets.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize)]
pub struct Address([u8; ADDRESS_LEN]);

impl Address {
    /// Adresse dérivée d'une clé publique.
    pub fn from_public_key(key: &PublicKey) -> Self {
        Address(*hash(Domain::Address, &key.to_bytes()).as_bytes())
    }

    /// Construit une adresse à partir de ses octets (disque, réseau).
    pub const fn from_bytes(bytes: [u8; ADDRESS_LEN]) -> Self {
        Address(bytes)
    }

    /// Accès en lecture aux octets.
    pub const fn as_bytes(&self) -> &[u8; ADDRESS_LEN] {
        &self.0
    }
}

/// Affichage Bech32m : `ahi1…`, en minuscules.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bech32::encode_lower_to_fmt::<Bech32m, _>(f, HRP, &self.0).map_err(|_| fmt::Error)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({self})")
    }
}

/// Lecture d'une adresse texte : `"ahi1…".parse::<Address>()`.
impl FromStr for Address {
    type Err = AddressError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let checked = CheckedHrpstring::new::<Bech32m>(text)
            .map_err(|e| AddressError::Malformed(e.to_string()))?;
        if checked.hrp() != HRP {
            return Err(AddressError::WrongPrefix(checked.hrp().to_string()));
        }
        let bytes: Vec<u8> = checked.byte_iter().collect();
        let array: [u8; ADDRESS_LEN] = bytes
            .try_into()
            .map_err(|b: Vec<u8>| AddressError::BadLength(b.len()))?;
        Ok(Address(array))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SecretKey;

    fn address() -> Address {
        Address::from_public_key(&SecretKey::from_seed(&[7; 32]).public_key())
    }

    #[test]
    fn text_round_trip() {
        let a = address();
        let text = a.to_string();
        assert!(text.starts_with("ahi1"));
        assert_eq!(text.len(), 62);
        assert_eq!(text.parse::<Address>(), Ok(a));
    }

    #[test]
    fn uppercase_is_accepted_mixed_case_is_not() {
        let text = address().to_string();
        assert_eq!(text.to_uppercase().parse::<Address>(), Ok(address()));
        let mut mixed = text.clone();
        mixed.replace_range(0..1, "A");
        assert!(matches!(
            mixed.parse::<Address>(),
            Err(AddressError::Malformed(_))
        ));
    }

    #[test]
    fn typo_is_detected() {
        let text = address().to_string();
        let last = text.chars().last().unwrap();
        let swapped = if last == 'q' { 'p' } else { 'q' };
        let typo = format!("{}{}", &text[..text.len() - 1], swapped);
        assert!(matches!(
            typo.parse::<Address>(),
            Err(AddressError::Malformed(_))
        ));
    }

    #[test]
    fn other_prefix_is_rejected() {
        let other = bech32::encode::<Bech32m>(Hrp::parse("btc").unwrap(), &[0; 32]).unwrap();
        assert_eq!(
            other.parse::<Address>(),
            Err(AddressError::WrongPrefix("btc".into()))
        );
    }

    #[test]
    fn bech32_without_m_is_rejected() {
        let old = bech32::encode::<bech32::Bech32>(HRP, &[0; 32]).unwrap();
        assert!(old.parse::<Address>().is_err());
    }

    #[test]
    fn wrong_length_is_rejected() {
        let short = bech32::encode::<Bech32m>(HRP, &[0; 20]).unwrap();
        assert_eq!(short.parse::<Address>(), Err(AddressError::BadLength(20)));
    }

    #[test]
    fn different_keys_different_addresses() {
        let other = Address::from_public_key(&SecretKey::from_seed(&[8; 32]).public_key());
        assert_ne!(address(), other);
    }

    #[test]
    fn known_answer() {
        assert_eq!(
            address().to_string(),
            "ahi1cvzc5myl64f8gv753vlu9kuypvst7ttjvnpfgmjm5eqttlnw0z7qw807mr"
        );
    }
}
