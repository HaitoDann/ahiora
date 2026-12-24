//! Montants en AHIO (SPEC §3).
//!
//! Un montant est un nombre entier d'unités : 1 AHIO = 10⁹ unités. Aucun
//! nombre à virgule flottante, aucun calcul qui puisse déborder en
//! silence : les opérations renvoient `None` en cas de dépassement.

use borsh::{BorshDeserialize, BorshSerialize};
use std::fmt;
use std::str::FromStr;

/// Nombre de décimales d'un AHIO.
pub const DECIMALS: usize = 9;

/// Nombre d'unités dans 1 AHIO.
pub const UNITS_PER_AHIO: u64 = 1_000_000_000;

/// Plafond de l'offre : 10⁹ AHIO, soit 10¹⁸ unités.
pub const MAX_SUPPLY: Amount = Amount(1_000_000_000 * UNITS_PER_AHIO);

/// Erreurs de lecture d'un montant texte.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AmountError {
    /// Texte vide, ou partie entière ou décimale vide (« .5 », « 3. »).
    #[error("montant vide ou incomplet")]
    Empty,
    /// Caractère autre qu'un chiffre ou un seul point.
    #[error("caractère non autorisé dans un montant")]
    InvalidCharacter,
    /// Plus de 9 décimales.
    #[error("plus de {DECIMALS} décimales")]
    TooManyDecimals,
    /// Montant trop grand pour être représenté.
    #[error("montant trop grand")]
    Overflow,
}

/// Montant en unités (1 AHIO = 10⁹ unités).
///
/// Pas d'opérateur `+` ni `-` : seules les versions vérifiées existent.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    BorshSerialize,
    BorshDeserialize,
)]
pub struct Amount(u64);

impl Amount {
    /// Montant nul.
    pub const ZERO: Amount = Amount(0);

    /// Montant à partir d'un nombre d'unités.
    pub const fn from_units(units: u64) -> Self {
        Amount(units)
    }

    /// Nombre d'unités.
    pub const fn units(self) -> u64 {
        self.0
    }

    /// Montant à partir d'un nombre entier d'AHIO. `None` si trop grand.
    pub const fn from_ahio(ahio: u64) -> Option<Self> {
        match ahio.checked_mul(UNITS_PER_AHIO) {
            Some(units) => Some(Amount(units)),
            None => None,
        }
    }

    /// Vrai si le montant est nul.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Somme, ou `None` en cas de dépassement.
    #[must_use]
    pub const fn checked_add(self, other: Amount) -> Option<Amount> {
        match self.0.checked_add(other.0) {
            Some(units) => Some(Amount(units)),
            None => None,
        }
    }

    /// Différence, ou `None` si `other` est plus grand que `self`.
    #[must_use]
    pub const fn checked_sub(self, other: Amount) -> Option<Amount> {
        match self.0.checked_sub(other.0) {
            Some(units) => Some(Amount(units)),
            None => None,
        }
    }
}

/// Affichage en AHIO avec un point : `12.5`, `3`, `0.000000001`.
impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / UNITS_PER_AHIO;
        let fraction = self.0 % UNITS_PER_AHIO;
        if fraction == 0 {
            return write!(f, "{whole}");
        }
        let digits = format!("{fraction:0DECIMALS$}");
        write!(f, "{whole}.{}", digits.trim_end_matches('0'))
    }
}

/// Lecture d'un montant en AHIO : `"12.5".parse::<Amount>()`.
impl FromStr for Amount {
    type Err = AmountError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let has_point = text.contains('.');
        if whole.is_empty() || (has_point && fraction.is_empty()) {
            return Err(AmountError::Empty);
        }
        let all_digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if !all_digits(whole) || !all_digits(fraction) {
            return Err(AmountError::InvalidCharacter);
        }
        if fraction.len() > DECIMALS {
            return Err(AmountError::TooManyDecimals);
        }
        let whole: u64 = whole.parse().map_err(|_| AmountError::Overflow)?;
        let fraction: u64 = format!("{fraction:0<DECIMALS$}")
            .parse()
            .map_err(|_| AmountError::Overflow)?;
        whole
            .checked_mul(UNITS_PER_AHIO)
            .and_then(|units| units.checked_add(fraction))
            .map(Amount)
            .ok_or(AmountError::Overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Amount, AmountError> {
        text.parse()
    }

    #[test]
    fn max_supply_is_10_pow_18_units() {
        assert_eq!(MAX_SUPPLY.units(), 1_000_000_000_000_000_000);
        assert_eq!(Amount::from_ahio(1_000_000_000), Some(MAX_SUPPLY));
    }

    #[test]
    fn checked_operations() {
        let one = Amount::from_units(1);
        assert_eq!(one.checked_add(one), Some(Amount::from_units(2)));
        assert_eq!(Amount::from_units(u64::MAX).checked_add(one), None);
        assert_eq!(Amount::ZERO.checked_sub(one), None);
        assert_eq!(Amount::from_ahio(u64::MAX), None);
    }

    #[test]
    fn display() {
        assert_eq!(Amount::ZERO.to_string(), "0");
        assert_eq!(Amount::from_units(3 * UNITS_PER_AHIO).to_string(), "3");
        assert_eq!(Amount::from_units(12_500_000_000).to_string(), "12.5");
        assert_eq!(Amount::from_units(1).to_string(), "0.000000001");
        assert_eq!(MAX_SUPPLY.to_string(), "1000000000");
    }

    #[test]
    fn parse_valid() {
        assert_eq!(parse("12.5"), Ok(Amount::from_units(12_500_000_000)));
        assert_eq!(parse("3"), Ok(Amount::from_units(3 * UNITS_PER_AHIO)));
        assert_eq!(parse("0.000000001"), Ok(Amount::from_units(1)));
        assert_eq!(parse("007.10"), Ok(Amount::from_units(7_100_000_000)));
    }

    #[test]
    fn parse_invalid() {
        assert_eq!(parse(""), Err(AmountError::Empty));
        assert_eq!(parse(".5"), Err(AmountError::Empty));
        assert_eq!(parse("3."), Err(AmountError::Empty));
        assert_eq!(parse("12,5"), Err(AmountError::InvalidCharacter));
        assert_eq!(parse("+5"), Err(AmountError::InvalidCharacter));
        assert_eq!(parse("-5"), Err(AmountError::InvalidCharacter));
        assert_eq!(parse("1.2.3"), Err(AmountError::InvalidCharacter));
        assert_eq!(parse(" 5"), Err(AmountError::InvalidCharacter));
        assert_eq!(parse("0.0000000001"), Err(AmountError::TooManyDecimals));
        assert_eq!(parse("18446744074"), Err(AmountError::Overflow));
    }

    #[test]
    fn display_then_parse_round_trip() {
        for units in [0, 1, 999_999_999, 1_000_000_000, 123_456_789_012, u64::MAX] {
            let amount = Amount::from_units(units);
            assert_eq!(parse(&amount.to_string()), Ok(amount));
        }
    }
}
