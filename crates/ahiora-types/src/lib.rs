//! Objets de la blockchain Ahiora.
//!
//! Des données pures : ce module dit à quoi ressemblent un montant, une
//! transaction ou un bloc. Il ne décide pas si une transaction est
//! acceptable au regard des soldes : c'est le rôle de `ahiora-state`.

mod amount;

pub use amount::{Amount, AmountError, DECIMALS, MAX_SUPPLY, UNITS_PER_AHIO};
