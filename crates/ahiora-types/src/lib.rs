//! Objets de la blockchain Ahiora.
//!
//! Des données pures : ce module dit à quoi ressemblent un montant, une
//! transaction ou un bloc. Il ne décide pas si une transaction est
//! acceptable au regard des soldes : c'est le rôle de `ahiora-state`.

mod amount;
mod tx;

pub use amount::{Amount, AmountError, DECIMALS, MAX_SUPPLY, UNITS_PER_AHIO};
pub use tx::{
    ADMIN_KEYS, AdminAction, AdminBody, AdminSignature, AdminTx, ChainId, MAX_FEE_MIN,
    MAX_TX_PER_BLOCK_MAX, MIN_FEE_MIN, MIN_TX_PER_BLOCK_MAX, MIN_VALIDATORS, Transaction, Transfer,
    TransferBody, TxError,
};
