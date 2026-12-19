//! Primitives cryptographiques d'Ahiora.
//!
//! Aucune primitive n'est écrite ici : on enveloppe des bibliothèques
//! reconnues (`sha3`, puis `ed25519-dalek`) dans des types qui rendent
//! les erreurs d'usage impossibles.

mod hash;
mod keys;

pub use hash::{Domain, HASH_LEN, Hash, hash};
pub use keys::{Algorithm, KeyError, PublicKey, SecretKey, Signature};
