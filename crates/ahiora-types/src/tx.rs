//! Transactions (SPEC §6).
//!
//! Deux sortes de transactions : le transfert, signé par le propriétaire
//! du compte, et l'action d'administration, signée par 2 des 3 clés
//! d'administration.
//!
//! Ce module vérifie seulement ce qui ne dépend pas de l'état : forme des
//! champs, signatures, bornes des paramètres. Le nonce attendu, les soldes,
//! la clé enregistrée d'un compte et les clés d'administration en vigueur
//! sont vérifiés par `ahiora-state`.
//!
//! Chaque transaction a deux empreintes :
//! - le **message signé** : `H("ahi/tx", corps)` pour un transfert,
//!   `H("ahi/admin", corps)` pour une action d'administration ;
//! - l'**identifiant** : `H("ahi/txid", transaction complète)`.

use ahiora_crypto::{Address, Domain, Hash, KeyError, PublicKey, SecretKey, Signature, hash};
use borsh::{BorshDeserialize, BorshSerialize};
use std::io;

use crate::amount::Amount;

/// Nombre de clés d'administration.
pub const ADMIN_KEYS: usize = 3;
/// Nombre de signatures d'administration exigées.
const ADMIN_THRESHOLD: usize = 2;
/// Nombre minimum de validateurs.
pub const MIN_VALIDATORS: usize = 4;
/// Longueur maximale d'un identifiant de chaîne.
const CHAIN_ID_MAX_LEN: usize = 32;

/// Borne basse des frais minimum : 0,0001 AHIO.
pub const MIN_FEE_MIN: Amount = Amount::from_units(100_000);
/// Borne haute des frais minimum : 0,1 AHIO.
pub const MAX_FEE_MIN: Amount = Amount::from_units(100_000_000);
/// Borne basse du nombre maximum de transactions par bloc.
pub const MIN_TX_PER_BLOCK_MAX: u32 = 100;
/// Borne haute du nombre maximum de transactions par bloc.
pub const MAX_TX_PER_BLOCK_MAX: u32 = 10_000;

/// Raisons pour lesquelles une transaction est refusée sans consulter l'état.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
    /// Identifiant de chaîne vide, trop long ou avec un caractère interdit.
    #[error("identifiant de chaîne invalide")]
    InvalidChainId,
    /// Montant nul.
    #[error("montant nul")]
    ZeroAmount,
    /// La clé publique jointe ne correspond pas à l'adresse `from`.
    #[error("la clé publique ne correspond pas à l'émetteur")]
    KeyMismatch,
    /// Signature invalide.
    #[error("signature : {0}")]
    Signature(#[from] KeyError),
    /// Moins de 2 signatures d'administration valides et distinctes.
    #[error("signatures d'administration insuffisantes")]
    NotEnoughAdminSignatures,
    /// Index de clé d'administration hors de 0..3.
    #[error("index de clé d'administration invalide : {0}")]
    BadAdminIndex(u8),
    /// Deux signatures de la même clé d'administration.
    #[error("clé d'administration signataire en double")]
    DuplicateAdminSigner,
    /// Moins de 4 validateurs.
    #[error("moins de {MIN_VALIDATORS} validateurs")]
    TooFewValidators,
    /// Le même validateur apparaît deux fois.
    #[error("validateur en double")]
    DuplicateValidator,
    /// La nouvelle clé d'administration est déjà une clé d'administration.
    #[error("clé d'administration déjà présente")]
    AdminKeyAlreadyPresent,
    /// Paramètre hors de ses bornes.
    #[error("paramètre hors bornes")]
    ParamOutOfBounds,
}

/// Identifiant de chaîne : 1 à 32 caractères parmi `a-z`, `0-9` et `-`,
/// par exemple `ahiora-1`. Empêche de rejouer une transaction sur une
/// autre chaîne.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize)]
pub struct ChainId(String);

impl ChainId {
    /// Construit un identifiant, ou refuse s'il ne respecte pas la forme.
    pub fn new(text: &str) -> Result<Self, TxError> {
        let valid_char = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if text.is_empty() || text.len() > CHAIN_ID_MAX_LEN || !text.chars().all(valid_char) {
            return Err(TxError::InvalidChainId);
        }
        Ok(ChainId(text.to_owned()))
    }

    /// Le texte de l'identifiant.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Décodage : un identifiant reçu du réseau passe les mêmes contrôles.
impl BorshDeserialize for ChainId {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let text = String::deserialize_reader(reader)?;
        ChainId::new(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Ce que signe le propriétaire d'un compte : tout le transfert sauf la
/// signature.
#[derive(Clone, Debug, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct TransferBody {
    /// Chaîne visée.
    pub chain_id: ChainId,
    /// Compte émetteur.
    pub from: Address,
    /// Clé publique de l'émetteur : présente seulement au premier transfert
    /// du compte, qui l'enregistre. Absente ensuite.
    pub public_key: Option<PublicKey>,
    /// Compte destinataire.
    pub to: Address,
    /// Montant envoyé.
    pub amount: Amount,
    /// Frais, entièrement fondus.
    pub fee: Amount,
    /// Nonce du compte émetteur.
    pub nonce: u64,
}

/// Transfert signé.
#[derive(Clone, Debug, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct Transfer {
    /// Contenu signé.
    pub body: TransferBody,
    /// Signature hybride du contenu.
    pub signature: Signature,
}

impl Transfer {
    /// Signe `body` avec `key`.
    pub fn sign(body: TransferBody, key: &SecretKey) -> Self {
        let signature = key.sign(Domain::Tx, &borsh_bytes(&body));
        Transfer { body, signature }
    }

    /// Contrôles qui ne dépendent pas de l'état : montant non nul et, si la
    /// clé est jointe, clé cohérente avec `from` et signature valide.
    pub fn check(&self) -> Result<(), TxError> {
        if self.body.amount.is_zero() {
            return Err(TxError::ZeroAmount);
        }
        if let Some(key) = &self.body.public_key {
            if Address::from_public_key(key) != self.body.from {
                return Err(TxError::KeyMismatch);
            }
            self.verify_signature(key)?;
        }
        Ok(())
    }

    /// Vérifie la signature avec `key` : la clé jointe au transfert, ou
    /// celle que l'état a enregistrée pour le compte.
    pub fn verify_signature(&self, key: &PublicKey) -> Result<(), TxError> {
        key.verify(Domain::Tx, &borsh_bytes(&self.body), &self.signature)?;
        Ok(())
    }
}

/// Action d'administration.
#[derive(Clone, Debug, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum AdminAction {
    /// Remplace l'ensemble des validateurs.
    SetValidators(Vec<PublicKey>),
    /// Remplace la clé d'administration d'index donné.
    ReplaceAdminKey {
        /// Index de la clé remplacée (0, 1 ou 2).
        index: u8,
        /// Nouvelle clé.
        key: PublicKey,
    },
    /// Change les paramètres, chacun dans ses bornes.
    SetParams {
        /// Nouveaux frais minimum.
        min_fee: Amount,
        /// Nouveau nombre maximum de transactions par bloc.
        max_tx_per_block: u32,
    },
}

impl AdminAction {
    /// Contrôles propres à chaque action.
    fn check(&self) -> Result<(), TxError> {
        match self {
            AdminAction::SetValidators(keys) => {
                if keys.len() < MIN_VALIDATORS {
                    return Err(TxError::TooFewValidators);
                }
                let mut encoded: Vec<Vec<u8>> = keys.iter().map(PublicKey::to_bytes).collect();
                encoded.sort();
                if encoded.windows(2).any(|pair| pair.first() == pair.get(1)) {
                    return Err(TxError::DuplicateValidator);
                }
                Ok(())
            }
            AdminAction::ReplaceAdminKey { index, .. } => check_admin_index(*index),
            AdminAction::SetParams {
                min_fee,
                max_tx_per_block,
            } => {
                let fee_ok = (MIN_FEE_MIN..=MAX_FEE_MIN).contains(min_fee);
                let tx_ok =
                    (MIN_TX_PER_BLOCK_MAX..=MAX_TX_PER_BLOCK_MAX).contains(max_tx_per_block);
                if fee_ok && tx_ok {
                    Ok(())
                } else {
                    Err(TxError::ParamOutOfBounds)
                }
            }
        }
    }
}

/// Ce que signent les clés d'administration.
#[derive(Clone, Debug, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct AdminBody {
    /// Chaîne visée.
    pub chain_id: ChainId,
    /// Action demandée.
    pub action: AdminAction,
    /// Nonce d'administration.
    pub nonce: u64,
}

/// Une signature d'administration et l'index de la clé qui l'a produite.
#[derive(Clone, Debug, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct AdminSignature {
    /// Index de la clé d'administration (0, 1 ou 2).
    pub index: u8,
    /// Signature hybride du corps.
    pub signature: Signature,
}

/// Action d'administration signée.
#[derive(Clone, Debug, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct AdminTx {
    /// Contenu signé.
    pub body: AdminBody,
    /// Au moins 2 signatures de clés différentes.
    pub signatures: Vec<AdminSignature>,
}

impl AdminTx {
    /// Signe `body` avec les clés données, chacune avec son index.
    pub fn sign(body: AdminBody, keys: &[(u8, &SecretKey)]) -> Self {
        let message = borsh_bytes(&body);
        let signatures = keys
            .iter()
            .map(|(index, key)| AdminSignature {
                index: *index,
                signature: key.sign(Domain::Admin, &message),
            })
            .collect();
        AdminTx { body, signatures }
    }

    /// Contrôles qui ne dépendent pas de l'état : action bien formée, au
    /// moins 2 signatures, index valides et sans doublon.
    pub fn check(&self) -> Result<(), TxError> {
        self.body.action.check()?;
        if self.signatures.len() < ADMIN_THRESHOLD {
            return Err(TxError::NotEnoughAdminSignatures);
        }
        let mut seen = [false; ADMIN_KEYS];
        for entry in &self.signatures {
            check_admin_index(entry.index)?;
            let slot = seen
                .get_mut(usize::from(entry.index))
                .ok_or(TxError::BadAdminIndex(entry.index))?;
            if *slot {
                return Err(TxError::DuplicateAdminSigner);
            }
            *slot = true;
        }
        Ok(())
    }

    /// Vérifie les signatures avec les clés d'administration en vigueur :
    /// toutes doivent être valides, et au moins 2.
    pub fn verify_signatures(&self, admin_keys: &[PublicKey; ADMIN_KEYS]) -> Result<(), TxError> {
        self.check()?;
        let message = borsh_bytes(&self.body);
        for entry in &self.signatures {
            let key = admin_keys
                .get(usize::from(entry.index))
                .ok_or(TxError::BadAdminIndex(entry.index))?;
            key.verify(Domain::Admin, &message, &entry.signature)?;
        }
        Ok(())
    }
}

/// Une transaction, telle qu'elle circule et entre dans un bloc.
#[derive(Clone, Debug, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum Transaction {
    /// Transfert entre deux comptes.
    Transfer(Transfer),
    /// Action d'administration.
    Admin(AdminTx),
}

impl Transaction {
    /// Identifiant : empreinte de l'encodage complet, signatures comprises.
    pub fn id(&self) -> Hash {
        hash(Domain::TxId, &borsh_bytes(self))
    }

    /// Identifiant de chaîne visé.
    pub fn chain_id(&self) -> &ChainId {
        match self {
            Transaction::Transfer(t) => &t.body.chain_id,
            Transaction::Admin(a) => &a.body.chain_id,
        }
    }

    /// Contrôles qui ne dépendent pas de l'état.
    pub fn check(&self) -> Result<(), TxError> {
        match self {
            Transaction::Transfer(t) => t.check(),
            Transaction::Admin(a) => a.check(),
        }
    }
}

/// Vérifie qu'un index désigne une des 3 clés d'administration.
fn check_admin_index(index: u8) -> Result<(), TxError> {
    if usize::from(index) < ADMIN_KEYS {
        Ok(())
    } else {
        Err(TxError::BadAdminIndex(index))
    }
}

/// Encodage `borsh` d'une valeur. L'écriture dans un `Vec` ne peut pas
/// échouer ; si elle échouait malgré tout, on renverrait des octets vides,
/// qu'aucune signature ne peut valider.
fn borsh_bytes<T: BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain() -> ChainId {
        ChainId::new("ahiora-test-1").unwrap()
    }

    fn alice() -> SecretKey {
        SecretKey::from_seed(&[1; 32])
    }

    fn bob() -> Address {
        Address::from_public_key(&SecretKey::from_seed(&[2; 32]).public_key())
    }

    fn body(with_key: bool) -> TransferBody {
        let key = alice().public_key();
        TransferBody {
            chain_id: chain(),
            from: Address::from_public_key(&key),
            public_key: with_key.then_some(key),
            to: bob(),
            amount: "12.5".parse().unwrap(),
            fee: "0.001".parse().unwrap(),
            nonce: 0,
        }
    }

    fn admin_keys() -> [SecretKey; 3] {
        [
            SecretKey::from_seed(&[10; 32]),
            SecretKey::from_seed(&[11; 32]),
            SecretKey::from_seed(&[12; 32]),
        ]
    }

    fn admin_public(keys: &[SecretKey; 3]) -> [PublicKey; 3] {
        [
            keys[0].public_key(),
            keys[1].public_key(),
            keys[2].public_key(),
        ]
    }

    fn params(min_fee: &str, max_tx: u32) -> AdminBody {
        AdminBody {
            chain_id: chain(),
            action: AdminAction::SetParams {
                min_fee: min_fee.parse().unwrap(),
                max_tx_per_block: max_tx,
            },
            nonce: 0,
        }
    }

    #[test]
    fn chain_id_rules() {
        assert!(ChainId::new("ahiora-1").is_ok());
        assert!(ChainId::new("").is_err());
        assert!(ChainId::new("Ahiora-1").is_err());
        assert!(ChainId::new("ahiora 1").is_err());
        assert!(ChainId::new(&"a".repeat(33)).is_err());
        let forged = borsh::to_vec(&"BAD ID".to_string()).unwrap();
        assert!(borsh::from_slice::<ChainId>(&forged).is_err());
    }

    #[test]
    fn first_transfer_with_key_is_valid() {
        let tx = Transfer::sign(body(true), &alice());
        assert_eq!(tx.check(), Ok(()));
    }

    #[test]
    fn later_transfer_without_key_uses_registered_key() {
        let tx = Transfer::sign(body(false), &alice());
        assert_eq!(tx.check(), Ok(()));
        assert_eq!(tx.verify_signature(&alice().public_key()), Ok(()));
        let other = SecretKey::from_seed(&[3; 32]).public_key();
        assert!(tx.verify_signature(&other).is_err());
    }

    #[test]
    fn tampered_amount_is_rejected() {
        let mut tx = Transfer::sign(body(true), &alice());
        tx.body.amount = "900".parse().unwrap();
        assert!(matches!(tx.check(), Err(TxError::Signature(_))));
    }

    #[test]
    fn key_must_match_sender() {
        let mut b = body(true);
        b.from = bob();
        let tx = Transfer::sign(b, &alice());
        assert_eq!(tx.check(), Err(TxError::KeyMismatch));
    }

    #[test]
    fn zero_amount_is_rejected() {
        let mut b = body(true);
        b.amount = Amount::ZERO;
        assert_eq!(
            Transfer::sign(b, &alice()).check(),
            Err(TxError::ZeroAmount)
        );
    }

    #[test]
    fn transfer_signature_is_not_an_admin_signature() {
        let tx = Transfer::sign(body(true), &alice());
        let message = borsh::to_vec(&tx.body).unwrap();
        let key = alice().public_key();
        assert!(key.verify(Domain::Admin, &message, &tx.signature).is_err());
    }

    #[test]
    fn borsh_round_trip_and_ids() {
        let a = Transaction::Transfer(Transfer::sign(body(true), &alice()));
        let bytes = borsh::to_vec(&a).unwrap();
        assert_eq!(borsh::from_slice::<Transaction>(&bytes).unwrap(), a);
        let b = Transaction::Transfer(Transfer::sign(body(false), &alice()));
        assert_ne!(a.id(), b.id());
        assert_eq!(a.id(), a.clone().id());
    }

    #[test]
    fn transfer_sizes() {
        let first = borsh::to_vec(&Transfer::sign(body(true), &alice())).unwrap();
        let later = borsh::to_vec(&Transfer::sign(body(false), &alice())).unwrap();
        assert_eq!(later.len() + 4 + 1985, first.len());
        assert!(later.len() < 3500, "{}", later.len());
    }

    #[test]
    fn admin_two_of_three() {
        let keys = admin_keys();
        let public = admin_public(&keys);
        let tx = AdminTx::sign(params("0.01", 2000), &[(0, &keys[0]), (2, &keys[2])]);
        assert_eq!(tx.verify_signatures(&public), Ok(()));
    }

    #[test]
    fn admin_one_signature_is_not_enough() {
        let keys = admin_keys();
        let tx = AdminTx::sign(params("0.01", 2000), &[(1, &keys[1])]);
        assert_eq!(tx.check(), Err(TxError::NotEnoughAdminSignatures));
    }

    #[test]
    fn admin_same_key_twice_is_rejected() {
        let keys = admin_keys();
        let tx = AdminTx::sign(params("0.01", 2000), &[(1, &keys[1]), (1, &keys[1])]);
        assert_eq!(tx.check(), Err(TxError::DuplicateAdminSigner));
    }

    #[test]
    fn admin_wrong_key_for_index_is_rejected() {
        let keys = admin_keys();
        let public = admin_public(&keys);
        let tx = AdminTx::sign(params("0.01", 2000), &[(0, &keys[0]), (1, &keys[2])]);
        assert!(matches!(
            tx.verify_signatures(&public),
            Err(TxError::Signature(_))
        ));
    }

    #[test]
    fn admin_bad_index_is_rejected() {
        let keys = admin_keys();
        let tx = AdminTx::sign(params("0.01", 2000), &[(0, &keys[0]), (3, &keys[1])]);
        assert_eq!(tx.check(), Err(TxError::BadAdminIndex(3)));
    }

    #[test]
    fn params_bounds() {
        let keys = admin_keys();
        let sign = |b: AdminBody| AdminTx::sign(b, &[(0, &keys[0]), (1, &keys[1])]).check();
        assert_eq!(sign(params("0.0001", 100)), Ok(()));
        assert_eq!(sign(params("0.1", 10_000)), Ok(()));
        assert_eq!(
            sign(params("0.00001", 2000)),
            Err(TxError::ParamOutOfBounds)
        );
        assert_eq!(sign(params("0.2", 2000)), Err(TxError::ParamOutOfBounds));
        assert_eq!(sign(params("0.01", 99)), Err(TxError::ParamOutOfBounds));
        assert_eq!(sign(params("0.01", 10_001)), Err(TxError::ParamOutOfBounds));
    }

    #[test]
    fn set_validators_rules() {
        let keys = admin_keys();
        let v: Vec<PublicKey> = (20..24u8)
            .map(|i| SecretKey::from_seed(&[i; 32]).public_key())
            .collect();
        let make = |list: Vec<PublicKey>| AdminBody {
            chain_id: chain(),
            action: AdminAction::SetValidators(list),
            nonce: 0,
        };
        let sign = |b: AdminBody| AdminTx::sign(b, &[(0, &keys[0]), (1, &keys[1])]).check();
        assert_eq!(sign(make(v.clone())), Ok(()));
        assert_eq!(sign(make(v[..3].to_vec())), Err(TxError::TooFewValidators));
        let mut dup = v.clone();
        dup[3] = dup[0].clone();
        assert_eq!(sign(make(dup)), Err(TxError::DuplicateValidator));
    }
}
