//! The public spend data and the secret signing keys of the inputs.

use std::collections::{BTreeMap, HashMap};

use sapling::zip32::DiversifiableFullViewingKey;
use secrecy::{ExposeSecret as _, SecretVec};
use transparent::builder::{
    NoPqKeys, PqInputInfo, PqSigner, PqSigningOutcome, PqSigningRequest, TransparentSigningSet,
};
use uuid::Uuid;
use zcash_client_backend::{
    data_api::{Account as _, WalletRead},
    wallet::TransparentAddressSource,
};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError};
use zcash_keys::{
    address::TransparentReceiver,
    keys::{
        UnifiedFullViewingKey,
        transparent::{NonHardenedChildIndex, TransparentKeyScope},
        zip273::{SeedSigner, public_key_receiver},
    },
};
use zcash_protocol::{consensus::Parameters, value::Zatoshis};
use zcash_script::script;

use super::{
    error::{PqSignerError, SendManualError},
    resolve::{InputSpend, ResolvedInput},
    spelling::{InputRef, OutputPool},
};
use crate::spend_authority::{
    KeyStore, SpendAuthority, SpendAuthorityError, imported_sapling_viewing_key,
};

/// What the builder needs to add each input, apart from secret keys.
pub(crate) struct SpendData {
    pub(crate) ufvks: HashMap<AccountUuid, UnifiedFullViewingKey>,
    pub(crate) legacy_pubkeys: HashMap<InputRef, secp256k1::PublicKey>,
    pub(crate) legacy_paths: HashMap<InputRef, (TransparentKeyScope, NonHardenedChildIndex)>,
    pub(crate) pq_inputs: HashMap<InputRef, PqInputInfo<Zatoshis>>,
}

/// Collects the public data that the builder needs for each input.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet; `inputs` are the resolved inputs; `sapling_viewing_keys` are the
/// Sapling viewing keys of the spending keys that the user imported.
///
/// Outputs: the spend data. Errors: [`SendManualError::AccountWithoutKey`] when an input's
/// account has no full viewing key, or when the account is not derived from a seed and the
/// input is not a Sapling note of one of `sapling_viewing_keys`;
/// [`SendManualError::UnsupportedTransparentInput`] for a legacy coin at an address that the
/// wallet did not derive as P2PKH; [`SendManualError::PqKeyNotRegistered`] for a PQ coin whose
/// receiver has no registered public key; a wallet error.
///
/// Side effects: None.
pub(crate) fn spend_data<DbT>(
    db: &DbT,
    inputs: &[ResolvedInput],
    sapling_viewing_keys: &[DiversifiableFullViewingKey],
) -> Result<SpendData, SendManualError>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let mut data = SpendData {
        ufvks: HashMap::new(),
        legacy_pubkeys: HashMap::new(),
        legacy_paths: HashMap::new(),
        pq_inputs: HashMap::new(),
    };
    for input in inputs {
        let without_key = || SendManualError::AccountWithoutKey {
            input: input.input.clone(),
            account: input.account.expose_uuid(),
        };
        let account = db.get_account(input.account)?.ok_or_else(without_key)?;
        let account_ufvk = account.ufvk().ok_or_else(without_key)?;
        let has_imported_key = matches!(input.spend, InputSpend::Sapling { .. })
            && imported_sapling_viewing_key(&account)
                .is_some_and(|key| sapling_viewing_keys.contains(key));
        if account.source().key_derivation().is_none() && !has_imported_key {
            return Err(without_key());
        }
        let ufvk = &*data
            .ufvks
            .entry(input.account)
            .or_insert_with(|| account_ufvk.clone());
        match &input.spend {
            InputSpend::Legacy { address, .. } => {
                let unsupported =
                    || SendManualError::UnsupportedTransparentInput(input.input.clone());
                let metadata = db
                    .get_transparent_address_metadata(
                        input.account,
                        &TransparentReceiver::Legacy(*address),
                    )?
                    .ok_or_else(unsupported)?;
                let TransparentAddressSource::Derived {
                    scope,
                    address_index,
                } = metadata.source()
                else {
                    return Err(unsupported());
                };
                let pubkey = ufvk
                    .p2pkh()
                    .ok_or_else(unsupported)?
                    .derive_address_pubkey(*scope, *address_index)
                    .map_err(|_| unsupported())?;
                data.legacy_pubkeys.insert(input.input.clone(), pubkey);
                data.legacy_paths
                    .insert(input.input.clone(), (*scope, *address_index));
            }
            InputSpend::Pq { coin, receiver } => {
                let not_registered = || SendManualError::PqKeyNotRegistered(input.input.clone());
                let key = db
                    .get_pq_spending_key_origins(input.account)?
                    .into_iter()
                    .map(|(key, _)| key)
                    .find(|key| public_key_receiver(key) == *receiver)
                    .ok_or_else(not_registered)?;
                let info = PqInputInfo::from_parts(
                    input.input.outpoint(),
                    coin.clone(),
                    script::Code(key.single_key_body().to_vec()),
                )
                .map_err(|_| not_registered())?;
                data.pq_inputs.insert(input.input.clone(), info);
            }
            InputSpend::Sapling { .. }
            | InputSpend::Orchard { .. }
            | InputSpend::Ironwood { .. } => {}
        }
    }
    Ok(data)
}

/// The signer of the post-quantum inputs. It holds the wallet's seed only if the transaction
/// has such an input.
#[derive(Default)]
pub(crate) struct PqKeys(Option<SeedSigner>);

impl PqSigner for PqKeys {
    type Error = PqSignerError;

    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        match &self.0 {
            Some(signer) => signer.sign(requests),
            None => NoPqKeys.sign(requests).map_err(|never| match never {}),
        }
    }
}

/// The secret keys that sign every input of a transaction.
pub(crate) struct SigningKeys {
    pub(crate) transparent: TransparentSigningSet,
    pub(crate) pq: PqKeys,
    pub(crate) sapling: Vec<sapling::zip32::ExtendedSpendingKey>,
    pub(crate) orchard: Vec<orchard::keys::SpendAuthorizingKey>,
}

/// Collects the keys that sign every input, and the Orchard change.
///
/// Preconditions: `spend_data` came from [`spend_data`] for the same `inputs`.
///
/// Inputs: `db` is the wallet; `params` is its network; `store` holds the wallet's decrypted
/// keys; `inputs` are the resolved inputs; `change_signer` is the change account when the
/// builder pairs Orchard change with a spend, which needs that account's spend authorizing
/// key, or `None`.
///
/// Outputs: the signing keys of every account that owns an input, and of `change_signer`. The
/// Sapling keys include the internal key of each account, for change notes. The Orchard keys
/// also sign Ironwood spends. Errors: [`SendManualError::AccountWithoutKey`] or
/// [`SendManualError::ChangeAccountWithoutKey`] when `store` has no key for an account;
/// [`SendManualError::WalletWithoutSeed`] when an account is derived from a seed and `store`
/// has none; [`SendManualError::SeedMismatch`] or
/// [`SendManualError::ChangeAccountSeedMismatch`] when an account is derived from another
/// seed; [`SendManualError::InvalidSeed`] when the seed is not a ZIP 32 seed;
/// [`SendManualError::SpendingKeyDerivation`] and [`SendManualError::KeyDerivation`] when a
/// key cannot be derived; a wallet error. The errors that name a change account are for a
/// `change_signer` that owns no input.
///
/// Side effects: None.
pub(crate) fn signing_keys<P, DbT>(
    db: &DbT,
    params: &P,
    store: &KeyStore,
    inputs: &[ResolvedInput],
    spend_data: &SpendData,
    change_signer: Option<AccountUuid>,
) -> Result<SigningKeys, SendManualError>
where
    P: Parameters,
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let mut keys = SigningKeys {
        transparent: TransparentSigningSet::new(),
        pq: PqKeys::default(),
        sapling: vec![],
        orchard: vec![],
    };
    // Each signing account, with the first input that it owns, or `None` for a change signer
    // that owns no input.
    let mut accounts: BTreeMap<Uuid, (AccountUuid, Option<&InputRef>)> = BTreeMap::new();
    for input in inputs {
        accounts
            .entry(input.account.expose_uuid())
            .or_insert((input.account, Some(&input.input)));
    }
    if let Some(account) = change_signer {
        accounts
            .entry(account.expose_uuid())
            .or_insert((account, None));
    }
    for (uuid, (account_id, first_input)) in accounts {
        let without_key = || match first_input {
            Some(input) => SendManualError::AccountWithoutKey {
                input: input.clone(),
                account: uuid,
            },
            None => SendManualError::ChangeAccountWithoutKey { account: uuid },
        };
        let derivation_error = |pool| SendManualError::KeyDerivation {
            account: uuid,
            pool,
        };
        let account = db.get_account(account_id)?.ok_or_else(without_key)?;
        let authority = store
            .authority(params, &account)
            .map_err(|error| match error {
                SpendAuthorityError::ViewOnly => without_key(),
                SpendAuthorityError::WalletWithoutSeed => SendManualError::WalletWithoutSeed,
                SpendAuthorityError::SeedMismatch => match first_input {
                    Some(input) => SendManualError::SeedMismatch {
                        input: input.clone(),
                        account: uuid,
                    },
                    None => SendManualError::ChangeAccountSeedMismatch { account: uuid },
                },
                SpendAuthorityError::InvalidSeed => SendManualError::InvalidSeed,
                SpendAuthorityError::Derivation(cause) => SendManualError::SpendingKeyDerivation {
                    account: uuid,
                    cause,
                },
            })?;
        let usk = authority.usk();
        if let Some(extsk) = usk.sapling() {
            keys.sapling.push(extsk.clone());
            if let Some(internal) = extsk.derive_internal() {
                keys.sapling.push(internal);
            }
        }
        if let Some(sk) = usk.orchard() {
            keys.orchard
                .push(orchard::keys::SpendAuthorizingKey::from(sk));
        }
        for input in inputs.iter().filter(|i| i.account == account_id) {
            if let Some((scope, index)) = spend_data.legacy_paths.get(&input.input) {
                let secret = usk
                    .transparent()
                    .ok_or_else(|| derivation_error(OutputPool::Transparent))?
                    .derive_secret_key(*scope, *index)
                    .map_err(|_| derivation_error(OutputPool::Transparent))?;
                keys.transparent.add_key(secret);
            }
        }
        if inputs
            .iter()
            .any(|i| i.account == account_id && matches!(i.spend, InputSpend::Pq { .. }))
        {
            let SpendAuthority::Seed { seed, .. } = &authority else {
                return Err(without_key());
            };
            let mut signer = match keys.pq.0.take() {
                Some(signer) => signer,
                None => SeedSigner::new(SecretVec::new(seed.expose_secret().clone()))
                    .map_err(|_| SendManualError::InvalidSeed)?,
            };
            for (public_key, origin) in db.get_pq_spending_key_origins(account_id)? {
                signer.register(origin, public_key);
            }
            keys.pq = PqKeys(Some(signer));
        }
    }
    Ok(keys)
}
