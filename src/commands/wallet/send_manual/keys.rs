//! The public spend data and the secret signing keys of the inputs.

use std::collections::{BTreeMap, HashMap, hash_map::Entry};

use secrecy::{ExposeSecret as _, SecretVec};
use transparent::builder::{PqInputInfo, TransparentSigningSet};
use uuid::Uuid;
use zcash_client_backend::{
    data_api::{Account as _, WalletRead},
    wallet::TransparentAddressSource,
};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError};
use zcash_keys::{
    address::TransparentReceiver,
    keys::{
        UnifiedFullViewingKey, UnifiedSpendingKey,
        transparent::{
            NonHardenedChildIndex, TransparentKeyScope,
            pq::{SeedPqSigner, pq_receiver},
        },
    },
};
use zcash_protocol::{consensus::Parameters, value::Zatoshis};
use zcash_script::script;
use zip32::fingerprint::SeedFingerprint;

use super::{
    error::SendManualError,
    resolve::{InputSpend, ResolvedInput},
    spelling::{InputRef, OutputPool},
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
/// Inputs: `db` is the wallet; `inputs` are the resolved inputs.
///
/// Outputs: the spend data. Errors: [`SendManualError::AccountWithoutSeed`] when an input's
/// account has no full viewing key, or has no key derivation and so no seed to sign with;
/// [`SendManualError::UnsupportedTransparentInput`] for a legacy coin at an address that the
/// wallet did not derive as P2PKH; [`SendManualError::PqKeyNotRegistered`] for a PQ coin whose
/// receiver has no registered public key; a wallet error.
///
/// Side effects: None.
pub(crate) fn spend_data<DbT>(
    db: &DbT,
    inputs: &[ResolvedInput],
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
        let without_seed = || SendManualError::AccountWithoutSeed {
            input: input.input.clone(),
            account: input.account.expose_uuid(),
        };
        let ufvk = match data.ufvks.entry(input.account) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(
                db.get_account(input.account)?
                    .filter(|a| a.source().key_derivation().is_some())
                    .and_then(|a| a.ufvk().cloned())
                    .ok_or_else(without_seed)?,
            ),
        };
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
                    .find(|key| pq_receiver(key) == *receiver)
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

/// The secret keys that sign every input of a transaction.
pub(crate) struct SigningKeys {
    pub(crate) transparent: TransparentSigningSet,
    pub(crate) pq: SeedPqSigner,
    pub(crate) sapling: Vec<sapling::zip32::ExtendedSpendingKey>,
    pub(crate) orchard: Vec<orchard::keys::SpendAuthorizingKey>,
}

/// Derives the keys that sign every input, and the Orchard change, from the wallet's seed.
///
/// Preconditions: `spend_data` came from [`spend_data`] for the same `inputs`.
///
/// Inputs: `db` is the wallet; `params` is its network; `seed` is the wallet's seed;
/// `inputs` are the resolved inputs; `change_signer` is the change account when the builder
/// pairs Orchard change with a spend, which needs that account's spend authorizing key, or
/// `None`.
///
/// Outputs: the signing keys of every account that owns an input, and of `change_signer`. The
/// Sapling keys include the internal key of each account, for change notes. The Orchard keys
/// also sign Ironwood spends. Errors: [`SendManualError::InvalidSeed`] when `seed` is not a
/// ZIP 32 seed; [`SendManualError::AccountWithoutSeed`] when an input's account has no key
/// derivation; [`SendManualError::SeedMismatch`] when that account's seed fingerprint is not
/// the seed's; [`SendManualError::ChangeAccountWithoutSeed`] when a `change_signer` that owns
/// no input has no key derivation; [`SendManualError::ChangeAccountSeedMismatch`] when the seed
/// fingerprint of such a `change_signer` is not the seed's;
/// [`SendManualError::SpendingKeyDerivation`] and
/// [`SendManualError::KeyDerivation`] when a key cannot be derived; a wallet error.
///
/// Side effects: None.
pub(crate) fn signing_keys<P, DbT>(
    db: &DbT,
    params: &P,
    seed: &SecretVec<u8>,
    inputs: &[ResolvedInput],
    spend_data: &SpendData,
    change_signer: Option<AccountUuid>,
) -> Result<SigningKeys, SendManualError>
where
    P: Parameters,
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    // A seed without a fingerprint is outside the ZIP 32 length bounds, which the key
    // derivations below also require.
    let fingerprint =
        SeedFingerprint::from_seed(seed.expose_secret()).ok_or(SendManualError::InvalidSeed)?;
    let mut keys = SigningKeys {
        transparent: TransparentSigningSet::new(),
        pq: SeedPqSigner::new(SecretVec::new(seed.expose_secret().clone()))
            .map_err(|_| SendManualError::InvalidSeed)?,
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
        let without_seed = || match first_input {
            Some(input) => SendManualError::AccountWithoutSeed {
                input: input.clone(),
                account: uuid,
            },
            None => SendManualError::ChangeAccountWithoutSeed { account: uuid },
        };
        let derivation_error = |pool| SendManualError::KeyDerivation {
            account: uuid,
            pool,
        };
        let account = db.get_account(account_id)?.ok_or_else(without_seed)?;
        let derivation = account.source().key_derivation().ok_or_else(without_seed)?;
        if &fingerprint != derivation.seed_fingerprint() {
            return Err(match first_input {
                Some(input) => SendManualError::SeedMismatch {
                    input: input.clone(),
                    account: uuid,
                },
                None => SendManualError::ChangeAccountSeedMismatch { account: uuid },
            });
        }
        let usk =
            UnifiedSpendingKey::from_seed(params, seed.expose_secret(), derivation.account_index())
                .map_err(|cause| SendManualError::SpendingKeyDerivation {
                    account: uuid,
                    cause,
                })?;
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
            for (public_key, origin) in db.get_pq_spending_key_origins(account_id)? {
                keys.pq.register(origin, public_key);
            }
        }
    }
    Ok(keys)
}
