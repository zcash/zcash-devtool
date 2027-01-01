//! The public spend data and the secret signing keys of the inputs.

use std::collections::{BTreeMap, HashMap};

use sapling::zip32::DiversifiableFullViewingKey;
use transparent::builder::{
    PqInputInfo, PqSigner, PqSigningOutcome, PqSigningRequest, TransparentSigningSet,
};
use transparent::bundle::pq::bonsai::PublicKey;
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
        zip273::{self, KeyOrigin, SeedSigner, public_key_receiver},
    },
};
use zcash_protocol::{consensus::Parameters, value::Zatoshis};
use zcash_script::script;

use super::{
    error::{PqSignerError, SendManualError},
    resolve::{InputSpend, ResolvedInput},
    spelling::{InputRef, OutputPool},
};
use crate::{
    seed::Seed,
    spend_authority::{
        KeyStore, SpendAuthority, SpendAuthorityError, imported_sapling_viewing_key,
        seed_derivation,
    },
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
/// account has no full viewing key, or when neither a seed nor one of `sapling_viewing_keys` can
/// spend the input;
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
        if seed_derivation(&account).is_none() && !has_imported_key {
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

/// The signer of the post-quantum inputs. It holds the seed of each account that owns such an
/// input.
#[derive(Default)]
pub(crate) struct PqKeys(Vec<SeedKeys>);

/// A seed, with the post-quantum keys that it signs for.
struct SeedKeys {
    signer: SeedSigner,
    keys: Vec<(PublicKey, KeyOrigin)>,
}

impl PqKeys {
    /// Adds the post-quantum keys of an account.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `seed` is the seed of the account; `keys` are the public keys of the account, each
    /// with its origin. An origin replaces the one that an earlier call gave for the same key.
    ///
    /// Outputs: an error if `seed` is not a ZIP 32 seed.
    ///
    /// Side effects: None apart from the change to `self`.
    fn register(
        &mut self,
        seed: &Seed,
        keys: Vec<(PublicKey, KeyOrigin)>,
    ) -> Result<(), zip273::DerivationError> {
        let index = match self
            .0
            .iter()
            .position(|held| &held.signer.seed_fingerprint() == seed.fingerprint())
        {
            Some(index) => index,
            None => {
                self.0.push(SeedKeys {
                    signer: SeedSigner::new(seed.clone().into_bytes())?,
                    keys: vec![],
                });
                self.0.len() - 1
            }
        };
        let held = &mut self.0[index];
        for (public_key, origin) in keys {
            // Like the signer, keep only the last origin of a key.
            held.signer.register(origin, public_key);
            held.keys
                .retain(|(registered, _)| *registered != public_key);
            held.keys.push((public_key, origin));
        }
        Ok(())
    }
}

impl SeedKeys {
    /// The origin of a public key, if the key is one of this seed.
    fn origin(&self, public_key: &PublicKey) -> Option<&KeyOrigin> {
        self.keys
            .iter()
            .find_map(|(key, origin)| (key == public_key).then_some(origin))
    }
}

impl PqSigner for PqKeys {
    type Error = PqSignerError;

    /// Signs each request with the seed whose keys include the public key of the request.
    ///
    /// The function makes no signature until it has found the key of every request, because each
    /// key can make only a limited number of signatures.
    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        // The position in `self.0` of the seed that signs each request.
        let mut owners = Vec::with_capacity(requests.len());
        for (position, request) in requests.iter().enumerate() {
            let Some((owner, held, origin)) = self.0.iter().enumerate().find_map(|(i, held)| {
                held.origin(request.public_key())
                    .map(|origin| (i, held, origin))
            }) else {
                return Ok(PqSigningOutcome::MissingKey(position));
            };
            let derived = held
                .signer
                .public_key(origin)
                .map_err(PqSignerError::Derivation)?;
            if derived != *request.public_key() {
                return Err(PqSignerError::KeyMismatch);
            }
            owners.push(owner);
        }

        let mut signatures = BTreeMap::new();
        for (index, held) in self.0.iter().enumerate() {
            let (positions, own): (Vec<_>, Vec<_>) = owners
                .iter()
                .zip(requests)
                .enumerate()
                .filter(|(_, (owner, _))| **owner == index)
                .map(|(position, (_, request))| (position, *request))
                .unzip();
            match held.signer.sign(&own)? {
                PqSigningOutcome::Signed(made) => {
                    signatures.extend(positions.into_iter().zip(made))
                }
                PqSigningOutcome::MissingKey(missing) => {
                    return Ok(PqSigningOutcome::MissingKey(positions[missing]));
                }
            }
        }
        Ok(PqSigningOutcome::Signed(signatures.into_values().collect()))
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
/// [`SendManualError::SeedNotHeld`] or [`SendManualError::ChangeAccountSeedNotHeld`] when an
/// account is derived from a seed that `store` does not hold;
/// [`SendManualError::ViewingKeyMismatch`] when the seed of an account does not derive the
/// viewing key of the account; [`SendManualError::InvalidSeed`] when a seed cannot derive
/// post-quantum keys; [`SendManualError::SpendingKeyDerivation`] and [`SendManualError::KeyDerivation`] when a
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
                SpendAuthorityError::ViewOnly | SpendAuthorityError::LegacyAddress => without_key(),
                SpendAuthorityError::SeedNotHeld => match first_input {
                    Some(input) => SendManualError::SeedNotHeld {
                        input: input.clone(),
                        account: uuid,
                    },
                    None => SendManualError::ChangeAccountSeedNotHeld { account: uuid },
                },
                SpendAuthorityError::ViewingKeyMismatch => {
                    SendManualError::ViewingKeyMismatch { account: uuid }
                }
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
            keys.pq
                .register(seed, db.get_pq_spending_key_origins(account_id)?)
                .map_err(|_| SendManualError::InvalidSeed { account: uuid })?;
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretVec;
    use transparent::bundle::pq::{Scheme, bonsai::KeyMode};
    use zcash_keys::keys::zip273::PqKeyIndex;
    use zcash_protocol::consensus::NetworkType;
    use zip32::{AccountId, Scope};

    fn seed(byte: u8) -> Seed {
        Seed::from_bytes(SecretVec::new(vec![byte; 32])).unwrap()
    }

    /// The public key of the post-quantum key at `index` in the first account of `seed`, with its
    /// origin.
    fn key(seed: &Seed, index: u32) -> (PublicKey, KeyOrigin) {
        let origin = KeyOrigin::zip333(
            NetworkType::Test,
            AccountId::ZERO,
            Scope::External,
            PqKeyIndex::from_u32(index).unwrap(),
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        let signer = SeedSigner::new(seed.clone().into_bytes()).unwrap();
        (signer.public_key(&origin).unwrap(), origin)
    }

    #[test]
    fn one_call_signs_with_the_keys_of_two_seeds() {
        let (first, second) = (seed(1), seed(2));
        let keys = [key(&first, 0), key(&second, 0), key(&first, 1)];
        let mut signer = PqKeys::default();
        signer.register(&first, vec![keys[0]]).unwrap();
        signer.register(&second, vec![keys[1]]).unwrap();
        // A second account of the first seed.
        signer.register(&first, vec![keys[2]]).unwrap();
        assert_eq!(signer.0.len(), 2);

        let requests: Vec<_> = (0u8..)
            .zip([keys[0], keys[1], keys[2], keys[1]])
            .map(|(digest, (public_key, _))| PqSigningRequest::new(public_key, [digest; 32]))
            .collect();
        let PqSigningOutcome::Signed(signatures) = signer.sign(&requests).unwrap() else {
            panic!("the signer has each key");
        };
        assert_eq!(signatures.len(), requests.len());
        for (request, signature) in requests.iter().zip(&signatures) {
            assert!(
                request
                    .public_key()
                    .verify(request.signature_digest(), signature)
            );
        }
    }

    #[test]
    fn a_request_for_a_key_of_no_seed_is_reported_by_its_position() {
        let (held, other) = (seed(1), seed(2));
        let (mine, origin) = key(&held, 0);
        let (foreign, _) = key(&other, 0);
        let mut signer = PqKeys::default();
        signer.register(&held, vec![(mine, origin)]).unwrap();
        let requests = [mine, foreign].map(|key| PqSigningRequest::new(key, [0; 32]));
        assert!(matches!(
            signer.sign(&requests),
            Ok(PqSigningOutcome::MissingKey(1))
        ));
        assert!(matches!(
            PqKeys::default().sign(&requests),
            Ok(PqSigningOutcome::MissingKey(0))
        ));
    }

    #[test]
    fn the_last_origin_of_a_key_replaces_the_earlier_one() {
        let seed = seed(1);
        let ((public_key, origin), (_, wrong)) = (key(&seed, 0), key(&seed, 1));
        let request = [PqSigningRequest::new(public_key, [0; 32])];
        let mut signer = PqKeys::default();
        signer.register(&seed, vec![(public_key, wrong)]).unwrap();
        assert!(matches!(
            signer.sign(&request),
            Err(PqSignerError::KeyMismatch)
        ));
        signer.register(&seed, vec![(public_key, origin)]).unwrap();
        assert!(matches!(
            signer.sign(&request),
            Ok(PqSigningOutcome::Signed(_))
        ));
    }

    #[test]
    fn a_key_that_its_seed_does_not_derive_is_refused() {
        let (first, second) = (seed(1), seed(2));
        let (foreign, origin) = key(&second, 0);
        let mut signer = PqKeys::default();
        signer.register(&first, vec![(foreign, origin)]).unwrap();
        assert!(matches!(
            signer.sign(&[PqSigningRequest::new(foreign, [0; 32])]),
            Err(PqSignerError::KeyMismatch)
        ));
    }
}
