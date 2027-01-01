//! The authority of the wallet to spend from an account.
//!
//! A wallet spends from an account either with a seed, from which the account is derived, or with
//! a Sapling extended spending key that the user imported. An account can also have standalone
//! transparent addresses, which no seed derives. The wallet spends a coin at such an address with
//! an imported key of that address.

use std::collections::{HashMap, HashSet};

use age::Identity;
use sapling::zip32::{DiversifiableFullViewingKey, ExtendedSpendingKey};
use secp256k1::SecretKey;
use secrecy::ExposeSecret as _;
use transparent::address::TransparentAddress;
use zcash_client_backend::{
    data_api::{
        Account, AccountPurpose, AccountSource, WalletRead, Zip32Derivation, wallet::SpendingKeys,
    },
    proposal::Proposal,
};
use zcash_keys::keys::{DerivationError, UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_protocol::consensus::Parameters;
use zip32::fingerprint::SeedFingerprint;

use crate::{commands::wallet::send::with_pq_signer, config::WalletConfig, seed::Seed};

/// A reason why the wallet cannot spend from an account.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SpendAuthorityError {
    /// The account has no seed, and the wallet holds no spending key for it.
    #[error("Cannot spend from view-only accounts")]
    ViewOnly,
    /// The account is derived from a seed that the wallet does not hold.
    #[error("the account is derived from a seed that this wallet does not hold")]
    SeedNotHeld,
    /// The account has the keys of one legacy Sapling address of zcashd, and the wallet does not
    /// hold its Sapling spending key.
    #[error(
        "the account is a legacy Sapling address of zcashd, and this wallet does not hold the \
         Sapling spending key of the address"
    )]
    LegacyAddress,
    /// The seed does not derive the viewing key of the account at the recorded account index.
    #[error(
        "the seed and the account index that the wallet records for the account do not derive the \
         viewing key of the account"
    )]
    ViewingKeyMismatch,
    /// The unified spending key of the account cannot be derived.
    #[error("cannot derive the unified spending key of the account: {0:?}")]
    Derivation(DerivationError),
}

/// The account spends with an imported Sapling key, and the command needs the seed of the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the account spends with an imported Sapling spending key; this command needs an account that \
     is derived from a seed"
)]
pub(crate) struct SeedRequired;

/// Returns the viewing key of the imported Sapling spending key from which an account can spend.
///
/// Preconditions: None.
///
/// Inputs: `account` is an account of the wallet.
///
/// Outputs: the Sapling viewing key. `None` in each of these cases:
/// - The user imported the account as view-only. The wallet config can hold the key of such an
///   account, because `wallet delete-account` keeps the key of the account that it deletes.
/// - The account records a seed, and its viewing key has an item for another pool than Sapling.
///   Such an account spends with its seed, because the Sapling key cannot spend all its funds.
/// - The wallet itself derived the account from a seed.
///
/// Side effects: None.
pub(crate) fn imported_sapling_viewing_key<A: Account>(
    account: &A,
) -> Option<&DiversifiableFullViewingKey> {
    match account.source() {
        AccountSource::Imported {
            purpose: AccountPurpose::Spending { derivation },
            ..
        } => account
            .ufvk()
            .filter(|ufvk| derivation.is_none() || is_sapling_only(ufvk))?
            .sapling(),
        _ => None,
    }
}

/// Returns whether a viewing key has an item for Sapling, and none for another pool.
pub(crate) fn is_sapling_only(ufvk: &UnifiedFullViewingKey) -> bool {
    ufvk.has_sapling()
        && !ufvk.has_orchard()
        && !ufvk.has_zip273()
        && ufvk.p2pkh().is_none()
        && ufvk.p2sh().is_none()
}

/// Returns the derivation with which a seed yields the spending key of an account.
///
/// Preconditions: None.
///
/// Inputs: `account` is an account of the wallet.
///
/// Outputs: the derivation. `None` if the account records no seed, or if it has the keys of one
/// legacy Sapling address of zcashd. The key of such an address is a child of the key that
/// [`UnifiedSpendingKey::from_seed`] returns, which cannot spend the funds of the address.
///
/// Side effects: None.
pub(crate) fn seed_derivation<A: Account>(account: &A) -> Option<&Zip32Derivation> {
    account
        .source()
        .key_derivation()
        .filter(|derivation| derivation.legacy_address_index().is_none())
}

/// Returns whether a spending key is the key of a viewing key. The comparison covers the P2PKH,
/// Sapling and Orchard items of `ufvk`, which are the items that a unified spending key can have,
/// and requires at least one of them.
pub(crate) fn derives(usk: &UnifiedSpendingKey, ufvk: &UnifiedFullViewingKey) -> bool {
    /// Whether the account's item equals the derived one. `None` if the account has no item.
    fn matches<T: PartialEq>(recorded: Option<&T>, derived: Option<&T>) -> Option<bool> {
        recorded.map(|recorded| derived == Some(recorded))
    }

    let derived = usk.to_unified_full_viewing_key();
    let items = [
        matches(
            ufvk.p2pkh().map(|key| key.serialize()).as_ref(),
            derived.p2pkh().map(|key| key.serialize()).as_ref(),
        ),
        matches(ufvk.sapling(), derived.sapling()),
        matches(ufvk.orchard(), derived.orchard()),
    ];
    items.iter().any(Option::is_some) && items.iter().flatten().all(|equal| *equal)
}

/// Decrypted spending keys of a wallet.
pub(crate) struct KeyStore {
    seeds: Vec<Seed>,
    sapling: Vec<ExtendedSpendingKey>,
    transparent: HashMap<TransparentAddress, SecretKey>,
}

/// Decrypts the keys of the standalone addresses whose coins a proposal spends.
///
/// Preconditions: None.
///
/// Inputs: `config` is the wallet's config; `identities` are the age identities to decrypt with;
/// `proposal` is the proposal.
///
/// Outputs: the key of each address that a transparent input of `proposal` spends from, and for
/// which the wallet holds an imported key. An error if such a key cannot be decrypted.
///
/// Side effects: None.
pub(crate) fn standalone_keys<FeeRuleT, NoteRef>(
    config: &WalletConfig,
    identities: &[Box<dyn Identity + Send + Sync>],
    proposal: &Proposal<FeeRuleT, NoteRef>,
) -> anyhow::Result<HashMap<TransparentAddress, SecretKey>> {
    let addresses: HashSet<_> = proposal
        .steps()
        .iter()
        .flat_map(|step| step.transparent_inputs())
        .filter_map(|input| input.recipient().legacy().copied())
        .collect();
    config.decrypt_transparent_keys(identities, &addresses)
}

/// The keys that spend from one account.
pub(crate) enum SpendAuthority {
    /// The account is derived from `seed`.
    Seed {
        usk: Box<UnifiedSpendingKey>,
        seed: Seed,
    },
    /// The user imported the Sapling key of the account. `usk` holds only that key.
    SaplingKey { usk: Box<UnifiedSpendingKey> },
}

impl KeyStore {
    /// Constructs a key store from seeds and imported Sapling keys.
    pub(crate) fn from_parts(seeds: Vec<Seed>, sapling: Vec<ExtendedSpendingKey>) -> Self {
        Self {
            seeds,
            sapling,
            transparent: HashMap::new(),
        }
    }

    /// Returns the store with the given keys of standalone addresses, in place of its own.
    pub(crate) fn with_transparent_keys(
        self,
        transparent: HashMap<TransparentAddress, SecretKey>,
    ) -> Self {
        Self {
            transparent,
            ..self
        }
    }

    /// The key of a standalone address, if the store holds it.
    pub(crate) fn transparent_key(&self, address: &TransparentAddress) -> Option<&SecretKey> {
        self.transparent.get(address)
    }

    /// Decrypts the keys that spend from `accounts`.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `config` is the wallet's config; `identities` are the age identities to
    /// decrypt with; `accounts` are accounts of the wallet.
    ///
    /// Outputs: the keys. The store has no key for an account that the wallet cannot spend
    /// from; [`Self::authority`] then gives the reason. An error if a key cannot be decrypted.
    /// The function decrypts no imported key that the accounts do not need. It decrypts the
    /// wallet's own mnemonic phrase if an account records a seed that is not an imported one,
    /// because the config does not record the fingerprint of that phrase.
    ///
    /// Side effects: None.
    pub(crate) fn for_accounts<'a, A: Account + 'a>(
        config: &WalletConfig,
        identities: &[Box<dyn Identity + Send + Sync>],
        accounts: impl IntoIterator<Item = &'a A>,
    ) -> anyhow::Result<Self> {
        accounts
            .into_iter()
            .try_fold(Self::from_parts(vec![], vec![]), |mut store, account| {
                let sapling = imported_sapling_viewing_key(account)
                    .map(|viewing_key| {
                        config.decrypt_sapling_key(
                            identities.iter().map(|i| i.as_ref() as _),
                            viewing_key,
                        )
                    })
                    .transpose()?
                    .flatten();
                match (sapling, seed_derivation(account)) {
                    (Some(key), _) => store.sapling.push(key),
                    (None, Some(derivation))
                        if store.seed(derivation.seed_fingerprint()).is_none() =>
                    {
                        store.seeds.extend(config.decrypt_seed_with_fingerprint(
                            identities,
                            derivation.seed_fingerprint(),
                        )?)
                    }
                    (None, _) => {}
                }
                Ok(store)
            })
    }

    /// The seed with a fingerprint, if the store holds it.
    fn seed(&self, fingerprint: &SeedFingerprint) -> Option<&Seed> {
        self.seeds
            .iter()
            .find(|seed| seed.fingerprint() == fingerprint)
    }

    /// Finds the keys that spend from an account.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `params` is the network of the wallet; `account` is an account of the wallet.
    ///
    /// Outputs: the keys, or the [`SpendAuthorityError`] that prevents a spend. The imported
    /// Sapling key of the account comes before a seed. The function returns a key of a seed only
    /// if that key has the viewing key of the account.
    ///
    /// Side effects: None.
    pub(crate) fn authority<P: Parameters, A: Account>(
        &self,
        params: &P,
        account: &A,
    ) -> Result<SpendAuthority, SpendAuthorityError> {
        let sapling = imported_sapling_viewing_key(account).and_then(|viewing_key| {
            self.sapling
                .iter()
                .find(|key| &key.to_diversifiable_full_viewing_key() == viewing_key)
        });
        if let Some(key) = sapling {
            let usk = UnifiedSpendingKey::from_parts(None, Some(key.clone()), None)
                .map_err(SpendAuthorityError::Derivation)?;
            return Ok(SpendAuthority::SaplingKey { usk: Box::new(usk) });
        }

        if account.source().key_derivation().is_none() {
            return Err(SpendAuthorityError::ViewOnly);
        }
        let derivation = seed_derivation(account).ok_or(SpendAuthorityError::LegacyAddress)?;
        let seed = self
            .seed(derivation.seed_fingerprint())
            .ok_or(SpendAuthorityError::SeedNotHeld)?;
        let usk = UnifiedSpendingKey::from_seed(
            params,
            seed.bytes().expose_secret(),
            derivation.account_index(),
        )
        .map_err(SpendAuthorityError::Derivation)?;
        if account.ufvk().is_some_and(|ufvk| derives(&usk, ufvk)) {
            Ok(SpendAuthority::Seed {
                usk: Box::new(usk),
                seed: seed.clone(),
            })
        } else {
            Err(SpendAuthorityError::ViewingKeyMismatch)
        }
    }
}

impl SpendAuthority {
    /// The unified spending key. For an imported Sapling key, it holds only that key.
    pub(crate) fn usk(&self) -> &UnifiedSpendingKey {
        match self {
            SpendAuthority::Seed { usk, .. } | SpendAuthority::SaplingKey { usk } => usk,
        }
    }

    /// Returns the keys of an account that is derived from a seed.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the unified spending key of the account and its seed.
    /// [`SeedRequired`] if the account spends with an imported Sapling key.
    ///
    /// Side effects: None.
    pub(crate) fn into_seed_keys(self) -> Result<(UnifiedSpendingKey, Seed), SeedRequired> {
        match self {
            SpendAuthority::Seed { usk, seed } => Ok((*usk, seed)),
            SpendAuthority::SaplingKey { .. } => Err(SeedRequired),
        }
    }

    /// Returns the keys with which the wallet backend signs a transaction of the account.
    ///
    /// Preconditions: `self` is the authority of `account`.
    ///
    /// Inputs: `wallet` is the wallet database; `account` is the account; `standalone` are the keys
    /// of the standalone addresses whose coins the transaction spends, as [`standalone_keys`]
    /// returns them.
    ///
    /// Outputs: the spending keys. If the account is derived from the seed, they include a
    /// signer for the account's post-quantum coins. Errors: those of [`with_pq_signer`].
    ///
    /// Side effects: None.
    pub(crate) fn into_spending_keys<W: WalletRead>(
        self,
        wallet: &W,
        account: W::AccountId,
        standalone: HashMap<TransparentAddress, SecretKey>,
    ) -> anyhow::Result<SpendingKeys>
    where
        W::Error: std::fmt::Debug,
    {
        let standalone = standalone
            .into_iter()
            .map(|(address, key)| (address, vec![key]))
            .collect();
        match self {
            SpendAuthority::Seed { usk, seed } => with_pq_signer(
                SpendingKeys::new(*usk, standalone),
                wallet,
                account,
                seed.bytes(),
            ),
            SpendAuthority::SaplingKey { usk } => Ok(SpendingKeys::new(*usk, standalone)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use age::pq;
    use bip0039::{Count, English, Mnemonic};
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use sapling::prover::mock::{MockOutputProver, MockSpendProver};
    use secrecy::{SecretString, SecretVec};
    use zcash_client_backend::{
        data_api::{
            WalletWrite as _,
            testing::{AddressType, TestBuilder, TestState},
            wallet::{ConfirmationsPolicy, create_proposed_transactions},
        },
        wallet::OvkPolicy,
    };
    use zcash_client_sqlite::{
        testing::{
            BlockCache,
            db::{TestDb, TestDbFactory},
        },
        util::SystemClock,
    };
    use zcash_keys::address::Address;
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        PoolType, consensus::BlockHeight, local_consensus::LocalNetwork, value::Zatoshis,
    };
    use zip32::ChildIndex;
    use zip321::{Payment, TransactionRequest};

    use crate::{
        commands::wallet::propose::{FundingPolicy, propose_payment, split_policy},
        config::NewKeys,
        data::Network,
        seed::{PhraseLanguage, SeedMaterial},
        testing::{derived_from, seed, usk},
    };

    type State = TestState<BlockCache, TestDb, LocalNetwork>;
    type WalletAccount = zcash_client_sqlite::wallet::Account;

    /// A test wallet with one account that is derived from its seed.
    fn wallet() -> State {
        TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build()
    }

    /// The seed of the account of [`wallet`].
    fn test_seed(st: &State) -> Seed {
        Seed::from_bytes(SecretVec::new(
            st.test_seed().unwrap().expose_secret().clone(),
        ))
        .unwrap()
    }

    /// A Sapling-only unified spending key with the Sapling key of `usk`.
    fn only_sapling(usk: &UnifiedSpendingKey) -> UnifiedSpendingKey {
        UnifiedSpendingKey::from_parts(None, usk.sapling().cloned(), None).unwrap()
    }

    fn sapling_key(seed: u8) -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[seed; 32]).unwrap()
    }

    fn sapling_usk(seed: u8) -> UnifiedSpendingKey {
        UnifiedSpendingKey::from_parts(None, Some(sapling_key(seed)), None).unwrap()
    }

    /// Imports the viewing key of `usk` as an account.
    fn import(st: &mut State, usk: &UnifiedSpendingKey, purpose: AccountPurpose) -> WalletAccount {
        let birthday = st.test_account().unwrap().birthday().clone();
        st.wallet_mut()
            .import_account_ufvk(
                "imported",
                &usk.to_unified_full_viewing_key(),
                &birthday,
                purpose,
                None,
            )
            .unwrap()
    }

    const IMPORTED_KEY: AccountPurpose = AccountPurpose::Spending { derivation: None };

    #[test]
    fn an_imported_sapling_key_spends_and_keeps_its_change_in_sapling() {
        let mut st = wallet();
        let account = import(&mut st, &sapling_usk(9), IMPORTED_KEY);
        let (height, _, _) = st.generate_next_block(
            &sapling_key(9).to_diversifiable_full_viewing_key(),
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(100_000),
        );
        st.scan_cached_blocks(height, 1);

        let params = *st.network();
        let recipient = Address::Sapling(Box::new(sapling_key(10).default_address().1))
            .to_zcash_address(&params);
        let request = TransactionRequest::new(vec![Payment::without_memo(
            recipient,
            Zatoshis::const_from_u64(20_000),
        )])
        .unwrap();
        let proposal = propose_payment(
            st.wallet_mut().db_mut(),
            account.id(),
            request,
            split_policy(1, 10_000_000).unwrap(),
            ConfirmationsPolicy::MIN,
            &FundingPolicy::default(),
            None,
        )
        .unwrap();
        let change_pools: Vec<_> = proposal
            .steps()
            .iter()
            .flat_map(|step| step.balance().proposed_change())
            .map(|change| change.output_pool())
            .collect();
        assert_eq!(change_pools, [PoolType::SAPLING]);

        // The wallet has no seed.
        let keys = KeyStore::from_parts(vec![], vec![sapling_key(8), sapling_key(9)])
            .authority(&params, &account)
            .unwrap()
            .into_spending_keys(st.wallet().db(), account.id(), HashMap::new())
            .unwrap();
        let txids = create_proposed_transactions::<
            _,
            _,
            std::convert::Infallible,
            _,
            std::convert::Infallible,
            _,
        >(
            st.wallet_mut().db_mut(),
            &params,
            &SystemClock,
            &mut UnwrapErr(SysRng),
            &MockSpendProver,
            &MockOutputProver,
            &keys,
            OvkPolicy::Sender,
            &proposal,
            None,
        )
        .unwrap();
        let tx = st.wallet().get_transaction(txids[0]).unwrap().unwrap();
        assert_eq!(tx.sapling_bundle().unwrap().shielded_spends().len(), 1);
        assert!(tx.orchard_bundle().is_none());
    }

    #[test]
    fn an_account_of_the_seed_has_the_key_that_the_seed_derives() {
        let st = wallet();
        let account = st.test_account().unwrap().account().clone();
        let authority = KeyStore::from_parts(vec![seed(1), test_seed(&st)], vec![])
            .authority(st.network(), &account)
            .unwrap();
        assert!(matches!(authority, SpendAuthority::Seed { .. }));
        assert_eq!(
            authority
                .usk()
                .to_unified_full_viewing_key()
                .encode(st.network()),
            account.ufvk().unwrap().encode(st.network()),
        );
    }

    #[test]
    fn an_account_without_a_key_is_view_only() {
        let mut st = wallet();
        let account = import(&mut st, &sapling_usk(9), AccountPurpose::ViewOnly);
        let store = KeyStore::from_parts(vec![test_seed(&st)], vec![sapling_key(8)]);
        assert!(matches!(
            store.authority(st.network(), &account),
            Err(SpendAuthorityError::ViewOnly)
        ));
        // `wallet delete-account` keeps the key. An account that the user then imports as
        // view-only stays so.
        let store = KeyStore::from_parts(vec![], vec![sapling_key(9)]);
        assert!(matches!(
            store.authority(st.network(), &account),
            Err(SpendAuthorityError::ViewOnly)
        ));
    }

    #[test]
    fn an_account_of_a_seed_needs_that_seed() {
        let st = wallet();
        let account = st.test_account().unwrap().account().clone();
        for seeds in [vec![], vec![seed(42)]] {
            assert!(matches!(
                KeyStore::from_parts(seeds, vec![]).authority(st.network(), &account),
                Err(SpendAuthorityError::SeedNotHeld)
            ));
        }
    }

    #[test]
    fn an_account_whose_seed_does_not_derive_its_viewing_key_has_no_authority() {
        let mut st = wallet();
        let (right, wrong) = (seed(1), seed(2));
        let usk = usk(*st.network(), &right, 0);
        let wrong_seed = import(&mut st, &usk, derived_from(&wrong, 0, None));
        let store = KeyStore::from_parts(vec![right, wrong], vec![]);
        assert!(matches!(
            store.authority(st.network(), &wrong_seed),
            Err(SpendAuthorityError::ViewingKeyMismatch)
        ));

        let mut st = wallet();
        let wrong_index = import(&mut st, &usk, derived_from(&seed(1), 1, None));
        assert!(matches!(
            store.authority(st.network(), &wrong_index),
            Err(SpendAuthorityError::ViewingKeyMismatch)
        ));
    }

    #[test]
    fn a_legacy_sapling_address_of_zcashd_spends_only_with_its_own_key() {
        let mut st = wallet();
        let seed = seed(1);
        let parent = usk(*st.network(), &seed, 0x7FFF_FFFF);
        let key = parent
            .sapling()
            .unwrap()
            .derive_child(ChildIndex::hardened(3))
            .unwrap();
        let usk = UnifiedSpendingKey::from_parts(None, Some(key.clone()), None).unwrap();
        let account = import(&mut st, &usk, derived_from(&seed, 0x7FFF_FFFF, Some(3)));

        let store = KeyStore::from_parts(vec![seed.clone()], vec![]);
        assert!(matches!(
            store.authority(st.network(), &account),
            Err(SpendAuthorityError::LegacyAddress)
        ));
        let store = KeyStore::from_parts(vec![seed], vec![key.clone()]);
        let authority = store.authority(st.network(), &account).unwrap();
        assert!(matches!(authority, SpendAuthority::SaplingKey { .. }));
        assert_eq!(authority.usk().sapling(), Some(&key));
    }

    #[test]
    fn a_sapling_account_of_a_seed_spends_with_its_own_key_or_with_the_seed() {
        let mut st = wallet();
        let seed = seed(1);
        let usk = only_sapling(&usk(*st.network(), &seed, 0));
        let account = import(&mut st, &usk, derived_from(&seed, 0, None));
        let key = usk.sapling().unwrap().clone();

        let with_key = KeyStore::from_parts(vec![seed.clone()], vec![key]);
        assert!(matches!(
            with_key.authority(st.network(), &account),
            Ok(SpendAuthority::SaplingKey { .. })
        ));
        let with_seed = KeyStore::from_parts(vec![seed], vec![]);
        assert!(matches!(
            with_seed.authority(st.network(), &account),
            Ok(SpendAuthority::Seed { .. })
        ));
    }

    #[test]
    fn an_account_with_an_orchard_key_and_a_seed_does_not_spend_with_a_sapling_key() {
        let mut st = wallet();
        let seed = seed(1);
        let usk = usk(*st.network(), &seed, 0);
        let account = import(&mut st, &usk, derived_from(&seed, 0, None));
        let store = KeyStore::from_parts(vec![], vec![usk.sapling().unwrap().clone()]);
        assert!(matches!(
            store.authority(st.network(), &account),
            Err(SpendAuthorityError::SeedNotHeld)
        ));
    }

    #[test]
    fn only_the_keys_of_the_given_accounts_are_decrypted() {
        let mut st = wallet();
        let dir = tempfile::tempdir().unwrap();
        let (for_mnemonic, for_seed, for_key) = (
            pq::Identity::generate(),
            pq::Identity::generate(),
            pq::Identity::generate(),
        );
        let identities = |ids: &[&pq::Identity]| {
            ids.iter()
                .map(|id| Box::new((*id).clone()) as Box<dyn Identity + Send + Sync>)
                .collect::<Vec<_>>()
        };
        let mnemonic = <Mnemonic<English>>::generate(Count::Words24);
        let own = SeedMaterial::Bip39 {
            phrase: SecretString::new(mnemonic.phrase().to_owned()),
            language: PhraseLanguage::English,
        }
        .seed()
        .unwrap();
        // Each of the three identities decrypts one of the three keys, so that a needless
        // decryption fails.
        WalletConfig::init_with_mnemonic(
            Some(dir.path()),
            std::iter::once(&for_mnemonic.to_public() as _),
            &mnemonic,
            BlockHeight::from_u32(500_000),
            Network::Main,
        )
        .unwrap();
        WalletConfig::store_keys(
            Some(dir.path()),
            &identities(&[&for_mnemonic]),
            &[&for_seed.to_public()],
            &NewKeys {
                seeds: vec![SeedMaterial::Raw(SecretVec::new(vec![1; 32]))],
                sapling: vec![],
                transparent: vec![],
            },
        )
        .unwrap();
        WalletConfig::store_keys(
            Some(dir.path()),
            &identities(&[&for_mnemonic, &for_seed]),
            &[&for_key.to_public()],
            &NewKeys {
                seeds: vec![],
                sapling: vec![sapling_key(9)],
                transparent: vec![],
            },
        )
        .unwrap();
        let config = WalletConfig::read(Some(dir.path())).unwrap();

        let key = usk(*st.network(), &own, 0);
        let of_mnemonic = import(&mut st, &key, derived_from(&own, 0, None));
        let key = usk(*st.network(), &seed(1), 0);
        let of_seed = import(&mut st, &key, derived_from(&seed(1), 0, None));
        let of_key = import(&mut st, &sapling_usk(9), IMPORTED_KEY);

        for (id, account, others) in [
            (&for_mnemonic, &of_mnemonic, [&of_seed, &of_key]),
            (&for_seed, &of_seed, [&of_mnemonic, &of_key]),
            (&for_key, &of_key, [&of_mnemonic, &of_seed]),
        ] {
            let store = KeyStore::for_accounts(&config, &identities(&[id]), [account]).unwrap();
            assert_eq!(store.seeds.len() + store.sapling.len(), 1);
            assert!(store.authority(st.network(), account).is_ok());
            for other in others {
                assert!(store.authority(st.network(), other).is_err());
                // The wrong identity is an error, and not an account without a key.
                assert!(KeyStore::for_accounts(&config, &identities(&[id]), [other]).is_err());
            }
        }

        let all = identities(&[&for_mnemonic, &for_seed, &for_key]);
        let accounts = [&of_mnemonic, &of_seed, &of_key];
        let store = KeyStore::for_accounts(&config, &all, accounts).unwrap();
        for account in accounts {
            assert!(store.authority(st.network(), account).is_ok());
        }
    }
}
