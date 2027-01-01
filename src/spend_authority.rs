//! The authority of the wallet to spend from an account.
//!
//! A wallet spends from an account either with the wallet's seed, from which the account is
//! derived, or with a Sapling extended spending key that the user imported.

use age::Identity;
use sapling::zip32::{DiversifiableFullViewingKey, ExtendedSpendingKey};
use secrecy::{ExposeSecret as _, SecretVec};
use zcash_client_backend::data_api::{
    Account, AccountPurpose, AccountSource, WalletRead, wallet::SpendingKeys,
};
use zcash_keys::keys::{DerivationError, UnifiedSpendingKey};
use zcash_protocol::consensus::Parameters;
use zip32::fingerprint::SeedFingerprint;

use crate::{commands::wallet::send::with_pq_signer, config::WalletConfig};

/// A reason why the wallet cannot spend from an account.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SpendAuthorityError {
    /// The account has no seed, and the wallet holds no spending key for it.
    #[error("Cannot spend from view-only accounts")]
    ViewOnly,
    /// The account is derived from a seed, but the wallet has none.
    #[error("the account is derived from a seed, and this wallet has no mnemonic")]
    WalletWithoutSeed,
    /// The account is derived from a seed other than the wallet's.
    #[error("the account is derived from a seed that is not the wallet's mnemonic")]
    SeedMismatch,
    /// The wallet's seed is not a ZIP 32 seed.
    #[error("the wallet's seed is not a ZIP 32 seed of 32 to 252 bytes")]
    InvalidSeed,
    /// The unified spending key of the account cannot be derived.
    #[error("cannot derive the unified spending key of the account: {0:?}")]
    Derivation(DerivationError),
}

/// Returns the viewing key of the imported Sapling spending key from which an account spends.
///
/// Preconditions: None.
///
/// Inputs: `account` is an account of the wallet.
///
/// Outputs: the Sapling viewing key. `None` if the account is derived from a seed, or if the
/// user imported it as view-only. The wallet config can hold the key of a view-only account,
/// because `wallet delete-account` keeps the key of the account that it deletes.
///
/// Side effects: None.
pub(crate) fn imported_sapling_viewing_key<A: Account>(
    account: &A,
) -> Option<&DiversifiableFullViewingKey> {
    match account.source() {
        AccountSource::Imported {
            purpose: AccountPurpose::Spending { derivation: None },
            ..
        } => account.ufvk()?.sapling(),
        _ => None,
    }
}

/// Decrypted spending keys of a wallet.
pub(crate) struct KeyStore {
    seed: Option<SecretVec<u8>>,
    sapling: Vec<ExtendedSpendingKey>,
}

/// The keys that spend from one account.
pub(crate) enum SpendAuthority {
    /// The account is derived from the wallet's seed.
    Seed {
        usk: Box<UnifiedSpendingKey>,
        seed: SecretVec<u8>,
    },
    /// The user imported the Sapling key of the account. `usk` holds only that key.
    SaplingKey { usk: Box<UnifiedSpendingKey> },
}

impl KeyStore {
    /// Constructs a key store from a seed, if any, and imported Sapling keys.
    pub(crate) fn from_parts(
        seed: Option<SecretVec<u8>>,
        sapling: Vec<ExtendedSpendingKey>,
    ) -> Self {
        Self { seed, sapling }
    }

    /// Decrypts the keys that spend from `accounts`, and no other key.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `config` is the wallet's config; `identities` are the age identities to
    /// decrypt with; `accounts` are accounts of the wallet.
    ///
    /// Outputs: the keys. The store has no key for an account that the wallet cannot spend
    /// from; [`Self::authority`] then gives the reason. An error if a key cannot be decrypted.
    ///
    /// Side effects: None.
    pub(crate) fn for_accounts<'a, A: Account + 'a>(
        config: &mut WalletConfig,
        identities: &[Box<dyn Identity + Send + Sync>],
        accounts: impl IntoIterator<Item = &'a A>,
    ) -> anyhow::Result<Self> {
        let (derived, others): (Vec<_>, Vec<_>) = accounts
            .into_iter()
            .partition(|account| account.source().key_derivation().is_some());
        let seed = if derived.is_empty() {
            None
        } else {
            config.decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?
        };
        let sapling = others
            .into_iter()
            .filter_map(imported_sapling_viewing_key)
            .filter_map(|viewing_key| {
                config
                    .decrypt_sapling_key(identities.iter().map(|i| i.as_ref() as _), viewing_key)
                    .transpose()
            })
            .collect::<Result<_, _>>()?;
        Ok(Self::from_parts(seed, sapling))
    }

    /// Finds the keys that spend from an account.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `params` is the network of the wallet; `account` is an account of the wallet.
    ///
    /// Outputs: the keys, or the [`SpendAuthorityError`] that prevents a spend.
    ///
    /// Side effects: None.
    pub(crate) fn authority<P: Parameters, A: Account>(
        &self,
        params: &P,
        account: &A,
    ) -> Result<SpendAuthority, SpendAuthorityError> {
        match account.source().key_derivation() {
            Some(derivation) => {
                let seed = self
                    .seed
                    .as_ref()
                    .ok_or(SpendAuthorityError::WalletWithoutSeed)?;
                // A seed without a fingerprint is outside the ZIP 32 length bounds, which
                // `UnifiedSpendingKey::from_seed` also requires.
                let fingerprint = SeedFingerprint::from_seed(seed.expose_secret())
                    .ok_or(SpendAuthorityError::InvalidSeed)?;
                if &fingerprint != derivation.seed_fingerprint() {
                    return Err(SpendAuthorityError::SeedMismatch);
                }
                let usk = UnifiedSpendingKey::from_seed(
                    params,
                    seed.expose_secret(),
                    derivation.account_index(),
                )
                .map_err(SpendAuthorityError::Derivation)?;
                Ok(SpendAuthority::Seed {
                    usk: Box::new(usk),
                    seed: SecretVec::new(seed.expose_secret().clone()),
                })
            }
            None => {
                let viewing_key =
                    imported_sapling_viewing_key(account).ok_or(SpendAuthorityError::ViewOnly)?;
                let key = self
                    .sapling
                    .iter()
                    .find(|key| &key.to_diversifiable_full_viewing_key() == viewing_key)
                    .ok_or(SpendAuthorityError::ViewOnly)?;
                let usk = UnifiedSpendingKey::from_parts(None, Some(key.clone()), None)
                    .map_err(SpendAuthorityError::Derivation)?;
                Ok(SpendAuthority::SaplingKey { usk: Box::new(usk) })
            }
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

    /// Returns the keys with which the wallet backend signs a transaction of the account.
    ///
    /// Preconditions: `self` is the authority of `account`.
    ///
    /// Inputs: `wallet` is the wallet database; `account` is the account.
    ///
    /// Outputs: the spending keys. If the account is derived from the seed, they include a
    /// signer for the account's post-quantum coins. Errors: those of [`with_pq_signer`].
    ///
    /// Side effects: None.
    pub(crate) fn into_spending_keys<W: WalletRead>(
        self,
        wallet: &W,
        account: W::AccountId,
    ) -> anyhow::Result<SpendingKeys>
    where
        W::Error: std::fmt::Debug,
    {
        match self {
            SpendAuthority::Seed { usk, seed } => with_pq_signer(
                SpendingKeys::from_unified_spending_key(*usk),
                wallet,
                account,
                &seed,
            ),
            SpendAuthority::SaplingKey { usk } => Ok(SpendingKeys::from_unified_spending_key(*usk)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use age::x25519;
    use bip0039::{Count, English, Mnemonic};
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use sapling::prover::mock::{MockOutputProver, MockSpendProver};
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
    use zip321::{Payment, TransactionRequest};

    use crate::{
        commands::wallet::propose::{FundingPolicy, propose_payment, split_policy},
        data::Network,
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

    fn seed(st: &State) -> SecretVec<u8> {
        SecretVec::new(st.test_seed().unwrap().expose_secret().clone())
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
        let keys = KeyStore::from_parts(None, vec![sapling_key(8), sapling_key(9)])
            .authority(&params, &account)
            .unwrap()
            .into_spending_keys(st.wallet().db(), account.id())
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
        let authority = KeyStore::from_parts(Some(seed(&st)), vec![])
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
        let store = KeyStore::from_parts(Some(seed(&st)), vec![sapling_key(8)]);
        assert!(matches!(
            store.authority(st.network(), &account),
            Err(SpendAuthorityError::ViewOnly)
        ));
        // `wallet delete-account` keeps the key. An account that the user then imports as
        // view-only stays so.
        let store = KeyStore::from_parts(None, vec![sapling_key(9)]);
        assert!(matches!(
            store.authority(st.network(), &account),
            Err(SpendAuthorityError::ViewOnly)
        ));
    }

    #[test]
    fn an_account_of_a_seed_needs_that_seed() {
        let st = wallet();
        let account = st.test_account().unwrap().account().clone();
        assert!(matches!(
            KeyStore::from_parts(None, vec![]).authority(st.network(), &account),
            Err(SpendAuthorityError::WalletWithoutSeed)
        ));
        let other = SecretVec::new(vec![42; 32]);
        assert!(matches!(
            KeyStore::from_parts(Some(other), vec![]).authority(st.network(), &account),
            Err(SpendAuthorityError::SeedMismatch)
        ));
    }

    /// A wallet config with a mnemonic encrypted to the first identity, and `sapling_key(9)`
    /// encrypted to the second.
    fn config() -> (WalletConfig, x25519::Identity, x25519::Identity) {
        let dir = tempfile::tempdir().unwrap();
        let (for_seed, for_key) = (x25519::Identity::generate(), x25519::Identity::generate());
        WalletConfig::init_with_mnemonic(
            Some(dir.path()),
            std::iter::once(&for_seed.to_public() as _),
            &<Mnemonic<English>>::generate(Count::Words24),
            BlockHeight::from_u32(500_000),
            Network::Main,
        )
        .unwrap();
        WalletConfig::store_sapling_key(
            Some(dir.path()),
            std::iter::once(&for_key.to_public() as _),
            &sapling_key(9),
        )
        .unwrap();
        (
            WalletConfig::read(Some(dir.path())).unwrap(),
            for_seed,
            for_key,
        )
    }

    #[test]
    fn only_the_keys_of_the_given_accounts_are_decrypted() {
        let mut st = wallet();
        let derived = st.test_account().unwrap().account().clone();
        let imported = import(&mut st, &sapling_usk(9), IMPORTED_KEY);
        let (mut config, for_seed, for_key) = config();
        let for_seed: [Box<dyn Identity + Send + Sync>; 1] = [Box::new(for_seed)];
        let for_key: [Box<dyn Identity + Send + Sync>; 1] = [Box::new(for_key)];

        // Each identity decrypts one of the two keys, so a needless decryption would fail.
        let store = KeyStore::for_accounts(&mut config, &for_seed, [&derived]).unwrap();
        assert!(store.seed.is_some() && store.sapling.is_empty());
        let store = KeyStore::for_accounts(&mut config, &for_key, [&imported]).unwrap();
        assert!(store.seed.is_none() && store.sapling == [sapling_key(9)]);

        // The wrong identity is an error, and not an account without a key.
        assert!(KeyStore::for_accounts(&mut config, &for_seed, [&imported]).is_err());
        assert!(KeyStore::for_accounts(&mut config, &for_key, [&derived]).is_err());
    }
}
