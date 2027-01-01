use std::collections::HashSet;
use std::num::NonZeroUsize;

use age::Identity;
use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use transparent::address::TransparentAddress;
use uuid::Uuid;

use zcash_client_backend::{
    data_api::{
        Account, CoinbaseFilter, TransparentBalances, TransparentKeyOrigin, WalletRead,
        wallet::{
            ConfirmationsPolicy, create_proposed_transactions,
            input_selection::GreedyInputSelector, propose_shielding,
        },
    },
    fees::{DustOutputPolicy, SplitPolicy, StandardFeeRule, standard::MultiOutputChangeStrategy},
    proposal::MaxTransactionSize,
    wallet::OvkPolicy,
};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::{address::TransparentReceiver, encoding::AddressCodec};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, Parameters as _},
    value::Zatoshis,
};

use crate::{
    commands::select_account,
    config::WalletConfig,
    error,
    remote::ConnectionArgs,
    spend_authority::{
        KeyStore, SeedRequired, SpendAuthority, SpendAuthorityError, standalone_keys,
    },
    wallet_db::open_wallet_db,
};

// Options accepted for the `shield` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account to shield funds in
    account_id: Option<Uuid>,

    /// The addresses for which to shield funds.
    #[arg(short, long, action = clap::ArgAction::Append)]
    address: Vec<String>,

    /// age identity file to decrypt the keys of the account with
    #[arg(short, long)]
    identity: String,

    #[command(flatten)]
    connection: ConnectionArgs,

    /// Note management: the number of notes to maintain in the wallet
    #[arg(long)]
    #[arg(default_value_t = 4)]
    target_note_count: usize,

    /// Note management: the minimum allowed value for split change amounts
    #[arg(long)]
    #[arg(default_value_t = 10000000)]
    min_split_output_value: u64,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
        let account = select_account(&db_data, self.account_id)?;

        let addresses = self
            .address
            .into_iter()
            .map(|address| TransparentAddress::decode(&params, &address))
            .collect::<Result<HashSet<_>, _>>()?;

        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;
        let authority = shielding_authority(&config, &identities, &account)?;

        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;

        // For this dev tool, shield all funds immediately.
        let target_height = match db_data.chain_height()? {
            Some(chain_height) => (chain_height + 1).into(),
            // If we haven't scanned anything, there's nothing to do.
            None => return Ok(()),
        };

        // From NU6.3 onward consensus forbids value flowing *into* the
        // Orchard pool (its value balance must be non-negative), so newly
        // shielded funds must land in Ironwood instead.
        let shield_pool = if params
            .activation_height(consensus::NetworkUpgrade::Nu6_3)
            .is_some_and(|activation| target_height >= activation.into())
        {
            ShieldedPool::Ironwood
        } else {
            ShieldedPool::Orchard
        };

        // Create the transaction.
        println!("Creating transaction...");
        let prover = LocalTxProver::bundled();
        let change_strategy = MultiOutputChangeStrategy::new(
            StandardFeeRule::Zip317,
            None,
            shield_pool,
            DustOutputPolicy::default(),
            SplitPolicy::with_min_output_value(
                NonZeroUsize::new(self.target_note_count)
                    .ok_or(anyhow!("target note count must be nonzero"))?,
                Zatoshis::from_u64(self.min_split_output_value)?,
            ),
        );
        let input_selector = GreedyInputSelector::new();
        let confirmations_policy = ConfirmationsPolicy::MIN;
        let transparent_balances =
            db_data.get_transparent_balances(account.id(), target_height, confirmations_policy)?;
        let Shieldable {
            receivers: from_receivers,
            without_key,
        } = shieldable_receivers(
            transparent_balances,
            &addresses,
            &config.transparent_key_addresses(),
        );
        if !without_key.is_empty() {
            eprintln!(
                "WARNING: this command does not shield the funds of these addresses, because the \
                 wallet does not hold their keys:"
            );
            for address in &without_key {
                eprintln!("  {}", address.encode(&params));
            }
        }

        let proposal = propose_shielding(
            &mut db_data,
            &params,
            &input_selector,
            &change_strategy,
            Zatoshis::ZERO,
            &from_receivers,
            account.id(),
            confirmations_policy,
            CoinbaseFilter::AllTransparentOutputs,
            MaxTransactionSize::ZIP_273_DEFAULT,
            None,
        )
        .map_err(error::Error::Shield)?;

        let standalone = standalone_keys(&config, &identities, &proposal)?;
        let spending_keys = authority.into_spending_keys(&db_data, account.id(), standalone)?;

        let txids = create_proposed_transactions(
            &mut db_data,
            &params,
            &SystemClock,
            &mut UnwrapErr(SysRng),
            &prover,
            &prover,
            &spending_keys,
            OvkPolicy::Sender,
            &proposal,
            // Use the builder-derived expiry (no override).
            None,
        )
        .map_err(error::Error::Shield)?;

        crate::commands::wallet::send::send_transactions(&mut client, &db_data, &txids).await
    }
}

/// The transparent receivers of an account that have funds.
#[derive(Debug, Default, PartialEq, Eq)]
struct Shieldable {
    /// The receivers that the seed of the account derives, and the standalone addresses whose
    /// keys the wallet holds.
    receivers: Vec<TransparentReceiver>,
    /// The standalone addresses whose keys the wallet does not hold.
    without_key: Vec<TransparentAddress>,
}

/// Chooses the receivers whose funds the wallet shields.
///
/// Preconditions: None.
///
/// Inputs: `balances` are the transparent balances of an account; `addresses` are the legacy
/// addresses that the user names, or none for every receiver, post-quantum ones included;
/// `held` are the standalone addresses whose keys the wallet holds.
///
/// Outputs: the chosen receivers, separated by whether the wallet can spend from them.
///
/// Side effects: None.
fn shieldable_receivers(
    balances: TransparentBalances,
    addresses: &HashSet<TransparentAddress>,
    held: &HashSet<TransparentAddress>,
) -> Shieldable {
    balances
        .into_iter()
        .filter(|(receiver, _)| {
            addresses.is_empty() || receiver.legacy().is_some_and(|a| addresses.contains(a))
        })
        .fold(
            Shieldable::default(),
            |mut result, (receiver, (origin, _))| {
                match (receiver, origin) {
                    (TransparentReceiver::Legacy(address), TransparentKeyOrigin::Imported)
                        if !held.contains(&address) =>
                    {
                        result.without_key.push(address)
                    }
                    (receiver, _) => result.receivers.push(receiver),
                }
                result
            },
        )
}

/// Finds the keys with which the wallet shields the transparent funds of an account.
///
/// Preconditions: None.
///
/// Inputs: `config` is the config of the wallet; `identities` are the age identities to decrypt
/// with; `account` is the account.
///
/// Outputs: the keys. An error if the wallet cannot spend from the account, or if the account
/// spends with an imported Sapling key, which cannot spend transparent funds.
///
/// Side effects: None.
fn shielding_authority<A: Account>(
    config: &WalletConfig,
    identities: &[Box<dyn Identity + Send + Sync>],
    account: &A,
) -> anyhow::Result<SpendAuthority> {
    let authority = KeyStore::for_accounts(config, identities, [account])?
        .authority(&config.network(), account)
        .map_err(|error| match error {
            SpendAuthorityError::ViewOnly => anyhow!(
                "Cannot spend from view-only accounts; did you mean to use `pczt shield` instead?"
            ),
            error => error.into(),
        })?;
    match authority {
        SpendAuthority::Seed { .. } => Ok(authority),
        SpendAuthority::SaplingKey { .. } => Err(SeedRequired.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use zcash_client_backend::data_api::{AccountPurpose, Balance};
    use zcash_keys::keys::{UnifiedSpendingKey, transparent::TransparentKeyScope};

    use crate::{
        config::NewKeys,
        data::Network,
        testing::{DiskWallet, derived_from, seed, usk},
    };

    #[test]
    fn the_funds_of_a_standalone_address_are_left_out_without_its_key() {
        let receiver = |byte| TransparentAddress::PublicKeyHash([byte; 20]);
        let derived = || TransparentKeyOrigin::Derived {
            scope: TransparentKeyScope::EXTERNAL,
        };
        let balances = || {
            TransparentBalances::from([
                (receiver(1).into(), (derived(), Balance::ZERO)),
                (
                    receiver(2).into(),
                    (TransparentKeyOrigin::Imported, Balance::ZERO),
                ),
            ])
        };
        let both = Shieldable {
            receivers: vec![receiver(1).into()],
            without_key: vec![receiver(2)],
        };
        let none = HashSet::new();
        assert_eq!(shieldable_receivers(balances(), &none, &none), both);
        let with_key = shieldable_receivers(balances(), &none, &HashSet::from([receiver(2)]));
        assert!(with_key.without_key.is_empty());
        assert_eq!(
            with_key.receivers.into_iter().collect::<HashSet<_>>(),
            HashSet::from([receiver(1).into(), receiver(2).into()])
        );
        assert_eq!(
            shieldable_receivers(balances(), &HashSet::from([receiver(1)]), &none),
            Shieldable {
                without_key: vec![],
                ..both
            }
        );
    }

    fn authority(
        wallet: &DiskWallet,
        account: &zcash_client_sqlite::wallet::Account,
    ) -> anyhow::Result<SpendAuthority> {
        let identities = age::IdentityFile::from_file(wallet.identity())?.into_identities()?;
        shielding_authority(&wallet.config(), &identities, account)
    }

    #[test]
    fn shield_takes_the_seed_that_the_account_records() {
        let wallet = DiskWallet::new(Network::Main, None);
        wallet.store_seeds(&[&seed(1), &seed(2)]);
        for byte in [1, 2] {
            let account = wallet.import_account_of(&seed(byte), 0x7FFF_FFFF);
            let authority = authority(&wallet, &account).unwrap();
            assert!(
                authority
                    .usk()
                    .to_unified_full_viewing_key()
                    .is_equivalent_to(account.ufvk().unwrap())
            );
        }
        let account = wallet.import_account_of(&seed(3), 0);
        assert!(matches!(
            authority(&wallet, &account).err().unwrap().downcast(),
            Ok(SpendAuthorityError::SeedNotHeld)
        ));
        let account = wallet.import(
            &usk(Network::Main, &seed(4), 0),
            derived_from(&seed(1), 0, None),
        );
        assert!(matches!(
            authority(&wallet, &account).err().unwrap().downcast(),
            Ok(SpendAuthorityError::ViewingKeyMismatch)
        ));
    }

    #[test]
    fn shield_refuses_an_account_of_an_imported_sapling_key() {
        let wallet = DiskWallet::new(Network::Main, None);
        let key = usk(Network::Main, &seed(1), 0).sapling().unwrap().clone();
        wallet.store(&NewKeys {
            seeds: vec![],
            sapling: vec![key.clone()],
            transparent: vec![],
        });
        let account = wallet.import(
            &UnifiedSpendingKey::from_parts(None, Some(key), None).unwrap(),
            AccountPurpose::Spending { derivation: None },
        );
        assert!(
            authority(&wallet, &account)
                .err()
                .unwrap()
                .is::<SeedRequired>()
        );
    }
}
