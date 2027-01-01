//! The wallet account of a threshold wallet.
//!
//! `accept` records a policy in the tables of devtool (see [`super::store`]). `wallet sync`
//! and `wallet balance` do not read those tables: they read the wallet database of
//! `zcash_client_sqlite`, which finds coins only at the addresses of its accounts. This
//! module gives each accepted policy an account in that database, so that the two commands
//! show the coins of the threshold wallet.
//!
//! Terms:
//! - A *policy account* is the wallet account that stores one policy. librustzcash defines
//!   it in `WalletWrite::import_account_threshold_policy`. It is a view-only account: it watches
//!   the address at each key index at which every cosigner has a key, and it holds no
//!   spending key.
//! - To *register* a policy is to give it a policy account, or to add the keys that its
//!   policy account lacks.
//!
//! The tables of devtool stay the record of what the user accepted. A policy account is
//! made from that record, and devtool can make it again. Devtool stores no link between
//! the two: it finds the policy account of a policy by the ZIP 48 policy identifier of the
//! policy that each wallet account stores ([`policy_account`]).
//!
//! `accept` writes only the tables of devtool, in one database transaction, and contacts
//! no server. `wallet sync` writes the policy account afterwards, in a transaction of
//! librustzcash, which adds the whole account or nothing. So an accepted policy can be
//! without a policy account: after `accept`, after a failed `wallet sync`, and in a wallet
//! that accepted its policy with an older devtool. [`register`] completes that state,
//! because it reads what the wallet holds and adds only what is missing. `wallet sync`
//! calls it for every accepted policy each time.
//!
//! A new policy account needs a birthday: the height of the first block that the wallet
//! scans for the account, with the state of the chain before that block. Devtool gets that
//! state from the lightwallet server, as `wallet init` and `wallet import-ufvk` do. This is
//! why `wallet sync`, which has a server, registers the policies, and `accept` does not.
//! [`ensure_policy_accounts`] explains the height that it takes.

use tonic::transport::Channel;
use zcash_client_backend::{
    data_api::{Account as _, AccountBirthday, WalletRead, WalletWrite},
    proto::service::compact_tx_streamer_client::CompactTxStreamerClient,
};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError};
use zcash_keys::keys::zip273::{PqKeyIndex, zip48::WalletPolicy};
use zcash_protocol::consensus::NetworkType;

use super::{
    messages::{Policy, WalletPolicyError},
    store,
};
use crate::{commands::wallet::init, data::Network, wallet_db::open_wallet_connection};

/// The key source that devtool records for a policy account. `wallet list-accounts` shows
/// it.
const POLICY_ACCOUNT_KEY_SOURCE: &str = "zcash-devtool threshold wallet";

/// A failure to register a policy.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum RegistrationError {
    /// librustzcash refuses the policy.
    #[error(transparent)]
    Policy(#[from] WalletPolicyError),
    /// The policy has no address, because at each key index one or more cosigners have no
    /// key. The wallet cannot store this policy.
    #[error(
        "this policy has no address, because its cosigners have no key index in common, so the wallet cannot watch the policy; ask the coordinator for a policy in which every cosigner has a key at key index 0"
    )]
    NoAddress,
    /// The policy is for a network with another coin type than the network of the wallet.
    #[error("the policy is for {policy:?}, but the wallet is for {wallet:?}")]
    NetworkMismatch {
        /// The network of the wallet.
        wallet: NetworkType,
        /// The network of the policy.
        policy: NetworkType,
    },
    /// Another account of the wallet already watches addresses of the policy.
    #[error(
        "wallet account {} already watches addresses of this policy",
        .0.expose_uuid()
    )]
    AddressInOtherAccount(AccountUuid),
    /// The wallet already stores the address at this key index of the policy at another
    /// key index or for another account, or it stores another address at this key index
    /// of the policy account.
    #[error(
        "the wallet already stores the address at index {} of this policy in another place, or another address in its place",
        .0.to_u32()
    )]
    AddressConflict(PqKeyIndex),
    /// The policy account holds a key that the policy does not hold at the same place.
    #[error(
        "wallet account {} holds keys of this threshold wallet that this policy does not hold",
        .0.expose_uuid()
    )]
    OtherKeysInAccount(AccountUuid),
    /// The wallet has no account, so it has no birthday for a policy account.
    #[error("the wallet has no account, so it gives no birthday for the account of a policy")]
    NoWalletBirthday,
    /// The record of the accepted policies cannot be read.
    #[error(transparent)]
    Store(#[from] store::StoreError),
    /// The wallet database refused an operation.
    #[error("wallet database: {0}")]
    Wallet(SqliteClientError),
}

impl From<SqliteClientError> for RegistrationError {
    fn from(error: SqliteClientError) -> Self {
        match error {
            SqliteClientError::ThresholdPolicyWithoutAddress => Self::NoAddress,
            SqliteClientError::ThresholdPolicyNetworkMismatch { expected, actual } => {
                Self::NetworkMismatch {
                    wallet: expected,
                    policy: actual,
                }
            }
            SqliteClientError::AccountCollision(account) => Self::AddressInOtherAccount(account),
            SqliteClientError::PqReceiverConflict(index)
            | SqliteClientError::PqReceiverMismatch(index) => Self::AddressConflict(index),
            SqliteClientError::ThresholdPolicyNotAnExtension(account) => {
                Self::OtherKeysInAccount(account)
            }
            // `SqliteClientError` is `non_exhaustive`, and its other cases are not about
            // the policy.
            other => Self::Wallet(other),
        }
    }
}

/// What [`register`] did for a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Registration {
    /// The wallet had no policy account for the policy. The function added this account.
    Imported(AccountUuid),
    /// This policy account lacked keys of the policy. The function added them.
    Extended(AccountUuid),
    /// This policy account already held every key of the policy. The function wrote
    /// nothing.
    AlreadyRegistered(AccountUuid),
}

/// What the wallet holds for a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyAccount {
    /// The wallet has no policy account for the policy.
    Missing,
    /// This policy account stores other keys than the policy: it lacks keys of the
    /// policy, or it holds keys that the policy does not hold.
    OtherKeys(AccountUuid),
    /// This policy account stores every key of the policy and no other key.
    Complete(AccountUuid),
}

/// Finds the policy account of `policy` in `wallet`.
///
/// The policy account of a policy is the wallet account whose stored policy has the same
/// ZIP 48 policy identifier. The identifier covers the network, the threshold and the
/// cosigners in their order, and does not cover the keys, so it also finds a policy
/// account that holds fewer keys.
///
/// - Outputs: what the wallet holds for `policy`.
/// - Side effects: reads the wallet database.
fn find_policy_account<W>(
    wallet: &W,
    policy: &WalletPolicy,
) -> Result<PolicyAccount, RegistrationError>
where
    W: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let identifier = policy.identifier();
    for account in wallet.get_account_ids()? {
        if let Some(stored) = wallet.get_account_threshold_policy(account)?
            && stored.identifier() == identifier
        {
            return Ok(if &stored == policy {
                PolicyAccount::Complete(account)
            } else {
                PolicyAccount::OtherKeys(account)
            });
        }
    }
    Ok(PolicyAccount::Missing)
}

/// Returns what `wallet` holds for the accepted policy `policy`.
///
/// [`register`] writes nothing if the result is [`PolicyAccount::Complete`].
///
/// - Outputs: the errors are [`RegistrationError::Policy`] if librustzcash refuses the
///   policy, and [`RegistrationError::Wallet`] if the wallet database fails.
/// - Side effects: reads the wallet database.
pub(crate) fn policy_account<W>(
    wallet: &W,
    policy: &Policy,
) -> Result<PolicyAccount, RegistrationError>
where
    W: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    find_policy_account(wallet, &WalletPolicy::try_from(policy)?)
}

/// Registers `policy` in `wallet`: adds its policy account, or adds the keys that its
/// policy account lacks.
///
/// The function reads what the wallet holds and writes only what is missing. A second
/// call with the same policy writes nothing, and a call after a failed call completes the
/// registration.
///
/// - Preconditions: this wallet accepted `policy`. `accept` then checked the keys of this
///   wallet in the policy, and the user confirmed the keys of the other cosigners. The
///   wallet database can check neither.
/// - Inputs: `birthday` is the birthday of a new policy account. The function does not
///   use it for a policy that has a policy account.
/// - Outputs: what the function did, with the policy account. The errors are:
///   - [`RegistrationError::NoAddress`] if there is no key index at which every
///     cosigner has a key;
///   - [`RegistrationError::NetworkMismatch`] if the policy is for a network with another
///     coin type than the wallet;
///   - [`RegistrationError::AddressInOtherAccount`] and
///     [`RegistrationError::AddressConflict`] if the wallet already stores an address of
///     the policy in another place;
///   - [`RegistrationError::OtherKeysInAccount`] if the policy account holds a key that
///     `policy` does not hold;
///   - [`RegistrationError::Policy`] and [`RegistrationError::Wallet`] if librustzcash
///     refuses the policy or the wallet database fails.
/// - Side effects: librustzcash adds the account, or the keys, in one database
///   transaction. After an error, the wallet database is unchanged. A new account has the
///   name of the policy.
pub(crate) fn register<W>(
    wallet: &mut W,
    policy: &Policy,
    birthday: &AccountBirthday,
) -> Result<Registration, RegistrationError>
where
    W: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
{
    let wallet_policy = WalletPolicy::try_from(policy)?;
    match find_policy_account(wallet, &wallet_policy)? {
        PolicyAccount::Complete(account) => Ok(Registration::AlreadyRegistered(account)),
        PolicyAccount::OtherKeys(account) => {
            wallet.extend_account_threshold_policy(account, &wallet_policy)?;
            Ok(Registration::Extended(account))
        }
        PolicyAccount::Missing => {
            let account = wallet.import_account_threshold_policy(
                policy.name().as_str(),
                &wallet_policy,
                birthday,
                Some(POLICY_ACCOUNT_KEY_SOURCE),
            )?;
            Ok(Registration::Imported(account.id()))
        }
    }
}

/// Registers every policy that the wallet in `wallet_dir` accepted and that has no
/// complete policy account yet. `wallet sync` calls this function before it scans.
///
/// The birthday of a new policy account is the birthday of the wallet: the earliest
/// birthday of its accounts. The reasons are:
/// - The wallet looks for the history of an address from the birthday of its account. A
///   wallet can accept a policy after another cosigner received coins at its addresses,
///   for example when the wallet is restored, so the height of the chain tip can be too
///   late.
/// - The server can always give the state of the chain before this height, because the
///   wallet got it from a server when it made its first account.
///
/// librustzcash scans the blocks from the birthday of a new account again for every
/// account, so the next `wallet sync` scans the blocks from the birthday of the wallet
/// again.
///
/// A policy that cannot be registered does not stop the others: the function reports it
/// and goes on (see [`register_each`]). The scan of the accounts of the wallet does not
/// need any policy account, so `wallet sync` also scans after this function fails.
///
/// - Inputs: `wallet` is the wallet database in `wallet_dir`, on `network`. `client` is
///   the server that gives the state of the chain before the birthday.
/// - Outputs: nothing. The errors are those that concern every policy:
///   [`RegistrationError::NoWalletBirthday`], [`RegistrationError::Store`],
///   [`RegistrationError::Wallet`], those of [`open_wallet_connection`], and the errors of
///   the server.
/// - Side effects: reads the tables of devtool. If a policy is not registered, it asks
///   the server for the state of the chain before the birthday, which shows the birthday
///   to the server, registers the policy, and writes one line to the standard error
///   stream. It writes one line to the standard error stream for each policy that it
///   cannot register. If every policy is registered, it makes no request and writes
///   nothing.
pub(crate) async fn ensure_policy_accounts<W>(
    wallet: &mut W,
    network: Network,
    client: &CompactTxStreamerClient<Channel>,
    wallet_dir: Option<&String>,
) -> anyhow::Result<()>
where
    W: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
{
    let accepted = {
        let connection = open_wallet_connection(wallet_dir)?;
        store::accepted_policies(&connection).map_err(RegistrationError::from)?
    };
    let mut unregistered = Vec::new();
    for stored in &accepted {
        match policy_account(wallet, stored.policy()) {
            Ok(PolicyAccount::Complete(_)) => {}
            Ok(PolicyAccount::Missing | PolicyAccount::OtherKeys(_)) => {
                unregistered.push(stored.policy());
            }
            Err(error) => report_failure(stored.policy(), &error),
        }
    }
    if unregistered.is_empty() {
        return Ok(());
    }

    let birthday_height = wallet
        .get_wallet_birthday()
        .map_err(RegistrationError::from)?
        .ok_or(RegistrationError::NoWalletBirthday)?;
    let birthday =
        init::Command::get_wallet_birthday(client.clone(), &network, birthday_height, None).await?;
    for (policy, result) in register_each(wallet, unregistered, &birthday) {
        match result {
            Ok(Registration::Imported(account)) => eprintln!(
                "Registered the threshold wallet {} ({} of {} signatures) as wallet account {}, with birthday height {}. `wallet sync` finds its coins, and `wallet balance` shows them.",
                policy.name(),
                policy.required(),
                policy.cosigners().len(),
                account.expose_uuid(),
                u32::from(birthday.height()),
            ),
            Ok(Registration::Extended(account)) => eprintln!(
                "Added the new keys of the threshold wallet {} to wallet account {}.",
                policy.name(),
                account.expose_uuid(),
            ),
            Ok(Registration::AlreadyRegistered(_)) => {}
            Err(error) => report_failure(policy, &error),
        }
    }
    Ok(())
}

/// Registers each policy of `policies` in `wallet`, as [`register`] does, and goes on after
/// a policy that it cannot register.
///
/// - Inputs: `birthday` is the birthday of each new policy account.
/// - Outputs: each policy of `policies`, in their order, with the result of [`register`]
///   for it.
/// - Side effects: those of [`register`], for each policy.
pub(crate) fn register_each<'p, W>(
    wallet: &mut W,
    policies: impl IntoIterator<Item = &'p Policy>,
    birthday: &AccountBirthday,
) -> Vec<(&'p Policy, Result<Registration, RegistrationError>)>
where
    W: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
{
    policies
        .into_iter()
        .map(|policy| (policy, register(wallet, policy, birthday)))
        .collect()
}

/// Writes one line to the standard error stream about a policy that the wallet cannot
/// register.
fn report_failure(policy: &Policy, error: &RegistrationError) {
    eprintln!(
        "Warning: cannot register the threshold wallet {}: {error}. `wallet sync` goes on without it, so `wallet balance` does not show its coins.",
        policy.name(),
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use secrecy::SecretVec;
    use transparent::bundle::OutPoint;
    use zcash_client_backend::{
        data_api::{chain::ChainState, wallet::ConfirmationsPolicy},
        wallet::WalletTransparentOutput,
    };
    use zcash_client_sqlite::{WalletDb, util::SystemClock, wallet::init::init_wallet_db};
    use zcash_keys::keys::zip273::receiver_output;
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        consensus::{BlockHeight, NetworkUpgrade, Parameters, TEST_NETWORK, TestNetwork},
        value::Zatoshis,
    };

    use super::*;
    use crate::commands::{
        select_account, select_only_account,
        wallet::bonsai::multisig::messages::tests::{vector_policy, vector_policy_with},
    };

    pub(crate) type TestWallet =
        WalletDb<rusqlite::Connection, TestNetwork, SystemClock, UnwrapErr<SysRng>>;

    /// Creates a Testnet wallet in memory that holds one account with a seed.
    ///
    /// - Outputs: the wallet, its account, and the birthday of that account. The chain
    ///   tip of the wallet is the birthday height.
    pub(crate) fn wallet_with_one_account() -> (TestWallet, AccountUuid, AccountBirthday) {
        let mut wallet =
            WalletDb::for_path(":memory:", TEST_NETWORK, SystemClock, UnwrapErr(SysRng)).unwrap();
        init_wallet_db(&mut wallet, None).unwrap();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(birthday_height() - 1, BlockHash([0; 32])),
            None,
        );
        let (account, _) = wallet
            .create_account("", &SecretVec::new(vec![0u8; 32]), &birthday, None)
            .unwrap();
        wallet.update_chain_tip(birthday_height()).unwrap();

        (wallet, account, birthday)
    }

    pub(crate) fn birthday_height() -> BlockHeight {
        TEST_NETWORK
            .activation_height(NetworkUpgrade::Nu5)
            .expect("NU5 is active on Testnet")
    }

    #[test]
    fn a_policy_gets_one_policy_account() {
        let (mut wallet, own_account, birthday) = wallet_with_one_account();
        let policy = vector_policy();
        assert_eq!(
            policy_account(&wallet, &policy).unwrap(),
            PolicyAccount::Missing
        );

        let Registration::Imported(account) = register(&mut wallet, &policy, &birthday).unwrap()
        else {
            panic!("the first call adds the policy account");
        };
        assert_ne!(account, own_account);
        assert_eq!(
            policy_account(&wallet, &policy).unwrap(),
            PolicyAccount::Complete(account)
        );
        assert_eq!(
            wallet.get_account_threshold_policy(account).unwrap(),
            Some(WalletPolicy::try_from(&policy).unwrap())
        );
        let stored = wallet.get_account(account).unwrap().unwrap();
        assert_eq!(stored.name(), Some("Treasury"));
        assert_eq!(stored.birthday_height(), birthday_height());

        // A second call writes nothing, so a retry after a failure is safe.
        assert_eq!(
            register(&mut wallet, &policy, &birthday).unwrap(),
            Registration::AlreadyRegistered(account)
        );
        assert_eq!(wallet.get_account_ids().unwrap().len(), 2);

        // The account of the wallet stays the default account of the commands.
        assert_eq!(select_account(&wallet, None).unwrap().id(), own_account);
    }

    #[test]
    fn a_policy_account_is_not_the_default_when_it_is_the_only_account() {
        let (mut wallet, own_account, birthday) = wallet_with_one_account();
        let Registration::Imported(account) =
            register(&mut wallet, &vector_policy(), &birthday).unwrap()
        else {
            panic!("the first call adds the policy account");
        };
        wallet.delete_account(own_account).unwrap();

        assert!(select_account(&wallet, None).is_err());
        assert_eq!(
            select_account(&wallet, Some(account.expose_uuid()))
                .unwrap()
                .id(),
            account
        );
        // A command that deletes an account still accepts the only account as the default.
        assert_eq!(select_only_account(&wallet, None).unwrap().id(), account);
    }

    #[test]
    fn a_command_that_deletes_an_account_has_no_default_beside_a_policy_account() {
        let (mut wallet, own_account, birthday) = wallet_with_one_account();
        assert_eq!(
            select_only_account(&wallet, None).unwrap().id(),
            own_account
        );

        register(&mut wallet, &vector_policy(), &birthday).unwrap();
        assert_eq!(select_account(&wallet, None).unwrap().id(), own_account);
        assert!(select_only_account(&wallet, None).is_err());
        assert_eq!(
            select_only_account(&wallet, Some(own_account.expose_uuid()))
                .unwrap()
                .id(),
            own_account
        );
    }

    #[test]
    fn a_policy_that_cannot_be_registered_does_not_stop_the_others() {
        let (mut wallet, _, birthday) = wallet_with_one_account();
        let other_network = vector_policy_with(NetworkType::Main, [2, 2, 2]);
        let policy = vector_policy();

        let results = register_each(&mut wallet, [&other_network, &policy], &birthday);
        assert_eq!(results.len(), 2);
        assert!(std::ptr::eq(results[0].0, &other_network));
        assert!(matches!(
            results[0].1,
            Err(RegistrationError::NetworkMismatch { .. })
        ));
        assert!(std::ptr::eq(results[1].0, &policy));
        let Ok(Registration::Imported(account)) = results[1].1 else {
            panic!("the second policy gets its policy account");
        };
        assert_eq!(
            policy_account(&wallet, &policy).unwrap(),
            PolicyAccount::Complete(account)
        );
    }

    #[test]
    fn a_policy_account_gets_the_keys_that_it_lacks() {
        let (mut wallet, _, birthday) = wallet_with_one_account();
        let first_keys = vector_policy_with(NetworkType::Test, [1, 1, 1]);
        let Registration::Imported(account) =
            register(&mut wallet, &first_keys, &birthday).unwrap()
        else {
            panic!("the first call adds the policy account");
        };

        // The same cosigners with one more key each: the same policy account.
        let all_keys = vector_policy();
        assert_eq!(
            policy_account(&wallet, &all_keys).unwrap(),
            PolicyAccount::OtherKeys(account)
        );
        assert_eq!(
            register(&mut wallet, &all_keys, &birthday).unwrap(),
            Registration::Extended(account)
        );
        assert_eq!(
            wallet.get_account_threshold_policy(account).unwrap(),
            Some(WalletPolicy::try_from(&all_keys).unwrap())
        );
        assert_eq!(
            register(&mut wallet, &all_keys, &birthday).unwrap(),
            Registration::AlreadyRegistered(account)
        );

        // A policy that lacks keys of the policy account does not replace them.
        assert!(matches!(
            register(&mut wallet, &first_keys, &birthday),
            Err(RegistrationError::OtherKeysInAccount(refused)) if refused == account
        ));
        assert_eq!(
            wallet.get_account_threshold_policy(account).unwrap(),
            Some(WalletPolicy::try_from(&all_keys).unwrap())
        );
        assert_eq!(wallet.get_account_ids().unwrap().len(), 2);
    }

    #[test]
    fn a_policy_for_another_network_gets_no_account() {
        let (mut wallet, _, birthday) = wallet_with_one_account();
        let policy = vector_policy_with(NetworkType::Main, [2, 2, 2]);
        assert!(matches!(
            register(&mut wallet, &policy, &birthday),
            Err(RegistrationError::NetworkMismatch {
                wallet: NetworkType::Test,
                policy: NetworkType::Main,
            })
        ));
        assert_eq!(wallet.get_account_ids().unwrap().len(), 1);

        // librustzcash represents regtest by Testnet, so a Testnet wallet stores a
        // regtest policy.
        let policy = vector_policy_with(NetworkType::Regtest, [2, 2, 2]);
        assert!(matches!(
            register(&mut wallet, &policy, &birthday),
            Ok(Registration::Imported(_))
        ));
    }

    #[test]
    fn the_errors_of_the_wallet_about_a_policy_have_their_own_cases() {
        // The policy of devtool always has a key of each cosigner at key index 0, so no
        // policy of this module makes the wallet give this error.
        assert!(matches!(
            RegistrationError::from(SqliteClientError::ThresholdPolicyWithoutAddress),
            RegistrationError::NoAddress
        ));
        let index = PqKeyIndex::from_u32(1).unwrap();
        assert!(matches!(
            RegistrationError::from(SqliteClientError::PqReceiverConflict(index)),
            RegistrationError::AddressConflict(found) if found == index
        ));
        assert!(matches!(
            RegistrationError::from(SqliteClientError::PqReceiverMismatch(index)),
            RegistrationError::AddressConflict(found) if found == index
        ));
        assert!(matches!(
            RegistrationError::from(SqliteClientError::AccountUnknown),
            RegistrationError::Wallet(SqliteClientError::AccountUnknown)
        ));
    }

    #[test]
    fn the_wallet_counts_a_coin_of_the_policy_as_not_spendable() {
        let (mut wallet, own_account, birthday) = wallet_with_one_account();
        let policy = vector_policy();
        let Registration::Imported(account) = register(&mut wallet, &policy, &birthday).unwrap()
        else {
            panic!("the first call adds the policy account");
        };

        // A coin at the address at key index 1 of the policy, mined at the chain tip.
        let receiver = WalletPolicy::try_from(&policy)
            .unwrap()
            .receiver(PqKeyIndex::from_u32(1).unwrap())
            .unwrap();
        let value = Zatoshis::const_from_u64(60_000_000);
        let coin = WalletTransparentOutput::from_pq_coin(
            OutPoint::new([7; 32], 0),
            receiver_output(&receiver, value),
            Some(birthday_height()),
            None,
            None,
            None,
        );
        wallet.put_received_transparent_utxo(&coin).unwrap();

        // The snapshot holds the balances of `WalletRead::get_wallet_summary`, which
        // `wallet balance` reads. It needs no scanned block, and this wallet has none.
        let summary = wallet
            .get_wallet_snapshot(ConfirmationsPolicy::MIN)
            .unwrap()
            .unwrap();
        let balance = &summary.account_balances()[&account];
        assert_eq!(balance.pq_balance().value_pending_spendability(), value);
        assert_eq!(balance.pq_balance().spendable_value(), Zatoshis::ZERO);
        assert_eq!(balance.total(), value);
        assert_eq!(
            summary.account_balances()[&own_account].total(),
            Zatoshis::ZERO
        );
    }
}
