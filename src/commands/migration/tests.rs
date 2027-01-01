//! Tests that drive a migration through the functions of the `migration` commands, against the
//! `zcash_client_backend` test wallet.

use std::collections::VecDeque;

use clap::Parser;

use zcash_client_backend::data_api::{
    Account as _, InputSource, WalletRead as _,
    chain::ChainState,
    testing::{
        AddressType, InitialChainState, TestBuilder, TestState, ironwood_active_network,
        nu8_network, orchard::OrchardPoolTester, pool::ShieldedPoolTester,
        sapling::SaplingPoolTester,
    },
    wallet::input_selection::LockFilter,
};
use zcash_client_sqlite::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_pool_migration::{
    engine::{MigrationState, MigrationTxState, PoolMigrationWrite as _},
    pools::crossing::{OrchardToIronwood, SaplingToIronwood},
    state::AdvanceStep,
};
use zcash_primitives::{block::BlockHash, transaction::Transaction};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, NetworkUpgrade, Parameters as _, ZIP212_GRACE_PERIOD},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

use crate::{
    config::WalletConfig,
    data::{Network, init_dbs},
};

use super::{
    Command,
    account::{ChainView, MigrationAccount, wallet_db},
    advance::{BroadcastServer, SigningStep, Submission, broadcast, next_step, prove, sign},
    commit::build_signed,
    crossing::{WalletCrossing, command_line},
    lock::{LockError, MigrationLock},
    plan::plan,
};

/// The `migration` command group as a program.
#[derive(Debug, Parser)]
struct TestCli {
    #[command(subcommand)]
    command: Command,
}

type State = TestState<BlockCache, TestDb, LocalNetwork>;

/// The value of the one note of the test wallet: one crossing of the minimum denomination, 0.01
/// ZEC, and enough for the fees.
const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(1_200_000);
/// More blocks than any schedule of a migration with one crossing needs.
const MAX_BLOCKS: usize = 5_000;
/// The blocks that the tests mine when the migration waits.
const BLOCKS_PER_WAIT: usize = 12;

/// A test wallet on `network`, with one scanned note in the pool of `T`.
///
/// The chain of the wallet starts after the grace period of ZIP 212, because the engine cannot
/// build Sapling outputs before that.
fn funded<T: ShieldedPoolTester>(network: LocalNetwork) -> State {
    let mut st = TestBuilder::new()
        .with_network(network)
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_initial_chain_state(|_, network| {
            let canopy = network.activation_height(NetworkUpgrade::Canopy).unwrap();
            InitialChainState {
                chain_state: ChainState::empty(
                    canopy + ZIP212_GRACE_PERIOD - 1,
                    BlockHash([0; 32]),
                ),
                prior_sapling_roots: vec![],
                prior_orchard_roots: vec![],
            }
        })
        .with_account_having_current_birthday()
        .build();
    let fvk = T::test_account_fvk(&st);
    let (h, _, _) = st.generate_next_block(&fvk, AddressType::DefaultExternal, NOTE_VALUE);
    st.scan_cached_blocks(h, 1);
    st
}

fn account(st: &mut State) -> MigrationAccount {
    let params = *st.network();
    MigrationAccount::select(params, st.wallet_mut().conn_mut(), None).unwrap()
}

/// Commits a migration of the test account, as `migration commit` does.
fn commit<C: WalletCrossing>(st: &mut State) -> MigrationState<C> {
    let params = *st.network();
    let account = account(st);
    let usk = st.test_account().unwrap().usk().clone();
    let conn = st.wallet_mut().conn_mut();
    let state = build_signed::<C, _>(params, conn, &account, &usk).unwrap();
    C::store(params, conn, account.id)
        .unwrap()
        .replace_migration(&state)
        .unwrap();
    state
}

/// A server that gives prepared answers.
struct TestServer {
    /// The answers to the requests for the chain tip, in order. The server does not answer a
    /// request for which this queue holds `None` or nothing.
    tips: VecDeque<Option<BlockHeight>>,
    /// The answer to each transaction.
    answer: Submission,
    /// The transactions that the server received.
    received: Vec<Transaction>,
}

impl TestServer {
    fn new(tips: impl IntoIterator<Item = Option<BlockHeight>>, answer: Submission) -> Self {
        Self {
            tips: tips.into_iter().collect(),
            answer,
            received: vec![],
        }
    }
}

impl BroadcastServer for TestServer {
    async fn tip(&mut self) -> anyhow::Result<BlockHeight> {
        self.tips
            .pop_front()
            .flatten()
            .ok_or_else(|| anyhow::anyhow!("the server does not answer"))
    }

    async fn submit(&mut self, tx: &Transaction) -> anyhow::Result<Submission> {
        self.received.push(tx.clone());
        Ok(self.answer.clone())
    }
}

fn scan_empty_blocks(st: &mut State, count: usize) {
    let heights = (0..count)
        .map(|_| st.generate_empty_block().0)
        .collect::<Vec<BlockHeight>>();
    st.scan_cached_blocks(heights[0], count);
}

fn ironwood_values(st: &State) -> Vec<u64> {
    let wallet = st.wallet().db();
    let target = (wallet.chain_height().unwrap().unwrap() + 1).into();
    wallet
        .select_unspent_notes(
            st.test_account().unwrap().id(),
            &[ShieldedPool::Ironwood],
            target,
            &[],
            LockFilter::Unfiltered,
        )
        .unwrap()
        .ironwood()
        .iter()
        .map(|note| note.note().value().inner())
        .collect()
}

/// Runs the steps of `migration advance` until the migration is complete, and mines each
/// transaction that a step broadcasts. Returns the number of transactions that a step built.
///
/// The server rejects the first transaction that it receives, and then does not answer a request
/// for its chain tip. The function checks that the engine does not offer the transaction again
/// until the wallet is scanned to the tip that the server reported before the rejection.
async fn drive_to_completion<C: WalletCrossing>(st: &mut State) -> usize {
    let params = *st.network();
    let account = account(st);
    let usk = st.test_account().unwrap().usk().clone();
    let mut built = 0;
    let mut blocks = 0;
    let mut rejected = false;
    while blocks < MAX_BLOCKS {
        let conn = st.wallet_mut().conn_mut();
        let chain = ChainView::read(&wallet_db(params, conn)).unwrap();
        let (advance, mut state) = next_step::<C, _>(params, conn, &account, chain)
            .unwrap()
            .expect("a migration is in progress");
        match advance.step() {
            AdvanceStep::Prove { transactions } => {
                let scanned = chain.scanned;
                prove(params, conn, &account, scanned, &mut state, transactions).unwrap();
            }
            AdvanceStep::Build { ids } => {
                for id in ids {
                    let step = SigningStep::Build;
                    sign(params, conn, &account, &usk, &mut state, *id, step).unwrap();
                    assert_eq!(
                        state.transaction(*id).unwrap().state(),
                        MigrationTxState::Signed
                    );
                    built += 1;
                }
            }
            AdvanceStep::Broadcast { id } if !rejected => {
                let answer = Submission::Rejected {
                    code: -25,
                    reason: "a test rejection".to_owned(),
                };
                let mut server = TestServer::new([Some(chain.scanned + 1), None], answer);
                let error = broadcast(&mut server, params, conn, &account, &mut state, *id)
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains("a test rejection"), "{error}");

                let (advance, _) = next_step::<C, _>(params, conn, &account, chain)
                    .unwrap()
                    .expect("a migration is in progress");
                assert!(matches!(advance.step(), AdvanceStep::Reevaluate));
                rejected = true;
                scan_empty_blocks(st, 1);
                blocks += 1;
            }
            AdvanceStep::Broadcast { id } => {
                let mut server = TestServer::new([Some(chain.scanned)], Submission::Accepted);
                broadcast(&mut server, params, conn, &account, &mut state, *id)
                    .await
                    .unwrap();
                let (h, _) = st.generate_next_block_from_tx(1, &server.received[0]);
                st.scan_cached_blocks(h, 1);
                blocks += 1;
            }
            AdvanceStep::Waiting => {
                scan_empty_blocks(st, BLOCKS_PER_WAIT);
                blocks += BLOCKS_PER_WAIT;
            }
            AdvanceStep::Complete => return built,
            step => panic!("unexpected step {step:?}"),
        }
    }
    panic!("the migration is not complete after {blocks} blocks");
}

#[tokio::test]
async fn a_sapling_migration_runs_to_completion() {
    let mut st = funded::<SaplingPoolTester>(nu8_network());
    let committed = commit::<SaplingToIronwood>(&mut st);
    let planned = committed
        .transactions()
        .iter()
        .filter(|tx| tx.state() == MigrationTxState::Planned)
        .count();
    assert!(planned > 0, "the transfer spends a note that is not mined");

    assert_eq!(
        drive_to_completion::<SaplingToIronwood>(&mut st).await,
        planned
    );

    let crossed = committed.crossing_values().iter().map(|v| v.into_u64());
    assert_eq!(ironwood_values(&st), crossed.collect::<Vec<_>>());
}

#[tokio::test]
async fn an_orchard_migration_runs_to_completion() {
    let mut st = funded::<OrchardPoolTester>(ironwood_active_network());
    let committed = commit::<OrchardToIronwood>(&mut st);
    assert!(
        committed
            .transactions()
            .iter()
            .all(|tx| tx.state() == MigrationTxState::Signed)
    );

    assert_eq!(drive_to_completion::<OrchardToIronwood>(&mut st).await, 0);

    let crossed = committed.crossing_values().iter().map(|v| v.into_u64());
    assert_eq!(ironwood_values(&st), crossed.collect::<Vec<_>>());
}

#[test]
fn a_sapling_migration_needs_nu8() {
    let mut st = funded::<SaplingPoolTester>(ironwood_active_network());
    let params = *st.network();
    let account = account(&mut st);
    let usk = st.test_account().unwrap().usk().clone();
    let conn = st.wallet_mut().conn_mut();

    let error = plan::<SaplingToIronwood, _>(params, conn, &account).unwrap_err();
    assert!(
        error.to_string().contains("not possible before Nu8"),
        "{error}"
    );
    let error = build_signed::<SaplingToIronwood, _>(params, conn, &account, &usk).unwrap_err();
    assert!(
        error.to_string().contains("not possible before Nu8"),
        "{error}"
    );
}

#[tokio::test]
async fn a_command_that_changes_a_migration_needs_the_lock() {
    let directory = tempfile::tempdir().unwrap();
    let wallet_dir = directory.path().to_str().unwrap().to_owned();
    WalletConfig::init_without_mnemonic(Some(&wallet_dir), 3_000_000.into(), Network::Test)
        .unwrap();
    init_dbs(Network::Test, Some(&wallet_dir)).unwrap();

    let run = async |line: &str| {
        let dir = Some(wallet_dir.clone());
        let result = match TestCli::try_parse_from(line.split(' ')).unwrap().command {
            Command::Plan(command) => command.run(dir),
            Command::Commit(command) => command.run(dir),
            Command::Status(command) => command.run(dir),
            Command::Advance(command) => command.run(dir).await,
            Command::Cancel(command) => command.run(dir),
        };
        // Each command fails, because the wallet has no account.
        let error = result.unwrap_err();
        matches!(error.downcast_ref(), Some(LockError::Held))
    };
    let writers = [
        "migration commit --identity none",
        "migration commit --external",
        "migration commit --pool sapling --identity none",
        "migration advance",
        "migration cancel",
    ];

    let lock = MigrationLock::acquire(Some(&wallet_dir)).unwrap();
    for line in writers {
        assert!(run(line).await, "{line}");
    }
    for line in ["migration plan", "migration status"] {
        assert!(!run(line).await, "{line}");
    }
    drop(lock);
    for line in writers {
        assert!(!run(line).await, "{line}");
    }
}

/// The command line in a message selects the migration that the message is about.
#[test]
fn a_command_line_selects_its_crossing() {
    fn check<C: WalletCrossing>() {
        for subcommand in ["status", "advance", "cancel"] {
            let line = command_line::<C>(subcommand);
            let target = match TestCli::try_parse_from(line.split(' ')).unwrap().command {
                Command::Status(command) => command.target,
                Command::Advance(command) => command.target,
                Command::Cancel(command) => command.target,
                command => panic!("unexpected command {command:?}"),
            };
            assert_eq!(target.pool, C::POOL);
        }
    }
    check::<OrchardToIronwood>();
    check::<SaplingToIronwood>();
}

/// Each source pool has its own store, so a migration of one pool neither hides nor blocks a
/// migration of the other.
#[test]
fn a_migration_belongs_to_its_source_pool() {
    let mut st = funded::<SaplingPoolTester>(nu8_network());
    let params = *st.network();
    let account = account(&mut st);

    let conn = st.wallet_mut().conn_mut();
    assert!(plan::<SaplingToIronwood, _>(params, conn, &account).is_ok());
    assert!(plan::<OrchardToIronwood, _>(params, conn, &account).is_err());

    commit::<SaplingToIronwood>(&mut st);
    let usk = st.test_account().unwrap().usk().clone();
    let conn = st.wallet_mut().conn_mut();
    assert!(OrchardToIronwood::load(conn, account.id).unwrap().is_none());
    let error = build_signed::<SaplingToIronwood, _>(params, conn, &account, &usk).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("`migration advance --pool sapling`"),
        "{error}"
    );

    SaplingToIronwood::cancel(conn, account.id).unwrap();
    assert!(SaplingToIronwood::load(conn, account.id).unwrap().is_none());
    assert!(build_signed::<SaplingToIronwood, _>(params, conn, &account, &usk).is_ok());
}
