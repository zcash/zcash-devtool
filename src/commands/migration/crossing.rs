//! The pool crossings that the `migration` commands support.
//!
//! Implement [`WalletCrossing`] to let the commands migrate from another source pool. The
//! commands are generic over it, and [`SourcePool`] is how the user selects one.

use std::fmt;

use clap::{Args, ValueEnum};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rusqlite::Connection;
use uuid::Uuid;

use zcash_client_sqlite::{
    AccountUuid, WalletDb,
    pool_migration::{CancelOutcome, orchard_ironwood, sapling_ironwood},
    util::SystemClock,
};
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_pool_migration::{
    engine::{
        MigrationProver, MigrationState, MigrationTransferId, MigrationTxKind, PoolMigrationRead,
        PoolMigrationWrite, ProveOutcome, prove_preparation, prove_transfer,
    },
    pools::crossing::{OrchardToIronwood, Preparable, SaplingToIronwood, SourceSpendingKey},
    state::ProveTarget,
    wallet::{WalletMigrationProver, prover::SaplingProver, source::WalletSource},
};
use zcash_primitives::transaction::Transaction;
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    zip315,
};

/// A failure of the migration store. Every crossing has the same error type.
pub(crate) use zcash_client_sqlite::pool_migration::orchard_ironwood::Error as StoreError;

/// The wallet database that the commands give to the migration engine.
pub(crate) type MigrationWalletDb<'c, P> =
    WalletDb<&'c mut Connection, P, SystemClock, UnwrapErr<SysRng>>;

/// The pool that a migration moves funds out of. Every migration moves them into Ironwood.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum SourcePool {
    /// Migrate Orchard notes. `migration commit` signs every transaction.
    #[default]
    Orchard,
    /// Migrate Sapling notes. Available from NU8 activation. `migration commit` signs only the transactions that spend notes
    /// already in the wallet. The other transactions spend notes that the migration creates, so
    /// `migration advance` needs the `--identity` option to sign them once those notes are mined.
    Sapling,
}

impl fmt::Display for SourcePool {
    /// Writes the value of the `--pool` option that selects this pool.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SourcePool::Orchard => "orchard",
            SourcePool::Sapling => "sapling",
        })
    }
}

/// Returns the command line that runs a `migration` subcommand for the crossing `C`.
///
/// Use this function for each command that a message tells the user to run. Without the `--pool`
/// option, a command acts on the Orchard migration of the account.
///
/// - Preconditions: none.
/// - Inputs: `subcommand` is the name of the subcommand.
/// - Outputs: the command line, without the name of the program.
/// - Side effects: none.
pub(crate) fn command_line<C: WalletCrossing>(subcommand: &str) -> String {
    format!("migration {subcommand} --pool {}", C::POOL)
}

/// The migration that a command acts on.
#[derive(Debug, Args)]
pub(crate) struct MigrationTarget {
    /// The UUID of the account to migrate. Required if the wallet has more than one account
    pub(crate) account_id: Option<Uuid>,

    /// The pool to migrate funds out of, into Ironwood
    #[arg(long, value_enum, default_value_t)]
    pub(crate) pool: SourcePool,
}

/// A crossing that the `migration` commands can plan, commit, prove and broadcast.
pub(crate) trait WalletCrossing: Preparable<Source: WalletSource> {
    /// The name of the crossing in the output of the commands.
    const LABEL: &'static str;

    /// The value of the `--pool` option that selects the crossing.
    const POOL: SourcePool;

    /// The network upgrade from whose activation height on the transactions of the crossing are
    /// valid.
    const REQUIRED_UPGRADE: NetworkUpgrade;

    /// The parameters with which [`Self::prove`] creates the proofs of the source pool.
    type ProvingParameters;

    /// Loads the proving parameters. This function can take seconds, so call it once for all the
    /// transactions of a proving step.
    ///
    /// - Preconditions: none.
    /// - Inputs: none.
    /// - Outputs: the parameters.
    /// - Side effects: none.
    fn proving_parameters() -> Self::ProvingParameters;

    /// Opens the store of the migrations of `account`.
    ///
    /// - Preconditions: no `WalletDb` borrows the connection.
    /// - Inputs: `params` is the network of the wallet, `conn` is a connection to its database,
    ///   and `account` is the account.
    /// - Outputs: the store, or an error if the wallet does not hold the account.
    /// - Side effects: none.
    fn store<P: Parameters>(
        params: P,
        conn: &mut Connection,
        account: AccountUuid,
    ) -> Result<impl PoolMigrationWrite<Crossing = Self, Error = StoreError>, StoreError>;

    /// Reads the migration of `account` that is in progress.
    ///
    /// - Preconditions: none.
    /// - Inputs: `conn` is a connection to the wallet database, and `account` is the account.
    /// - Outputs: the migration, or `None` if none is in progress. An error if the wallet does
    ///   not hold the account, or if the stored migration cannot be read.
    /// - Side effects: none.
    fn load(
        conn: &Connection,
        account: AccountUuid,
    ) -> Result<Option<MigrationState<Self>>, StoreError>;

    /// Cancels the migration of `account` that is in progress.
    ///
    /// - Preconditions: none.
    /// - Inputs: `conn` is a connection to the wallet database, and `account` is the account.
    /// - Outputs: what became of each transaction. An error if the wallet does not hold the
    ///   account, or if the database cannot be written.
    /// - Side effects: releases the notes of each transaction that was never broadcast, and
    ///   records the migration as cancelled.
    fn cancel(conn: &mut Connection, account: AccountUuid) -> Result<CancelOutcome, StoreError>;

    /// Selects the key of `usk` that authorizes spends in the source pool.
    ///
    /// - Preconditions: none.
    /// - Inputs: `usk` is the spending key of the account.
    /// - Outputs: the key, or `None` if `usk` has no key for the source pool.
    /// - Side effects: none.
    fn spending_key(usk: &UnifiedSpendingKey) -> Option<&SourceSpendingKey<Self>>;

    /// Proves one signed transaction of a migration.
    ///
    /// - Preconditions: `target` is a transaction of an [`AdvanceStep::Prove`] step for `state`.
    /// - Inputs:
    ///   - `proving_parameters` come from [`Self::proving_parameters`];
    ///   - `params` is the network of the wallet, and `wallet` is its database;
    ///   - `account` is the account, and `ufvk` is its viewing key;
    ///   - `scanned` is the height to which the wallet is fully scanned.
    /// - Outputs: the outcome. The caller must store it. An error if the account has no viewing
    ///   key for the source pool, or if the proof cannot be created.
    /// - Side effects: locks the notes that the transaction spends. Can change `state`.
    ///
    /// [`AdvanceStep::Prove`]: zcash_pool_migration::state::AdvanceStep::Prove
    #[allow(clippy::too_many_arguments)]
    fn prove<P>(
        proving_parameters: &Self::ProvingParameters,
        params: &P,
        wallet: &mut MigrationWalletDb<'_, P>,
        account: AccountUuid,
        ufvk: &UnifiedFullViewingKey,
        state: &mut MigrationState<Self>,
        target: &ProveTarget,
        scanned: BlockHeight,
    ) -> anyhow::Result<ProveOutcome>
    where
        P: Parameters + zip315::Parameters + 'static;

    /// Extracts a proved transaction so that the caller can broadcast it.
    ///
    /// - Preconditions: the transaction `id` of `state` is proved, and no `WalletDb` borrows the
    ///   connection.
    /// - Inputs: `params` is the network of the wallet, `conn` is a connection to its database,
    ///   and `account` is the account.
    /// - Outputs: the transaction. An error if its proofs or signatures are not valid, or if the
    ///   database cannot be written.
    /// - Side effects: records the transaction in the wallet as sent, so the wallet treats the
    ///   notes that it spends as spent.
    fn take_for_broadcast<P: Parameters>(
        params: P,
        conn: &mut Connection,
        account: AccountUuid,
        state: &MigrationState<Self>,
        id: MigrationTransferId,
    ) -> Result<Transaction, StoreError>;
}

/// Proves one signed transaction of a migration with a given prover.
///
/// - Preconditions: `target` is a transaction of an [`AdvanceStep::Prove`] step for `state`.
/// - Inputs: `params` is the network of the wallet, and `scanned` is the height to which the
///   wallet is fully scanned.
/// - Outputs: the outcome, which the caller must store. An error if the proof cannot be created.
/// - Side effects: locks the notes that the transaction spends. Can change `state`.
///
/// [`AdvanceStep::Prove`]: zcash_pool_migration::state::AdvanceStep::Prove
fn prove_with<P, M>(
    params: &P,
    mut prover: M,
    state: &mut MigrationState<M::Crossing>,
    target: &ProveTarget,
    scanned: BlockHeight,
) -> anyhow::Result<ProveOutcome>
where
    P: Parameters,
    M: MigrationProver<Error: std::fmt::Display>,
{
    let id = target.id();
    match target.kind() {
        MigrationTxKind::Transfer { .. } => prove_transfer(
            params,
            &mut prover,
            state,
            id,
            scanned,
            &mut UnwrapErr(SysRng),
        ),
        // A preparation has no anchor boundary of its own. The wallet has scanned the blocks
        // that mined its inputs, so the scanned height is always a valid anchor.
        MigrationTxKind::Preparation { .. } => prove_preparation(&mut prover, state, id, scanned),
    }
    .map_err(|e| anyhow::anyhow!("proving transaction {} failed: {e}", u32::from(id)))
}

impl WalletCrossing for OrchardToIronwood {
    const LABEL: &'static str = "Orchard -> Ironwood";

    const POOL: SourcePool = SourcePool::Orchard;

    /// NU6.3 activates the Ironwood pool.
    const REQUIRED_UPGRADE: NetworkUpgrade = NetworkUpgrade::Nu6_3;

    /// `zcash_primitives` caches the Orchard proving key.
    type ProvingParameters = ();

    fn proving_parameters() -> Self::ProvingParameters {}

    fn store<P: Parameters>(
        params: P,
        conn: &mut Connection,
        account: AccountUuid,
    ) -> Result<impl PoolMigrationWrite<Crossing = Self, Error = StoreError>, StoreError> {
        orchard_ironwood::PoolMigrations::for_account(params, SystemClock, conn, account)
    }

    fn load(
        conn: &Connection,
        account: AccountUuid,
    ) -> Result<Option<MigrationState<Self>>, StoreError> {
        orchard_ironwood::PoolMigrations::for_account((), (), conn, account)?.get_migration()
    }

    fn cancel(conn: &mut Connection, account: AccountUuid) -> Result<CancelOutcome, StoreError> {
        orchard_ironwood::PoolMigrations::for_account((), (), conn, account)?.cancel_migration()
    }

    fn spending_key(usk: &UnifiedSpendingKey) -> Option<&SourceSpendingKey<Self>> {
        usk.orchard()
    }

    fn prove<P>(
        (): &Self::ProvingParameters,
        params: &P,
        wallet: &mut MigrationWalletDb<'_, P>,
        account: AccountUuid,
        ufvk: &UnifiedFullViewingKey,
        state: &mut MigrationState<Self>,
        target: &ProveTarget,
        scanned: BlockHeight,
    ) -> anyhow::Result<ProveOutcome>
    where
        P: Parameters + zip315::Parameters + 'static,
    {
        let fvk = ufvk
            .orchard()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("account has no Orchard viewing key"))?;
        let prover = WalletMigrationProver::new(wallet, UnwrapErr(SysRng), account, fvk);
        prove_with(params, prover, state, target, scanned)
    }

    fn take_for_broadcast<P: Parameters>(
        params: P,
        conn: &mut Connection,
        account: AccountUuid,
        state: &MigrationState<Self>,
        id: MigrationTransferId,
    ) -> Result<Transaction, StoreError> {
        orchard_ironwood::PoolMigrations::for_account(params, SystemClock, conn, account)?
            .take_transaction_for_broadcast(UnwrapErr(SysRng), state, id)
    }
}

impl WalletCrossing for SaplingToIronwood {
    const LABEL: &'static str = "Sapling -> Ironwood";

    const POOL: SourcePool = SourcePool::Sapling;

    /// The migration engine spends Sapling notes only in version 7 transactions, which NU8
    /// introduces.
    const REQUIRED_UPGRADE: NetworkUpgrade = NetworkUpgrade::Nu8;

    type ProvingParameters = LocalTxProver;

    fn proving_parameters() -> Self::ProvingParameters {
        LocalTxProver::bundled()
    }

    fn store<P: Parameters>(
        params: P,
        conn: &mut Connection,
        account: AccountUuid,
    ) -> Result<impl PoolMigrationWrite<Crossing = Self, Error = StoreError>, StoreError> {
        sapling_ironwood::PoolMigrations::for_account(params, SystemClock, conn, account)
    }

    fn load(
        conn: &Connection,
        account: AccountUuid,
    ) -> Result<Option<MigrationState<Self>>, StoreError> {
        sapling_ironwood::PoolMigrations::for_account((), (), conn, account)?.get_migration()
    }

    fn cancel(conn: &mut Connection, account: AccountUuid) -> Result<CancelOutcome, StoreError> {
        sapling_ironwood::PoolMigrations::for_account((), (), conn, account)?.cancel_migration()
    }

    fn spending_key(usk: &UnifiedSpendingKey) -> Option<&SourceSpendingKey<Self>> {
        usk.sapling()
    }

    fn prove<P>(
        proving_parameters: &Self::ProvingParameters,
        params: &P,
        wallet: &mut MigrationWalletDb<'_, P>,
        account: AccountUuid,
        ufvk: &UnifiedFullViewingKey,
        state: &mut MigrationState<Self>,
        target: &ProveTarget,
        scanned: BlockHeight,
    ) -> anyhow::Result<ProveOutcome>
    where
        P: Parameters + zip315::Parameters + 'static,
    {
        let key = ufvk
            .sapling()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("account has no Sapling viewing key"))?;
        let source = SaplingProver::new(proving_parameters, proving_parameters);
        let prover =
            WalletMigrationProver::new_sapling(wallet, UnwrapErr(SysRng), account, key, source);
        prove_with(params, prover, state, target, scanned)
    }

    fn take_for_broadcast<P: Parameters>(
        params: P,
        conn: &mut Connection,
        account: AccountUuid,
        state: &MigrationState<Self>,
        id: MigrationTransferId,
    ) -> Result<Transaction, StoreError> {
        let (spend_vk, output_vk) = LocalTxProver::bundled().verifying_keys();
        sapling_ironwood::PoolMigrations::for_account(params, SystemClock, conn, account)?
            .take_transaction_for_broadcast(UnwrapErr(SysRng), &spend_vk, &output_vk, state, id)
    }
}
