use std::fs;
use std::path::Path;

use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rusqlite::Connection;
use uuid::Uuid;

use zcash_keys::keys::UnifiedSpendingKey;
use zcash_pool_migration::engine::{
    CommitError, MigrationPlan, MigrationState, PoolMigrationWrite, UnsignedMigrationTx,
    build_preparation_unsigned, commit_preparation,
};
use zcash_pool_migration::pools::crossing::{
    ExternallySignable, OrchardToIronwood, SaplingToIronwood,
};
use zcash_pool_migration::satisfiability::ReplanThreshold;
use zcash_pool_migration::wallet::WalletMigration;
use zcash_protocol::{
    consensus::Parameters,
    zip315::{self, TargetHeight},
};

use crate::{
    config::WalletConfig,
    data::{Network, get_db_paths},
    wallet_db::open_wallet_connection,
};

use super::{
    account::{Adapter, MigrationAccount, wallet_db},
    crossing::{MigrationTarget, SourcePool, WalletCrossing, command_line},
    lock::MigrationLock,
    plan::plan_for_next_block,
    store::InMemoryStore,
};

/// Options accepted for the `migration commit` command.
#[derive(Debug, Args)]
pub(crate) struct Command {
    #[command(flatten)]
    target: MigrationTarget,

    /// age identity file to decrypt the mnemonic phrase with. Not required with `--external`:
    /// building a migration for an external signer is a viewing-key operation, so no spending
    /// key is derived for it.
    #[arg(short, long, required_unless_present = "external")]
    identity: Option<String>,

    /// Build the migration for an EXTERNAL signer (e.g. Keystone) instead of signing
    /// in-process: leaves every transaction unsigned in the persisted state, and additionally
    /// writes each one to `<wallet-dir>/unsigned-pczts/<id>.pczt` for `pczt to-qr-batch`. Not
    /// available with `--pool sapling`, because no external signer supports Sapling.
    #[arg(long)]
    external: bool,
}

/// Plans the migration that `adapter` reads the notes of, and prints its size.
///
/// - Preconditions: none.
/// - Inputs: `params` is the network of the wallet.
/// - Outputs: the plan, and the target height at which the engine must build it. An error if
///   the wallet is not synced, if [`WalletCrossing::REQUIRED_UPGRADE`] is not active at that
///   height, or if the account has nothing to migrate.
/// - Side effects: prints the size of the plan.
fn plan_run<C, P>(
    params: &P,
    adapter: &Adapter<'_, '_, C, P>,
) -> anyhow::Result<(MigrationPlan, TargetHeight)>
where
    C: WalletCrossing,
    P: Parameters + zip315::Parameters + 'static,
{
    let (plan, target_height) = plan_for_next_block(params, adapter)?;
    println!(
        "Committing migration: {} funding note(s), {} preparation layer(s), {} preparation transaction(s)",
        plan.funding_notes().len(),
        plan.preparation().layer_count(),
        plan.preparation().transaction_count(),
    );
    Ok((plan, target_height))
}

/// Converts a failure of the migration engine to the error that the user sees.
fn commit_error<C: WalletCrossing, E: std::fmt::Display>(error: CommitError<E>) -> anyhow::Error {
    match error {
        CommitError::MigrationInProgress => anyhow!(
            "a {} migration is already in progress; use `{}` or `{}`, not `commit`",
            C::LABEL,
            command_line::<C>("status"),
            command_line::<C>("advance")
        ),
        other => anyhow!("{other}"),
    }
}

/// Plans and builds a migration, and signs each transaction that can be built now.
///
/// - Preconditions: none.
/// - Inputs: `params` is the network of the wallet, `conn` is a connection to its database, and
///   `usk` is the spending key of `account`.
/// - Outputs: the migration, which the caller must store. An error if a migration is already in
///   progress, if [`WalletCrossing::REQUIRED_UPGRADE`] is not active at the height of the next
///   block, if the account has nothing to migrate, or if `usk` is not the key of the account.
/// - Side effects: prints the size of the plan.
pub(super) fn build_signed<C, P>(
    params: P,
    conn: &mut Connection,
    account: &MigrationAccount,
    usk: &UnifiedSpendingKey,
) -> anyhow::Result<MigrationState<C>>
where
    C: WalletCrossing,
    P: Parameters + zip315::Parameters + Copy + 'static,
{
    let sk = C::spending_key(usk)
        .ok_or_else(|| anyhow!("the account has no spending key for the source pool"))?;
    let store = InMemoryStore::from(C::load(conn, account.id)?);
    let wallet = wallet_db(params, conn);
    let mut adapter = WalletMigration::new(&wallet, account.id, account.ufvk.clone(), store);
    let (plan, target_height) = plan_run(&params, &adapter)?;
    commit_preparation(
        &params,
        target_height,
        &mut adapter,
        sk,
        &plan,
        &mut UnwrapErr(SysRng),
        ReplanThreshold::DEFAULT,
    )
    .map_err(commit_error::<C, _>)
}

/// Plans and builds a migration for an external signer. No spending key is involved.
///
/// - Preconditions: none.
/// - Inputs: `params` is the network of the wallet, and `conn` is a connection to its database.
/// - Outputs: the migration, which the caller must store, and the transactions to sign. An
///   error if a migration is already in progress, if [`WalletCrossing::REQUIRED_UPGRADE`] is not
///   active at the height of the next block, or if the account has nothing to migrate.
/// - Side effects: prints the size of the plan.
fn build_unsigned<C, P>(
    params: P,
    conn: &mut Connection,
    account: &MigrationAccount,
) -> anyhow::Result<(MigrationState<C>, Vec<UnsignedMigrationTx>)>
where
    C: WalletCrossing + ExternallySignable,
    P: Parameters + zip315::Parameters + Copy + 'static,
{
    let store = InMemoryStore::from(C::load(conn, account.id)?);
    let wallet = wallet_db(params, conn);
    let mut adapter = WalletMigration::new(&wallet, account.id, account.ufvk.clone(), store);
    let (plan, target_height) = plan_run(&params, &adapter)?;
    build_preparation_unsigned(
        &params,
        target_height,
        &mut adapter,
        &plan,
        &mut UnwrapErr(SysRng),
        ReplanThreshold::DEFAULT,
    )
    .map_err(commit_error::<C, _>)
}

/// Writes each transaction to `<out_dir>/<id>.pczt`.
///
/// - Preconditions: `out_dir` does not exist, and its parent directory does.
/// - Inputs: `unsigned` holds the transactions to sign.
/// - Outputs: none. An error if a file cannot be written.
/// - Side effects: creates `out_dir`, complete or not at all, and prints the paths.
fn write_unsigned(out_dir: &Path, unsigned: Vec<UnsignedMigrationTx>) -> anyhow::Result<()> {
    let staged_out_dir = out_dir.with_file_name(format!(".unsigned-pczts-{}.tmp", Uuid::new_v4()));
    fs::create_dir(&staged_out_dir)?;
    println!("{} unsigned PCZT(s) for external signing:", unsigned.len());
    let write_all = || -> anyhow::Result<()> {
        for tx in unsigned {
            let (id, pczt) = tx.into_parts();
            let path = staged_out_dir.join(format!("{}.pczt", u32::from(id)));
            fs::write(&path, &pczt)?;
        }
        fs::rename(&staged_out_dir, out_dir)?;
        Ok(())
    };
    if let Err(e) = write_all() {
        // Best-effort: don't strand the staged temp dir next to the wallet on failure.
        let _ = fs::remove_dir_all(&staged_out_dir);
        return Err(e);
    }
    for entry in fs::read_dir(out_dir)? {
        println!("  {}", entry?.path().display());
    }
    println!(
        "Batch-QR them with: pczt to-qr-batch --pczt {}/*.pczt",
        out_dir.display()
    );
    Ok(())
}

/// Stores a new migration.
///
/// - Preconditions: `state` is a migration of `account` that is not stored yet.
/// - Inputs: `params` is the network of the wallet, and `conn` is a connection to its database.
/// - Outputs: none. An error if the database cannot be written.
/// - Side effects: writes the migration to the database, and prints its status.
fn persist<C: WalletCrossing>(
    params: Network,
    conn: &mut Connection,
    account: &MigrationAccount,
    state: &MigrationState<C>,
) -> anyhow::Result<()> {
    C::store(params, conn, account.id)?.replace_migration(state)?;
    println!(
        "Migration committed ({}): status={}, {} transaction(s) recorded",
        C::LABEL,
        state.status().as_ref(),
        state.transactions().len()
    );
    Ok(())
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        match (self.target.pool, self.external) {
            (SourcePool::Orchard, false) => self.run_signed::<OrchardToIronwood>(wallet_dir),
            (SourcePool::Orchard, true) => self.run_external::<OrchardToIronwood>(wallet_dir),
            (SourcePool::Sapling, false) => self.run_signed::<SaplingToIronwood>(wallet_dir),
            (SourcePool::Sapling, true) => Err(anyhow!(
                "`--external` is not available with `--pool sapling`: no external signer \
                 supports Sapling"
            )),
        }
    }

    fn run_signed<C: WalletCrossing>(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let mut config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();
        let _lock = MigrationLock::acquire(wallet_dir.as_ref())?;
        let mut conn = open_wallet_connection(wallet_dir.as_ref())?;
        let account = MigrationAccount::select(params, &mut conn, self.target.account_id)?;
        let identity = self
            .identity
            .as_deref()
            .ok_or_else(|| anyhow!("An age identity is required to sign a migration in-process"))?;
        let usk = account.decrypt_spending_key(&mut config, identity)?;

        let state = build_signed::<C, _>(params, &mut conn, &account, &usk)?;
        persist(params, &mut conn, &account, &state)
    }

    fn run_external<C>(self, wallet_dir: Option<String>) -> anyhow::Result<()>
    where
        C: WalletCrossing + ExternallySignable,
    {
        let params = WalletConfig::read(wallet_dir.as_ref())?.network();
        let _lock = MigrationLock::acquire(wallet_dir.as_ref())?;
        let mut conn = open_wallet_connection(wallet_dir.as_ref())?;
        let account = MigrationAccount::select(params, &mut conn, self.target.account_id)?;

        // Fail fast on a leftover output dir BEFORE building anything: the rename in
        // `write_unsigned` can't replace a non-empty directory (so a re-run would die only after
        // all the build work), and a leftover-but-empty dir would let a previous run's stale
        // `<id>.pczt` files mix with this run's in the suggested `*.pczt` glob.
        let (_, db_path) = get_db_paths(wallet_dir.as_ref());
        let out_dir = db_path
            .parent()
            .ok_or_else(|| anyhow!("wallet database path has no parent directory"))?
            .join("unsigned-pczts");
        if out_dir.exists() {
            return Err(anyhow!(
                "{} already exists (from a previous `migration commit --external`?); move \
                 or delete it first so this run's PCZTs can't mix with stale ones",
                out_dir.display()
            ));
        }

        let (state, unsigned) = build_unsigned::<C, _>(params, &mut conn, &account)?;

        // Do not persist a migration that needs external signatures until every PCZT has been
        // written. Otherwise a full disk or interrupted write can leave the wallet permanently
        // reporting an in-progress migration whose signing material does not exist.
        write_unsigned(&out_dir, unsigned)?;
        persist(params, &mut conn, &account, &state)?;

        println!("External signing material is ready; record the PCZT paths above before signing.");
        Ok(())
    }
}
