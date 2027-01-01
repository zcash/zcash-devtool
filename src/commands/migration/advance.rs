use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rusqlite::Connection;

use tonic::transport::Channel;

use zcash_client_backend::proto::service::{
    self, compact_tx_streamer_client::CompactTxStreamerClient,
};
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_pool_migration::{
    engine::{
        BuildOutcome, MigrationState, MigrationTransferId, PoolMigrationRead, PoolMigrationWrite,
        ProveOutcome, build_planned_transaction, rebuild_expired_transfer,
    },
    pools::crossing::{OrchardToIronwood, SaplingToIronwood},
    satisfiability::{Advance, AdvanceConfig, ReorgSettleDepth, advance_migration},
    state::{AdvanceStep, ProveTarget, StepKind},
    wallet::WalletMigration,
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, Parameters},
    zip315,
    zip318::BlockSpacing,
};

use crate::{
    config::WalletConfig, error, remote::ConnectionArgs, wallet_db::open_wallet_connection,
};

use super::{
    account::{Adapter, ChainView, MigrationAccount, wallet_db},
    crossing::{MigrationTarget, SourcePool, WalletCrossing, command_line},
    lock::MigrationLock,
    store::InMemoryStore,
};

/// How far the chain must advance past a divergence before this command treats a displacement as
/// permanent. Caller policy that `zcash_pool_migration` deliberately ships no default for: the
/// right value tracks the chain's block spacing, and ten blocks is the same settle margin the
/// crate's own anchor-depth gate (`PROVABLE_ANCHOR_DEPTH`) uses at the 75-second block target.
const REORG_SETTLE_DEPTH: ReorgSettleDepth = ReorgSettleDepth::new(10);

/// Options accepted for the `migration advance` command.
#[derive(Debug, Args)]
pub(crate) struct Command {
    #[command(flatten)]
    pub(super) target: MigrationTarget,

    /// age identity file to decrypt the mnemonic phrase with. Required only when the next step
    /// signs a transaction: to build a transaction of a Sapling migration, or to rebuild an
    /// expired transfer
    #[arg(short, long)]
    identity: Option<String>,

    #[command(flatten)]
    connection: ConnectionArgs,
}

/// Finds the next step of the migration of `account`.
///
/// - Preconditions: none.
/// - Inputs: `params` is the network of the wallet, `conn` is a connection to its database, and
///   `chain` holds the heights that the wallet knows.
/// - Outputs: the step and the migration, or `None` if no migration is in progress.
/// - Side effects: stores what the check of the step found, for example that a transaction was
///   mined, or that its inputs were spent elsewhere.
pub(super) fn next_step<C, P>(
    params: P,
    conn: &mut Connection,
    account: &MigrationAccount,
    chain: ChainView,
) -> anyhow::Result<Option<(Advance, MigrationState<C>)>>
where
    C: WalletCrossing,
    P: Parameters + Copy,
{
    let config = AdvanceConfig::new(REORG_SETTLE_DEPTH, BlockSpacing::for_network(&params));
    let mut store = C::store(params, conn, account.id)?;
    let Some(mut state) = store.get_migration()? else {
        return Ok(None);
    };
    let advance = advance_migration(
        &mut store,
        &mut state,
        chain.targets(),
        &config,
        &mut UnwrapErr(SysRng),
    )?;
    Ok(Some((advance, state)))
}

/// Proves each transaction of an [`AdvanceStep::Prove`] step.
///
/// - Preconditions: [`next_step`] returned the step and `state`.
/// - Inputs: `params` is the network of the wallet, `conn` is a connection to its database,
///   `scanned` is the height to which it is fully scanned, and `targets` is the step.
/// - Outputs: none. An error if a proof cannot be created or stored. The proofs that this
///   function created before the error stay stored.
/// - Side effects: stores each outcome, and prints it. Locks the notes that the proved
///   transactions spend.
pub(super) fn prove<C, P>(
    params: P,
    conn: &mut Connection,
    account: &MigrationAccount,
    scanned: BlockHeight,
    state: &mut MigrationState<C>,
    targets: &[ProveTarget],
) -> anyhow::Result<()>
where
    C: WalletCrossing,
    P: Parameters + zip315::Parameters + Copy + 'static,
{
    let proving_parameters = C::proving_parameters();
    for target in targets {
        let id = u32::from(target.id());
        // The wallet and the store both borrow the connection, so neither outlives its use.
        let outcome = C::prove(
            &proving_parameters,
            &params,
            &mut wallet_db(params, conn),
            account.id,
            &account.ufvk,
            state,
            target,
            scanned,
        )?;
        let mut store = C::store(params, conn, account.id)?;
        match outcome {
            ProveOutcome::Proved(proven) => {
                store.store_proved_transaction(state, proven)?;
                println!("Proved transaction {id}.");
            }
            ProveOutcome::NotYetProvable => {
                // Nothing was concluded, but a proving-time anchor re-draw may have been
                // recorded on the way; persisting it costs one write and saves re-deriving it.
                store.replace_migration(state)?;
                println!(
                    "Transaction {id} is not provable yet: an input it spends is not among the \
                     account's unspent notes, and the wallet has not scanned past every \
                     dependency's mined height. Sync further and re-run."
                );
            }
            ProveOutcome::MarkedUnsatisfiable { replan_required } => {
                store.replace_migration(state)?;
                report_unsatisfiable::<C>(id, replan_required);
            }
        }
    }
    Ok(())
}

/// Prints that the transaction `id` can never be mined.
fn report_unsatisfiable<C: WalletCrossing>(id: u32, replan_required: bool) {
    println!(
        "Transaction {id} can never mine: an input it spends was seen spent elsewhere. It is \
         marked unsatisfiable, along with everything stranded behind it."
    );
    if replan_required {
        println!(
            "Enough planned value is now unsatisfiable that the migration must be re-planned; \
             the next `{}` will say so.",
            command_line::<C>("advance")
        );
    }
}

/// The steps that sign a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SigningStep {
    /// Build a transaction for the first time, now that the notes that it spends are mined.
    Build,
    /// Replace a transfer that expired before it was mined.
    Rebuild,
}

/// Builds and signs the transaction `id` of a migration.
///
/// - Preconditions: [`next_step`] returned `state`, with a step that names `id` and that `step`
///   describes.
/// - Inputs: `params` is the network of the wallet, `conn` is a connection to its database, and
///   `usk` is the spending key of `account`.
/// - Outputs: none. An error if the transaction cannot be built, or if `usk` is not the key of
///   the account.
/// - Side effects: stores the outcome, and prints it.
pub(super) fn sign<C, P>(
    params: P,
    conn: &mut Connection,
    account: &MigrationAccount,
    usk: &UnifiedSpendingKey,
    state: &mut MigrationState<C>,
    id: MigrationTransferId,
    step: SigningStep,
) -> anyhow::Result<()>
where
    C: WalletCrossing,
    P: Parameters + zip315::Parameters + Copy + 'static,
{
    let sk = C::spending_key(usk)
        .ok_or_else(|| anyhow!("the account has no spending key for the source pool"))?;
    let outcome = {
        let wallet = wallet_db(params, conn);
        let store = InMemoryStore::from(None);
        let adapter: Adapter<'_, '_, C, P> =
            WalletMigration::new(&wallet, account.id, account.ufvk.clone(), store);
        let mut rng = UnwrapErr(SysRng);
        match step {
            SigningStep::Build => {
                build_planned_transaction(&params, &adapter, sk, state, id, &mut rng)
                    .map_err(|e| anyhow!("building transaction {} failed: {e}", u32::from(id)))
            }
            SigningStep::Rebuild => {
                rebuild_expired_transfer(&params, &adapter, sk, state, id, &mut rng)
                    .map_err(|e| anyhow!("rebuilding transfer {} failed: {e}", u32::from(id)))
            }
        }?
    };
    C::store(params, conn, account.id)?.replace_migration(state)?;

    let id = u32::from(id);
    match (outcome, step) {
        (BuildOutcome::Built(()), SigningStep::Build) => {
            println!("Built and signed transaction {id}.");
        }
        (BuildOutcome::Built(()), SigningStep::Rebuild) => {
            println!("Rebuilt and signed transfer {id}, with a new schedule and expiry height.");
        }
        (BuildOutcome::NotYetBuildable, _) => println!(
            "Transaction {id} cannot be built yet: the wallet has not scanned the notes that it \
             spends, or a pending transaction spends one of them. Sync further and re-run."
        ),
        (BuildOutcome::MarkedUnsatisfiable { replan_required }, _) => {
            report_unsatisfiable::<C>(id, replan_required);
        }
    }
    Ok(())
}

/// The answer of a server to a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Submission {
    Accepted,
    Rejected { code: i32, reason: String },
}

/// A server that can broadcast the transactions of a migration.
pub(super) trait BroadcastServer {
    /// Asks the server for the height of its chain tip.
    ///
    /// - Preconditions: none.
    /// - Inputs: none.
    /// - Outputs: the height. An error if the server does not answer.
    /// - Side effects: one request to the server.
    async fn tip(&mut self) -> anyhow::Result<BlockHeight>;

    /// Sends a transaction to the server.
    ///
    /// - Preconditions: none.
    /// - Inputs: `tx` is the transaction.
    /// - Outputs: the answer of the server. An error if the server does not answer, in which case
    ///   it is not known whether the server accepted the transaction.
    /// - Side effects: one request to the server.
    async fn submit(&mut self, tx: &Transaction) -> anyhow::Result<Submission>;
}

impl BroadcastServer for CompactTxStreamerClient<Channel> {
    async fn tip(&mut self) -> anyhow::Result<BlockHeight> {
        let tip = self
            .get_latest_block(service::ChainSpec::default())
            .await?
            .into_inner();
        Ok(BlockHeight::from_u32(u32::try_from(tip.height)?))
    }

    async fn submit(&mut self, tx: &Transaction) -> anyhow::Result<Submission> {
        let mut raw_tx = service::RawTransaction::default();
        tx.write(&mut raw_tx.data)?;
        let response = self.send_transaction(raw_tx).await?.into_inner();
        Ok(match response.error_code {
            0 => Submission::Accepted,
            code => Submission::Rejected {
                code,
                reason: response.error_message,
            },
        })
    }
}

/// Broadcasts the proved transaction `id`, and stores the outcome.
///
/// - Preconditions: [`next_step`] returned `state` with a step to broadcast `id`. The caller holds
///   the [`MigrationLock`] of the wallet since before that call.
/// - Inputs: `server` is the server, `params` is the network of the wallet, and `conn` is a
///   connection to its database.
/// - Outputs: the transaction ID. [`error::Error::SendFailed`] if the server rejects the
///   transaction. Another error if the server does not answer, or if the database cannot be
///   written.
/// - Side effects:
///   - Records the transaction in the wallet as sent, then sends it to the server. If the server
///     does not answer, the next run of the command sends the same transaction again.
///   - Stores a rejection with the chain tip of the server. The migration engine does not offer
///     the transaction again until the wallet is scanned to that height.
pub(super) async fn broadcast<C, P, S>(
    server: &mut S,
    params: P,
    conn: &mut Connection,
    account: &MigrationAccount,
    state: &mut MigrationState<C>,
    id: MigrationTransferId,
) -> anyhow::Result<TxId>
where
    C: WalletCrossing,
    P: Parameters + Copy,
    S: BroadcastServer,
{
    // Ask for the tip before sending, so that a rejection can be stored even if the server does
    // not answer again.
    let tip = server.tip().await?;
    let tx = C::take_for_broadcast(params, conn, account.id, state, id)?;
    match server.submit(&tx).await? {
        Submission::Accepted => {
            state.mark_broadcast(id);
            C::store(params, conn, account.id)?.replace_migration(state)?;
            Ok(tx.txid())
        }
        Submission::Rejected { code, reason } => {
            // The server can have received a block since the first request.
            let tip = server.tip().await.map_or(tip, |latest| latest.max(tip));
            state.report_broadcast_failure(id, tip);
            let stored = C::store(params, conn, account.id)
                .and_then(|mut store| store.replace_migration(state));
            let rejection = anyhow::Error::from(error::Error::SendFailed { code, reason });
            Err(match stored {
                Ok(()) => rejection,
                Err(e) => rejection.context(format!("the rejection was not stored: {e}")),
            })
        }
    }
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        match self.target.pool {
            SourcePool::Orchard => self.run_for::<OrchardToIronwood>(wallet_dir).await,
            SourcePool::Sapling => self.run_for::<SaplingToIronwood>(wallet_dir).await,
        }
    }

    async fn run_for<C: WalletCrossing>(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let mut config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();
        let _lock = MigrationLock::acquire(wallet_dir.as_ref())?;
        let mut conn = open_wallet_connection(wallet_dir.as_ref())?;
        let account = MigrationAccount::select(params, &mut conn, self.target.account_id)?;
        let chain = ChainView::read(&wallet_db(params, &mut conn))?;

        let Some((advance, mut state)) = next_step::<C, _>(params, &mut conn, &account, chain)?
        else {
            println!(
                "No {} migration in progress. Use `--pool` to select another source pool.",
                C::LABEL
            );
            return Ok(());
        };

        match advance.step() {
            AdvanceStep::Prove { transactions } => prove(
                params,
                &mut conn,
                &account,
                chain.scanned,
                &mut state,
                transactions,
            )?,
            AdvanceStep::Build { ids } => {
                let usk = self.spending_key::<C>(&account, &mut config, ids)?;
                for id in ids {
                    let step = SigningStep::Build;
                    sign(params, &mut conn, &account, &usk, &mut state, *id, step)?;
                }
            }
            AdvanceStep::Rebuild { id } => {
                let usk = self.spending_key::<C>(&account, &mut config, &[*id])?;
                let step = SigningStep::Rebuild;
                sign(params, &mut conn, &account, &usk, &mut state, *id, step)?;
            }
            AdvanceStep::Broadcast { id } => {
                let mut server = self.connection.connect(params, wallet_dir.as_ref()).await?;
                let txid =
                    broadcast(&mut server, params, &mut conn, &account, &mut state, *id).await?;
                println!("Broadcast transaction {}: {txid}", u32::from(*id));
            }
            AdvanceStep::Replan => {
                println!(
                    "Too much of this migration's planned value can never mine, so it must be \
                     re-planned: run `{}`, then `{}` to migrate the remaining balance.",
                    command_line::<C>("cancel"),
                    command_line::<C>("commit")
                );
            }
            AdvanceStep::Reevaluate => {
                println!(
                    "A node rejected a broadcast of one of this migration's transactions, and \
                     this wallet hasn't scanned far enough to say why. Sync to at least the tip \
                     that node reported, then re-run `{}`.",
                    command_line::<C>("advance")
                );
            }
            AdvanceStep::Waiting => {
                println!("Waiting on dependencies or a scheduled height. Nothing to do now.");
            }
            AdvanceStep::Complete => {
                println!("Migration complete.");
            }
        }

        // The outlook: what the migration holds once the step above is executed. Advisory -- the
        // height is a floor, and the `migration advance` run that reaches it decides (and may
        // displace) the step for itself.
        if let Some((height, kind)) = advance.next() {
            let what = match kind {
                StepKind::Build => "building and signing",
                StepKind::Prove => "proving",
                StepKind::Broadcast => "a broadcast",
                StepKind::Rebuild => "an expired transfer's rebuild",
                StepKind::Replan => "a re-plan",
                StepKind::Reevaluate => "a re-evaluation after syncing",
                StepKind::Waiting => "more waiting",
                StepKind::Complete => "nothing further",
            };
            println!("Outlook: {what}, from target height {}.", u32::from(height));
        }

        Ok(())
    }

    /// Decrypts the key that signs the transactions `ids`.
    ///
    /// - Preconditions: none.
    /// - Inputs: `config` is the configuration of the wallet of `account`.
    /// - Outputs: the key. An error that names `ids` if the user gave no `--identity` option, or
    ///   an error if the wallet cannot decrypt or derive the key.
    /// - Side effects: reads the identity file.
    fn spending_key<C: WalletCrossing>(
        &self,
        account: &MigrationAccount,
        config: &mut WalletConfig,
        ids: &[MigrationTransferId],
    ) -> anyhow::Result<UnifiedSpendingKey> {
        let identity = self.identity.as_deref().ok_or_else(|| {
            let ids = ids
                .iter()
                .map(|id| u32::from(*id).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            anyhow!(
                "transaction(s) {ids} must be built and signed; re-run `{} --identity <IDENTITY>`",
                command_line::<C>("advance")
            )
        })?;
        account.decrypt_spending_key(config, identity)
    }
}
