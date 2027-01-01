use std::fmt;

use zcash_pool_migration::engine::{
    MigrationState, MigrationTransaction, MigrationTransferId, MigrationTxState, PoolMigrationRead,
    PoolMigrationWrite, ProvedTransaction,
};
use zcash_pool_migration::pools::crossing::Crossing;
use zcash_pool_migration::satisfiability::{ReorgSettleDepth, StepSatisfiability};
use zcash_protocol::TxId;
use zcash_protocol::consensus::BlockHeight;

/// Why the commit-path scratch store could not answer.
#[derive(Debug)]
pub(crate) enum ScratchStoreError {
    /// A satisfiability question was put to the scratch store. The oracle
    /// [`PoolMigrationRead::check_step_satisfiability`] answers is the wallet's live view of
    /// whether a pre-signed transaction's inputs still exist unspent, which only the real SQLite
    /// store (with the wallet's notes and scan frontier) can supply; a scratch mirror holding
    /// nothing but a `MigrationState` has no evidence to answer from. Only the drive API
    /// (`advance_migration`, and the `migration advance` command that calls it) asks this, and it
    /// runs against the real store.
    NoChainView,
}

impl fmt::Display for ScratchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScratchStoreError::NoChainView => f.write_str(
                "the commit-path scratch migration store holds no chain view, so it cannot judge \
                 whether a transaction's inputs are still spendable",
            ),
        }
    }
}

impl std::error::Error for ScratchStoreError {}

/// A throwaway in-memory `PoolMigrationRead`/`Write`, used only for the duration of one engine
/// call. `WalletDb::from_connection` (for the engine's wallet access) and `PoolMigrations` (the
/// real SQLite store) both need to borrow the wallet's connection, so they are never constructed
/// at once: this decouples the engine's internal store parameter from persistence, which happens
/// as an explicit load-before/save-after wrapping each call. The engine's own
/// `MigrationInProgress` guard reads through this store too, so it must be SEEDED with whatever
/// is actually persisted, not left empty, or a genuinely in-progress migration would silently be
/// overwritten. Mirrors zallet's `InMemoryStore` (zcash/zallet#623, `zallet_core::migrate`).
///
/// This is the COMMIT path's store only. Committing asks a store to report the migration in
/// progress and to persist the one it builds, and nothing else; the drive path, which does need a
/// chain view (to prove, to sweep in-flight transactions, and to put candidates to the
/// satisfiability oracle), uses [`WalletCrossing::store`] instead.
///
/// [`WalletCrossing::store`]: super::crossing::WalletCrossing::store
pub(crate) struct InMemoryStore<C: Crossing> {
    state: Option<MigrationState<C>>,
}

impl<C: Crossing> From<Option<MigrationState<C>>> for InMemoryStore<C> {
    fn from(state: Option<MigrationState<C>>) -> Self {
        Self { state }
    }
}

impl<C: Crossing> PoolMigrationRead for InMemoryStore<C> {
    type Error = ScratchStoreError;
    type Crossing = C;

    fn get_migration(&self) -> Result<Option<MigrationState<C>>, Self::Error> {
        Ok(self.state.clone())
    }

    fn check_step_satisfiability(
        &self,
        _tx: &MigrationTransaction<C>,
        _settle: ReorgSettleDepth,
    ) -> Result<StepSatisfiability<C>, Self::Error> {
        Err(ScratchStoreError::NoChainView)
    }

    fn mined_height(&self, _txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
        // Inclusion is what a wallet's scan discovers, and this store has none. The
        // `WalletMigration` adapter answers this from the wallet rather than delegating to its
        // store, so nothing reaches here on the commit path; a caller that did ask gets the same
        // honest refusal as the satisfiability oracle rather than a fabricated "not mined".
        Err(ScratchStoreError::NoChainView)
    }
}

impl<C: Crossing> PoolMigrationWrite for InMemoryStore<C> {
    fn replace_migration(&mut self, state: &MigrationState<C>) -> Result<(), Self::Error> {
        self.state = Some(state.clone());
        Ok(())
    }

    fn update_transaction(
        &mut self,
        _id: MigrationTransferId,
        _tx_state: MigrationTxState,
    ) -> Result<(), Self::Error> {
        // The engine only ever drives this store through `replace_migration` with the whole
        // updated state (checked directly against zcash_pool_migration::engine -- every
        // internal call site persists via `replace_migration`, never `update_transaction`; the
        // latter exists on the trait only for a real store's finer-grained persistence, e.g.
        // zcash_client_sqlite's PoolMigrations). This store is a scratch mirror for the duration
        // of one engine call, so there is nothing to do here.
        Ok(())
    }

    fn store_proved_transaction(
        &mut self,
        state: &mut MigrationState<C>,
        proven: ProvedTransaction,
    ) -> Result<(), Self::Error> {
        // The contract's whole content for a store with no wallet tables of its own: record the
        // proof on the state, then persist that state.
        proven.apply(state);
        self.replace_migration(state)
    }
}
