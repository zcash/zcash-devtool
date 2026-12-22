//! Anchors and witnesses of the shielded inputs, and the builder that holds the transaction.

use std::convert::Infallible;

use incrementalmerkletree::{Hashable, MerklePath, Position};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use shardtree::{ShardTree, error::ShardTreeError, store::ShardStore};
use zcash_client_backend::data_api::{InputSource, WalletCommitmentTrees};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError, wallet::commitment_tree};
use zcash_primitives::transaction::{
    Transaction, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::{fixed, zip317},
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};

use super::{
    error::SendManualError,
    keys::{SigningKeys, SpendData},
    recipient::{PlannedOutput, Recipient},
    resolve::{InputSpend, ResolvedInput},
    settle::Settlement,
};

/// The anchor height and root of each shielded pool that has spends.
#[derive(Clone, Debug, Default)]
pub(crate) struct Anchors {
    pub(crate) sapling: Option<(BlockHeight, sapling::Anchor)>,
    pub(crate) orchard: Option<(BlockHeight, orchard::Anchor)>,
    pub(crate) ironwood: Option<(BlockHeight, orchard::Anchor)>,
}

/// The Merkle path of one shielded input to its pool's anchor.
#[derive(Clone, Debug)]
pub(crate) enum Witness {
    Sapling(sapling::MerklePath),
    Orchard(Box<orchard::tree::MerklePath>),
}

/// A resolved input, paired with its witness when it is a shielded note.
pub(crate) type WitnessedInput = (ResolvedInput, Option<Witness>);

/// Returns the shielded pool and the note commitment tree position of an input.
///
/// Preconditions: None.
///
/// Inputs: `spend` is the spend data of a resolved input.
///
/// Outputs: the pool and the position of a shielded note; `None` for a transparent coin.
///
/// Side effects: None.
fn shielded_position(spend: &InputSpend) -> Option<(ShieldedPool, Position)> {
    match spend {
        InputSpend::Sapling { position, .. } => Some((ShieldedPool::Sapling, *position)),
        InputSpend::Orchard { position, .. } => Some((ShieldedPool::Orchard, *position)),
        InputSpend::Ironwood { position, .. } => Some((ShieldedPool::Ironwood, *position)),
        InputSpend::Legacy { .. } | InputSpend::Pq { .. } => None,
    }
}

/// A tree's root at a checkpoint, and a Merkle path to that root for each input in the tree.
/// Each path is paired with the input's index in the input list.
type RootAndPaths<H, const DEPTH: u8> = (H, Vec<(usize, MerklePath<H, DEPTH>)>);

/// Reads the root of a note commitment tree at a checkpoint, and the Merkle path of each
/// position to that root.
///
/// Preconditions: None.
///
/// Inputs: `tree` is the pool's tree; `height` is the checkpoint; `positions` pairs each
/// input's index in the input list with the position of its note.
///
/// Outputs: the root and the paths. `None` when the tree has no checkpoint at `height`, or
/// cannot compute the root or a path there because it is incomplete or pruned. Errors: any
/// other tree error, as [`SendManualError::Tree`].
///
/// Side effects: None. The tree is read and not written.
fn root_and_paths<S, H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<S, DEPTH, SHARD_HEIGHT>,
    height: BlockHeight,
    positions: &[(usize, Position)],
) -> Result<Option<RootAndPaths<H, DEPTH>>, SendManualError>
where
    H: Hashable + Clone + PartialEq,
    S: ShardStore<H = H, CheckpointId = BlockHeight>,
    SendManualError: From<ShardTreeError<S::Error>>,
{
    let read = |tree: &mut ShardTree<S, DEPTH, SHARD_HEIGHT>| {
        let Some(root) = tree.root_at_checkpoint_id(&height)? else {
            return Ok(None);
        };
        let mut paths = Vec::with_capacity(positions.len());
        for (n, position) in positions {
            match tree.witness_at_checkpoint_id(*position, &height)? {
                Some(path) => paths.push((*n, path)),
                None => return Ok(None),
            }
        }
        Ok(Some((root, paths)))
    };
    match read(tree) {
        Ok(found) => Ok(found),
        Err(ShardTreeError::Query(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Chooses the anchor height of one pool and reads the pool's root and witnesses there.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet; `pool` is the shielded pool; `pool_inputs` are the inputs of
/// `pool`; `search_top` is the highest height that the
/// default choice tries; `requested` is the operator's `--anchor-height`; `read` reads the
/// root and witnesses at a height, or returns `None` when it cannot.
///
/// Outputs: the anchor height, with what `read` returns there. That height is `requested` when
/// it is `Some`; otherwise the highest height from `search_top` down to the highest mined
/// height of the pool's inputs at which the wallet can compute the anchor and every witness.
/// Errors: [`SendManualError::AnchorBelowInput`] when an input of the pool is mined above
/// `requested`, or above `search_top` in the default choice;
/// [`SendManualError::AnchorNotComputable`] when no height qualifies; the errors of `read`;
/// a wallet error.
///
/// Side effects: those of `read`.
fn anchor_and_witnesses<DbT, A>(
    db: &mut DbT,
    pool: ShieldedPool,
    search_top: BlockHeight,
    pool_inputs: &[&ResolvedInput],
    requested: Option<BlockHeight>,
    mut read: impl FnMut(&mut DbT, BlockHeight) -> Result<Option<A>, SendManualError>,
) -> Result<(BlockHeight, A), SendManualError>
where
    DbT: InputSource<Error = SqliteClientError>,
{
    let mut read_at = |db: &mut DbT, height: BlockHeight| {
        if db.anchor_computable(pool, height)? {
            read(db, height)
        } else {
            Ok(None)
        }
    };
    let highest_input = requested.unwrap_or(search_top);
    if let Some(input) = pool_inputs
        .iter()
        .find(|i| i.mined_height.is_some_and(|h| h > highest_input))
    {
        return Err(SendManualError::AnchorBelowInput {
            input: input.input.clone(),
            anchor: highest_input,
        });
    }
    if let Some(height) = requested {
        return read_at(db, height)?
            .map(|found| (height, found))
            .ok_or(SendManualError::AnchorNotComputable { pool, height });
    }
    let highest_mined = pool_inputs
        .iter()
        .filter_map(|i| i.mined_height)
        .max()
        .unwrap_or(search_top);
    let mut height = search_top;
    loop {
        if let Some(found) = read_at(db, height)? {
            return Ok((height, found));
        }
        if height <= highest_mined {
            return Err(SendManualError::AnchorNotComputable {
                pool,
                height: highest_mined,
            });
        }
        height = height - 1;
    }
}

/// Chooses an anchor for each shielded pool that has spends, and reads each input's witness.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet; `inputs` are the resolved inputs; `search_top` is the highest
/// anchor height that the default choice tries; `requested` is the operator's
/// `--anchor-height`.
///
/// Outputs: the anchors, and each input paired with its witness (`None` for a transparent
/// input). Errors: those of [`anchor_and_witnesses`]; a tree error.
///
/// Side effects: None. The wallet is read and not written.
pub(crate) fn witness_inputs<DbT>(
    db: &mut DbT,
    inputs: Vec<ResolvedInput>,
    search_top: BlockHeight,
    requested: Option<BlockHeight>,
) -> Result<(Anchors, Vec<WitnessedInput>), SendManualError>
where
    DbT: InputSource<Error = SqliteClientError>
        + WalletCommitmentTrees<Error = commitment_tree::Error>,
{
    let mut anchors = Anchors::default();
    let mut witnesses: Vec<Option<Witness>> = vec![None; inputs.len()];
    for pool in [
        ShieldedPool::Sapling,
        ShieldedPool::Orchard,
        ShieldedPool::Ironwood,
    ] {
        let (pool_inputs, positions): (Vec<&ResolvedInput>, Vec<(usize, Position)>) = inputs
            .iter()
            .enumerate()
            .filter_map(|(n, i)| match shielded_position(&i.spend) {
                Some((p, position)) if p == pool => Some((i, (n, position))),
                _ => None,
            })
            .unzip();
        if pool_inputs.is_empty() {
            continue;
        }
        match pool {
            ShieldedPool::Sapling => {
                let (height, (root, paths)) = anchor_and_witnesses(
                    db,
                    pool,
                    search_top,
                    &pool_inputs,
                    requested,
                    |db, height| {
                        db.with_sapling_tree_mut(|tree| root_and_paths(tree, height, &positions))
                    },
                )?;
                anchors.sapling = Some((height, root.into()));
                for (n, path) in paths {
                    witnesses[n] = Some(Witness::Sapling(path));
                }
            }
            ShieldedPool::Orchard | ShieldedPool::Ironwood => {
                let (height, (root, paths)) = anchor_and_witnesses(
                    db,
                    pool,
                    search_top,
                    &pool_inputs,
                    requested,
                    |db, height| {
                        if pool == ShieldedPool::Orchard {
                            db.with_orchard_tree_mut(|tree| {
                                root_and_paths(tree, height, &positions)
                            })
                        } else {
                            // A wallet without an Ironwood tree has no Ironwood anchor.
                            db.with_ironwood_tree_mut(|tree| {
                                root_and_paths(tree, height, &positions)
                            })
                            .map(Option::flatten)
                        }
                    },
                )?;
                let anchor = Some((height, orchard::Anchor::from(root)));
                if pool == ShieldedPool::Orchard {
                    anchors.orchard = anchor;
                } else {
                    anchors.ironwood = anchor;
                }
                for (n, path) in paths {
                    witnesses[n] = Some(Witness::Orchard(Box::new(path.into())));
                }
            }
        }
    }
    Ok((anchors, inputs.into_iter().zip(witnesses).collect()))
}

/// Everything that determines a transaction except its fee and change.
pub(crate) struct TxShape<P> {
    pub(crate) params: P,
    pub(crate) target_height: BlockHeight,
    pub(crate) expiry_height: Option<BlockHeight>,
    pub(crate) version: Option<TxVersion>,
    pub(crate) anchors: Anchors,
    pub(crate) inputs: Vec<WitnessedInput>,
    pub(crate) spend_data: SpendData,
    pub(crate) outputs: Vec<PlannedOutput>,
    pub(crate) change_recipient: Recipient,
    pub(crate) change_account: Option<AccountUuid>,
    pub(crate) zip233: Zatoshis,
}

impl<P: Parameters + Clone> TxShape<P> {
    /// Returns the change account when the builder pairs Orchard change with a spend, which
    /// needs the change account's spend authorizing key.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the change account when the change pays the change account's Orchard receiver
    /// and NU6.3 is active at the target height. `None` otherwise: the change then is an
    /// ordinary output, or is in another pool.
    ///
    /// Side effects: None.
    pub(crate) fn orchard_change_account(&self) -> Option<AccountUuid> {
        match self.change_recipient {
            Recipient::Orchard(_)
                if self
                    .params
                    .is_nu_active(NetworkUpgrade::Nu6_3, self.target_height) =>
            {
                self.change_account
            }
            _ => None,
        }
    }

    /// Returns a builder that holds every input and output of the transaction.
    ///
    /// Preconditions: `inputs` came from [`witness_inputs`] and `spend_data` holds the data of
    /// every input and the UFVK of the change account.
    ///
    /// Inputs: `change` is the value of the change output, or `None` for no change output.
    ///
    /// Outputs: the builder. The function proposes `version` to the builder when `version` is
    /// `Some`. Otherwise it proposes V7 when the transaction has a PQ input, a PQ output or a
    /// nonzero ZIP 233 amount, and leaves the builder's default version for the target height
    /// in every other case. Errors:
    /// [`SendManualError::Populate`] and
    /// [`SendManualError::TransparentInput`] when the builder refuses an input or output;
    /// [`SendManualError::NoChangeReceiver`] when the change account has no Orchard key for
    /// Orchard change.
    ///
    /// Side effects: None.
    pub(crate) fn populate(
        &self,
        change: Option<Zatoshis>,
    ) -> Result<Builder<P, ()>, SendManualError> {
        use super::recipient::Recipient as R;
        let uses = |pool: fn(&R) -> bool| {
            self.outputs.iter().any(|o| pool(&o.recipient))
                || (change.is_some() && pool(&self.change_recipient))
        };
        let sapling_anchor = self
            .anchors
            .sapling
            .map(|(_, a)| a)
            .or_else(|| uses(|r| matches!(r, R::Sapling(_))).then(sapling::Anchor::empty_tree));
        let orchard_anchor = self
            .anchors
            .orchard
            .map(|(_, a)| a)
            .or_else(|| uses(|r| matches!(r, R::Orchard(_))).then(orchard::Anchor::empty_tree));
        let ironwood_anchor =
            self.anchors.ironwood.map(|(_, a)| a).or_else(|| {
                uses(|r| matches!(r, R::Ironwood(_))).then(orchard::Anchor::empty_tree)
            });
        let mut builder = Builder::new(
            self.params.clone(),
            self.target_height,
            BuildConfig::Standard {
                sapling_anchor,
                orchard_anchor,
                ironwood_anchor,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        if let Some(expiry) = self.expiry_height {
            builder = builder.with_expiry_height(expiry);
        }
        let needs_v7 = self
            .inputs
            .iter()
            .any(|(i, _)| matches!(i.spend, InputSpend::Pq { .. }))
            || uses(|r| matches!(r, R::Pq(_)))
            || self.zip233 > Zatoshis::ZERO;
        if let Some(version) = self.version.or(needs_v7.then_some(TxVersion::V7)) {
            builder
                .propose_version::<Infallible>(version)
                .map_err(SendManualError::Populate)?;
        }

        let ovk_account = self
            .change_account
            .or_else(|| self.inputs.first().map(|(i, _)| i.account));
        let ovk_ufvk = ovk_account.and_then(|a| self.spend_data.ufvks.get(&a));
        let sapling_ovk = ovk_ufvk
            .and_then(|u| u.sapling())
            .map(|d| d.to_ovk(zip32::Scope::External));
        let orchard_ovk = ovk_ufvk
            .and_then(|u| u.orchard())
            .map(|f| f.to_ovk(zip32::Scope::External));

        for (input, witness) in &self.inputs {
            // `spend_data` holds the UFVK of every input's account.
            let ufvk = &self.spend_data.ufvks[&input.account];
            match (&input.spend, witness) {
                (InputSpend::Sapling { note, scope, .. }, Some(Witness::Sapling(path))) => {
                    // `resolve` found the owner through its Sapling key.
                    let dfvk = ufvk
                        .sapling()
                        .expect("a Sapling note's owner has a Sapling key");
                    let fvk = match scope {
                        zip32::Scope::External => dfvk.fvk().clone(),
                        zip32::Scope::Internal => dfvk.to_internal_fvk(),
                    };
                    builder
                        .add_sapling_spend::<Infallible>(fvk, note.clone(), path.clone())
                        .map_err(SendManualError::Populate)?;
                }
                (InputSpend::Orchard { note, .. }, Some(Witness::Orchard(path))) => {
                    // `resolve` found the owner through its Orchard key.
                    let fvk = ufvk
                        .orchard()
                        .cloned()
                        .expect("an Orchard note's owner has an Orchard key");
                    builder
                        .add_orchard_spend::<Infallible>(fvk, *note, (**path).clone())
                        .map_err(SendManualError::Populate)?;
                }
                (InputSpend::Ironwood { note, .. }, Some(Witness::Orchard(path))) => {
                    // `resolve` found the owner through its Orchard key.
                    let fvk = ufvk
                        .orchard()
                        .cloned()
                        .expect("an Ironwood note's owner has an Orchard key");
                    builder
                        .add_ironwood_spend::<Infallible>(fvk, *note, (**path).clone())
                        .map_err(SendManualError::Populate)?;
                }
                (InputSpend::Legacy { coin, .. }, None) => {
                    // `spend_data` holds the public key of every legacy input.
                    let pubkey = self.spend_data.legacy_pubkeys[&input.input];
                    builder
                        .add_transparent_p2pkh_input(pubkey, input.input.outpoint(), coin.clone())
                        .map_err(SendManualError::TransparentInput)?;
                }
                (InputSpend::Pq { .. }, None) => {
                    // `spend_data` holds the input data of every PQ input.
                    builder
                        .add_transparent_pq_input(self.spend_data.pq_inputs[&input.input].clone());
                }
                // `witness_inputs` pairs each shielded input with its pool's witness and each
                // transparent input with `None`.
                _ => {
                    unreachable!("witness_inputs pairs each shielded input with its pool's witness")
                }
            }
        }

        let mut add =
            |recipient: &R, value: Zatoshis, memo: MemoBytes, is_change: bool| match recipient {
                R::Sapling(pa) => builder
                    .add_sapling_output::<Infallible>(sapling_ovk, *pa, value, memo)
                    .map_err(SendManualError::Populate),
                // After NU6.3, the consensus rules permit no transfer between addresses in the
                // Orchard bundle. So, as in the wallet backend, the builder pairs change to the
                // change account with a spend signed with the account's key. Change to an
                // explicit change address is an ordinary output.
                R::Orchard(addr) if is_change => match self.orchard_change_account() {
                    None => builder
                        .add_orchard_output::<Infallible>(orchard_ovk.clone(), *addr, value, memo)
                        .map_err(SendManualError::Populate),
                    Some(account) => {
                        let fvk = self
                            .spend_data
                            .ufvks
                            .get(&account)
                            .and_then(|u| u.orchard())
                            .cloned()
                            .ok_or(SendManualError::NoChangeReceiver {
                                account: account.expose_uuid(),
                                pool: super::spelling::OutputPool::Orchard,
                            })?;
                        builder
                            .add_orchard_change_output::<Infallible>(
                                fvk,
                                orchard_ovk.clone(),
                                *addr,
                                value,
                                memo,
                            )
                            .map_err(SendManualError::Populate)
                    }
                },
                R::Orchard(addr) => builder
                    .add_orchard_output::<Infallible>(orchard_ovk.clone(), *addr, value, memo)
                    .map_err(SendManualError::Populate),
                R::Ironwood(addr) => builder
                    .add_ironwood_output::<Infallible>(orchard_ovk.clone(), *addr, value, memo)
                    .map_err(SendManualError::Populate),
                R::Transparent(t) => builder
                    .add_transparent_output(t, value)
                    .map_err(SendManualError::TransparentInput),
                R::Pq(receiver) => {
                    builder.add_transparent_pq_output(transparent::bundle::pq::Output::new(
                        value,
                        transparent::bundle::pq::Scheme::from_byte(receiver.scheme().to_u8()),
                        transparent::bundle::pq::Commitment::from_bytes(*receiver.commitment()),
                    ));
                    Ok(())
                }
            };
        for output in &self.outputs {
            add(
                &output.recipient,
                output.spec.value,
                output.memo.clone(),
                false,
            )?;
        }
        if let Some(value) = change {
            add(&self.change_recipient, value, MemoBytes::empty(), true)?;
        }
        drop(add);
        if self.zip233 > Zatoshis::ZERO {
            builder.set_zip233_amount(self.zip233);
        }
        Ok(builder)
    }

    /// Returns the ZIP 317 fee of the transaction.
    ///
    /// Preconditions: those of [`Self::populate`].
    ///
    /// Inputs: `with_change` adds a change output to the transaction.
    ///
    /// Outputs: the fee. Errors: those of [`Self::populate`]; [`SendManualError::Fee`].
    ///
    /// Side effects: None.
    pub(crate) fn zip317_fee(&self, with_change: bool) -> Result<Zatoshis, SendManualError> {
        self.populate(with_change.then_some(Zatoshis::ZERO))?
            .get_fee(&zip317::FeeRule::standard())
            .map_err(SendManualError::Fee)
    }

    /// Builds, proves and signs the transaction.
    ///
    /// Preconditions: `keys` came from `signing_keys` for the inputs of this shape.
    ///
    /// Inputs: `settlement` holds the fee and the change; `keys` are the signing keys;
    /// `spend_prover` and `output_prover` create the Sapling proofs.
    ///
    /// Outputs: the signed transaction. Errors: those of [`Self::populate`];
    /// [`SendManualError::Sign`] when the builder cannot build or sign.
    ///
    /// Side effects: None.
    pub(crate) fn sign<SP, OP>(
        &self,
        settlement: &Settlement,
        keys: &SigningKeys,
        spend_prover: &SP,
        output_prover: &OP,
    ) -> Result<Transaction, SendManualError>
    where
        SP: sapling::prover::SpendProver,
        OP: sapling::prover::OutputProver,
    {
        let result = self
            .populate(settlement.change)?
            .build(
                &keys.transparent,
                &keys.pq,
                &keys.sapling,
                &keys.orchard,
                UnwrapErr(SysRng),
                spend_prover,
                output_prover,
                &fixed::FeeRule::non_standard(settlement.fee),
            )
            .map_err(SendManualError::Sign)?;
        Ok(result.transaction().clone())
    }
}
