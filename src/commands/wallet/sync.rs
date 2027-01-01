use std::path::Path;

use anyhow::anyhow;
use clap::Args;
use futures_util::TryStreamExt;
use orchard::tree::MerkleHashOrchard;
use prost::Message;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tokio::{fs::File, io::AsyncWriteExt, task::JoinHandle};

use tonic::transport::Channel;
use tracing::{debug, error, info, warn};
use zcash_client_backend::{
    data_api::{
        WalletCommitmentTrees, WalletRead, WalletWrite,
        chain::{ChainState, CommitmentTreeRoot, error::Error as ChainError, scan_cached_blocks},
        scanning::{ScanPriority, ScanRange},
        wallet::ConfirmationsPolicy,
    },
    proto::service::{self, BlockId, compact_tx_streamer_client::CompactTxStreamerClient},
};
use zcash_client_sqlite::{
    FsBlockDb, WalletDb, chain::BlockMeta, error::SqliteClientError, util::SystemClock,
};
use zcash_primitives::block::BlockHash;
use zcash_primitives::merkle_tree::HashSer;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    zip315,
};

use crate::{
    ShutdownListener,
    commands::wallet::bonsai::multisig::ensure_policy_accounts,
    config::get_wallet_network,
    data::{get_block_path, get_blocks_dir, get_db_paths},
    error,
    remote::ConnectionArgs,
    wallet_db::open_wallet_db,
};

use {
    ::transparent::{
        address::Script,
        bundle::{OutPoint, TxOut},
    },
    zcash_client_backend::wallet::WalletTransparentOutput,
    zcash_client_sqlite::AccountUuid,
    zcash_protocol::value::Zatoshis,
    zcash_script::script,
};

#[cfg(feature = "tui")]
use crate::tui::Tui;

#[cfg(feature = "tui")]
mod defrag;

const BATCH_SIZE: u32 = 10_000;

/// When a reorg is detected, rewind this many blocks below the reorg point
/// before re-scanning, to give a margin for re-crossing the actual fork height.
const REORG_REWIND_MARGIN: u32 = 10;

// Options accepted for the `sync` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    #[command(flatten)]
    connection: ConnectionArgs,

    /// After each scan pass, service the wallet's transaction data requests, as
    /// `wallet enhance` does
    #[arg(long)]
    enhance: bool,

    #[cfg(feature = "tui")]
    #[arg(long)]
    pub(crate) defrag: bool,
}

impl Command {
    pub(crate) async fn run(
        self,
        mut shutdown: ShutdownListener,
        wallet_dir: Option<String>,
        #[cfg(feature = "tui")] tui: Tui,
    ) -> Result<(), anyhow::Error> {
        let params = get_wallet_network(wallet_dir.as_ref())?;

        let (fsblockdb_root, _) = get_db_paths(wallet_dir.as_ref());
        let fsblockdb_root = fsblockdb_root.as_path();
        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
        let mut db_cache = FsBlockDb::for_path(fsblockdb_root).map_err(error::Error::from)?;
        let Some(mut client) = shutdown
            .interruptible(self.connection.connect(params, wallet_dir.as_ref()))
            .await
            .transpose()?
        else {
            return Ok(());
        };

        // A threshold wallet whose policy this wallet accepted gets its wallet account
        // before the scan, so that this run finds its coins. The scan of the other
        // accounts needs no policy account, so it runs even if registration fails.
        let Some(registration) = shutdown
            .interruptible(ensure_policy_accounts(
                &mut db_data,
                params,
                &client,
                wallet_dir.as_ref(),
            ))
            .await
        else {
            return Ok(());
        };
        if let Err(error) = registration {
            eprintln!(
                "Warning: cannot register the accepted threshold wallets: {error:#}. `wallet sync` goes on without them, so `wallet balance` does not show their coins."
            );
        }

        #[cfg(feature = "tui")]
        let wallet_birthday = db_data
            .get_wallet_birthday()?
            .unwrap_or_else(|| params.activation_height(NetworkUpgrade::Sapling).unwrap());

        #[cfg(feature = "tui")]
        let tui_handle = if self.defrag {
            let mut app = defrag::App::new(shutdown.tui_quit_signal(), wallet_birthday);
            let handle = app.handle();
            tokio::spawn(async move {
                if let Err(e) = app.run(tui).await {
                    error!("Error while running TUI: {e}");
                }
            });
            Some(handle)
        } else {
            None
        };

        // 1) Download note commitment tree data from lightwalletd
        // 2) Pass the commitment tree data to the database.
        let Some(()) = shutdown
            .interruptible(update_subtree_roots(&mut client, &mut db_data))
            .await
            .transpose()?
        else {
            return Ok(());
        };

        #[allow(clippy::too_many_arguments)]
        async fn running<P: Parameters + zip315::Parameters + Send + 'static>(
            shutdown: &mut ShutdownListener,
            client: &mut CompactTxStreamerClient<Channel>,
            params: &P,
            fsblockdb_root: &Path,
            db_cache: &mut FsBlockDb,
            db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
            enhance: bool,
            #[cfg(feature = "tui")] tui_handle: Option<&defrag::AppHandle>,
        ) -> Result<bool, anyhow::Error> {
            // 3) Download chain tip metadata from lightwalletd
            // 4) Notify the wallet of the updated chain tip.
            let Some((_chain_tip, tip_hash)) = shutdown
                .interruptible(update_chain_tip(client, db_data))
                .await
                .transpose()?
            else {
                return Ok(false);
            };

            // The wallet's `update_chain_tip` intentionally does nothing when the
            // reported tip is below our maximum scanned height: it leaves reorg
            // detection to the scanner's block-continuity check. But when we are
            // already fully synced there are no ranges left to scan, so a reorg
            // that shortens the chain below our scanned height would go unnoticed
            // until the chain grew back past it (as zecd, which is reactive-only,
            // also would). Detect that case here — but only for a *genuine* reorg.
            //
            // A reported tip below our scanned height is either a real reorg (the
            // chain was rolled back) or merely a node that is lagging / briefly
            // disagreeing (common when a light client hops between servers during
            // a reorg). Distinguish them by comparing the node's tip hash against
            // our stored hash at that height: a bare height comparison rewinds on
            // a lagging node too, which ratchets the wallet backwards. Only rewind
            // when the hashes actually differ (or we no longer hold that block).
            if let Some(max_scanned) = db_data.block_max_scanned()?.map(|b| b.block_height()) {
                let diverged = _chain_tip < max_scanned
                    && db_data.block_metadata(_chain_tip)?.map(|m| m.block_hash())
                        != Some(tip_hash);
                if diverged {
                    let rewind_height = _chain_tip.saturating_sub(REORG_REWIND_MARGIN);
                    warn!(
                        "Chain tip {} diverges from our history (max scanned {}); reorg detected, rewinding to {}",
                        _chain_tip, max_scanned, rewind_height,
                    );
                    rewind(
                        db_data,
                        db_cache,
                        fsblockdb_root,
                        _chain_tip,
                        rewind_height,
                        _chain_tip,
                    )?;
                }
            }
            #[cfg(feature = "tui")]
            if let Some(handle) = tui_handle {
                handle.set_wallet_summary(
                    db_data.get_wallet_summary(ConfirmationsPolicy::default())?,
                );
            }

            // Refresh UTXOs for the accounts in the wallet.
            for account_id in db_data.get_account_ids()? {
                info!(
                    "Refreshing UTXOs for {:?} from height {}",
                    account_id,
                    BlockHeight::from(0),
                );
                let Some(()) = shutdown
                    .interruptible(refresh_utxos(
                        params,
                        client,
                        db_data,
                        account_id,
                        BlockHeight::from(0),
                    ))
                    .await
                    .transpose()?
                else {
                    return Ok(false);
                };
            }

            // 5) Get the suggested scan ranges from the wallet database
            info!("Fetching scan ranges");
            let mut scan_ranges = db_data.suggest_scan_ranges()?;
            info!("Fetched {} scan ranges", scan_ranges.len());
            #[cfg(feature = "tui")]
            if let Some(handle) = tui_handle
                && handle.set_scan_ranges(&scan_ranges, _chain_tip)
            {
                // TUI exited.
                return Ok(false);
            }
            if shutdown.requested() {
                return Ok(false);
            }

            // Store the handles to cached block deletions (which we spawn into separate
            // tasks to allow us to continue downloading and scanning other ranges).
            let mut block_deletions = vec![];

            // 6) Run the following loop until the wallet's view of the chain tip as of
            //    the previous wallet session is valid.
            loop {
                // If there is a range of blocks that needs to be verified, it will always
                // be returned as the first element of the vector of suggested ranges.
                match scan_ranges.first() {
                    Some(scan_range) if scan_range.priority() == ScanPriority::Verify => {
                        // Download the blocks in `scan_range` into the block source,
                        // overwriting any existing blocks in this range.
                        let Some(block_meta) = shutdown
                            .interruptible(download_blocks(
                                client,
                                fsblockdb_root,
                                db_cache,
                                scan_range,
                                #[cfg(feature = "tui")]
                                tui_handle,
                            ))
                            .await
                            .transpose()?
                        else {
                            return Ok(false);
                        };

                        let Some(chain_state) = shutdown
                            .interruptible(download_chain_state(
                                client,
                                params,
                                scan_range.block_range().start - 1,
                            ))
                            .await
                            .transpose()?
                        else {
                            return Ok(false);
                        };

                        // Scan the downloaded blocks and check for scanning errors that
                        // indicate the wallet's chain tip is out of sync with blockchain
                        // history.
                        let scan_ranges_updated = scan_blocks(
                            params,
                            fsblockdb_root,
                            db_cache,
                            db_data,
                            &chain_state,
                            scan_range,
                            #[cfg(feature = "tui")]
                            tui_handle,
                            _chain_tip,
                        )?;

                        // Delete the now-scanned blocks, because keeping the entire chain
                        // in CompactBlock files on disk is horrendous for the filesystem.
                        block_deletions.push(delete_cached_blocks(fsblockdb_root, block_meta));

                        if scan_ranges_updated {
                            // The suggested scan ranges have been updated, so we re-request.
                            scan_ranges = db_data.suggest_scan_ranges()?;
                            #[cfg(feature = "tui")]
                            if let Some(handle) = tui_handle
                                && handle.set_scan_ranges(&scan_ranges, _chain_tip)
                            {
                                // TUI exited.
                                return Ok(false);
                            }
                            if shutdown.requested() {
                                return Ok(false);
                            }
                        } else {
                            // At this point, the cache and scanned data are locally
                            // consistent (though not necessarily consistent with the
                            // latest chain tip - this would be discovered the next time
                            // this codepath is executed after new blocks are received) so
                            // we can break out of the loop.
                            break;
                        }
                    }
                    _ => {
                        // Nothing to verify; break out of the loop
                        break;
                    }
                }
            }

            // 7) Loop over the remaining suggested scan ranges, retrieving the requested data
            //    and calling `scan_cached_blocks` on each range.
            let scan_ranges = db_data.suggest_scan_ranges()?;
            debug!("Suggested ranges: {:?}", scan_ranges);
            #[cfg(feature = "tui")]
            if let Some(handle) = tui_handle
                && handle.set_scan_ranges(&scan_ranges, _chain_tip)
            {
                // TUI exited.
                return Ok(false);
            }
            if shutdown.requested() {
                return Ok(false);
            }
            for scan_range in scan_ranges.into_iter().flat_map(|r| {
                // Limit the number of blocks we download and scan at any one time.
                (0..).scan(r, |acc, _| {
                    if acc.is_empty() {
                        None
                    } else if let Some((cur, next)) =
                        acc.split_at(acc.block_range().start + BATCH_SIZE)
                    {
                        *acc = next;
                        Some(cur)
                    } else {
                        let cur = acc.clone();
                        let end = acc.block_range().end;
                        *acc = ScanRange::from_parts(end..end, acc.priority());
                        Some(cur)
                    }
                })
            }) {
                // Download the blocks in `scan_range` into the block source.
                let Some(block_meta) = shutdown
                    .interruptible(download_blocks(
                        client,
                        fsblockdb_root,
                        db_cache,
                        &scan_range,
                        #[cfg(feature = "tui")]
                        tui_handle,
                    ))
                    .await
                    .transpose()?
                else {
                    return Ok(false);
                };

                let Some(chain_state) = shutdown
                    .interruptible(download_chain_state(
                        client,
                        params,
                        scan_range.block_range().start - 1,
                    ))
                    .await
                    .transpose()?
                else {
                    return Ok(false);
                };

                // Scan the downloaded blocks.
                let scan_ranges_updated = scan_blocks(
                    params,
                    fsblockdb_root,
                    db_cache,
                    db_data,
                    &chain_state,
                    &scan_range,
                    #[cfg(feature = "tui")]
                    tui_handle,
                    _chain_tip,
                )?;

                // Delete the now-scanned blocks.
                block_deletions.push(delete_cached_blocks(fsblockdb_root, block_meta));

                if scan_ranges_updated || shutdown.requested() {
                    // The suggested scan ranges have been updated (either due to a continuity
                    // error or because a higher priority range has been added).
                    info!("Waiting for cached blocks to be deleted...");
                    for deletion in block_deletions {
                        deletion.await?;
                    }
                    return Ok(!shutdown.requested());
                }
            }

            info!("Waiting for cached blocks to be deleted...");
            for deletion in block_deletions {
                deletion.await?;
            }

            if enhance {
                info!("Servicing transaction data requests");
                let Some(()) = shutdown
                    .interruptible(super::enhance::run_enhance(client, params, db_data))
                    .await
                    .transpose()?
                else {
                    return Ok(false);
                };
            }

            // Scanning can add ranges, such as `FoundNote` ranges, that this pass did not
            // reach; another pass scans them.
            let has_remaining = db_data
                .suggest_scan_ranges()?
                .iter()
                .any(|range| !range.is_empty());
            if has_remaining {
                info!("Scan ranges remain after the pass; starting another pass");
            }
            Ok(has_remaining && !shutdown.requested())
        }

        while running(
            &mut shutdown,
            &mut client,
            &params,
            fsblockdb_root,
            &mut db_cache,
            &mut db_data,
            self.enhance,
            #[cfg(feature = "tui")]
            tui_handle.as_ref(),
        )
        .await?
        {}

        Ok(())
    }
}

async fn update_subtree_roots<P: Parameters>(
    client: &mut CompactTxStreamerClient<Channel>,
    db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
) -> Result<(), anyhow::Error> {
    let mut request = service::GetSubtreeRootsArg::default();
    request.set_shielded_protocol(service::ShieldedProtocol::Sapling);
    let sapling_roots: Vec<CommitmentTreeRoot<sapling::Node>> = client
        .get_subtree_roots(request)
        .await?
        .into_inner()
        .and_then(|root| async move {
            let root_hash = sapling::Node::read(&root.root_hash[..])?;
            Ok(CommitmentTreeRoot::from_parts(
                BlockHeight::from_u32(root.completing_block_height as u32),
                root_hash,
            ))
        })
        .try_collect()
        .await?;

    info!("Sapling tree has {} subtrees", sapling_roots.len());
    db_data.put_sapling_subtree_roots(0, &sapling_roots)?;

    let mut request = service::GetSubtreeRootsArg::default();
    request.set_shielded_protocol(service::ShieldedProtocol::Orchard);
    let orchard_roots: Vec<CommitmentTreeRoot<MerkleHashOrchard>> = client
        .get_subtree_roots(request)
        .await?
        .into_inner()
        .and_then(|root| async move {
            let root_hash = MerkleHashOrchard::read(&root.root_hash[..])?;
            Ok(CommitmentTreeRoot::from_parts(
                BlockHeight::from_u32(root.completing_block_height as u32),
                root_hash,
            ))
        })
        .try_collect()
        .await?;

    info!("Orchard tree has {} subtrees", orchard_roots.len());
    db_data.put_orchard_subtree_roots(0, &orchard_roots)?;

    // Ironwood note commitments are Orchard-shaped, so its subtree roots use the same
    // hash type. A server that predates Ironwood activation simply streams none.
    let mut request = service::GetSubtreeRootsArg::default();
    request.set_shielded_protocol(service::ShieldedProtocol::Ironwood);
    let ironwood_roots: Vec<CommitmentTreeRoot<MerkleHashOrchard>> = client
        .get_subtree_roots(request)
        .await?
        .into_inner()
        .and_then(|root| async move {
            let root_hash = MerkleHashOrchard::read(&root.root_hash[..])?;
            Ok(CommitmentTreeRoot::from_parts(
                BlockHeight::from_u32(root.completing_block_height as u32),
                root_hash,
            ))
        })
        .try_collect()
        .await?;

    info!("Ironwood tree has {} subtrees", ironwood_roots.len());
    db_data.put_ironwood_subtree_roots(0, &ironwood_roots)?;

    Ok(())
}

async fn update_chain_tip<P: Parameters + zip315::Parameters>(
    client: &mut CompactTxStreamerClient<Channel>,
    db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
) -> Result<(BlockHeight, BlockHash), anyhow::Error> {
    let latest = client
        .get_latest_block(service::ChainSpec::default())
        .await?
        .into_inner();
    let tip_height: BlockHeight = latest
        .height
        .try_into()
        // TODO
        .map_err(|_| error::Error::InvalidAmount)?;
    let tip_hash = BlockHash(
        latest
            .hash
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("chain tip block hash was not 32 bytes"))?,
    );

    info!("Latest block height is {}", tip_height);
    db_data.update_chain_tip(tip_height)?;

    Ok((tip_height, tip_hash))
}

/// Recovers from a chain reorg detected at `at_height` (the height whose linkage
/// contradicts our stored history) by rewinding the wallet and block cache to
/// `requested` (typically `at_height - REORG_REWIND_MARGIN`).
///
/// This mirrors the audited zecd implementation: `truncate_to_height` can only
/// rewind to a height carrying a note-commitment-tree checkpoint, so if
/// `requested` has none we retry at `at_height - 2` (strictly below the stale
/// block at `at_height - 1`, which also guarantees forward progress). If even
/// that has no checkpoint the reorg is deeper than our rewindable history and we
/// return an actionable "reset the wallet" error rather than silently wedging.
fn rewind<P: Parameters + zip315::Parameters>(
    db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
    db_cache: &mut FsBlockDb,
    fsblockdb_root: &Path,
    at_height: BlockHeight,
    requested: BlockHeight,
    chain_tip: BlockHeight,
) -> Result<(), anyhow::Error> {
    // Rewind the wallet, retrying shallower if `requested` has no checkpoint.
    // `truncate_to_height` returns the height it actually rewound to (the
    // nearest valid checkpoint at or below the request).
    let rewind_height = match db_data.truncate_to_height(requested) {
        Ok(h) => h,
        Err(SqliteClientError::RequestedRewindInvalid { .. }) => {
            let bound = at_height.saturating_sub(2);
            match db_data.truncate_to_height(bound) {
                Ok(h) => {
                    info!("Requested rewind to {requested} had no checkpoint; rewound to {h}");
                    h
                }
                Err(SqliteClientError::RequestedRewindInvalid { .. }) => {
                    return Err(anyhow!(
                        "unrecoverable reorg at {at_height}: no note-commitment-tree \
                         checkpoint with a scanned block exists below the conflict \
                         (requested rewind to {requested}); reset the wallet to resync \
                         from its birthday"
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) => return Err(e.into()),
    };

    // Delete cached compact-block files above the rewind height, then truncate
    // the block metadata to match.
    delete_block_files_above(fsblockdb_root, rewind_height);
    db_cache
        .truncate_to_height(rewind_height)
        .map_err(|e| anyhow!("{:?}", e))?;

    // Re-apply the chain tip. `truncate_to_height` trims the scan queue down to
    // the rewound height, so without this the wallet would believe it has
    // nothing left to scan and would stop at the rewind height instead of
    // re-scanning the replacement chain up to the tip.
    db_data.update_chain_tip(chain_tip)?;

    Ok(())
}

/// Deletes cached compact-block files whose height is above `height`, tolerating
/// files that are already gone.
///
/// We enumerate the blocks directory directly rather than using
/// `FsBlockDb::with_blocks`, because that opens each block file and would fail on
/// any file already deleted after scanning — the common case when rewinding
/// while fully synced, where the metadata outlives the file. Files are named
/// `<height>-<hash>-compactblock`, so the height is the leading component.
fn delete_block_files_above(fsblockdb_root: &Path, height: BlockHeight) {
    let Ok(entries) = std::fs::read_dir(get_blocks_dir(fsblockdb_root)) else {
        return;
    };
    for entry in entries.flatten() {
        let file_height = entry
            .file_name()
            .to_str()
            .and_then(|n| n.split('-').next())
            .and_then(|h| h.parse::<u32>().ok());
        if file_height.is_some_and(|h| h > u32::from(height)) {
            // Best-effort: a missing file has already served our purpose.
            if let Err(e) = std::fs::remove_file(entry.path())
                && e.kind() != std::io::ErrorKind::NotFound
            {
                error!("Failed to delete cached block {:?}: {}", entry.path(), e);
            }
        }
    }
}

/// Downloads the blocks of a scan range to the block cache.
///
/// # Preconditions
/// The block cache directory exists.
///
/// # Inputs
/// - `client`: the connection to the server.
/// - `fsblockdb_root`: the directory that contains the block cache.
/// - `db_cache`: the metadata database of the block cache.
/// - `scan_range`: the blocks to download.
/// - `tui_handle`: the display that shows the progress, if there is one.
///
/// # Outputs
/// The metadata of each downloaded block. Returns an error if the request fails, or if the
/// function cannot write to the block cache.
///
/// # Side effects
/// Sends one request to the server. Writes one file for each block, and then writes the metadata
/// of all blocks. If the caller drops the future early, the files stay without metadata. The next
/// download of the same blocks replaces the files.
async fn download_blocks(
    client: &mut CompactTxStreamerClient<Channel>,
    fsblockdb_root: &Path,
    db_cache: &FsBlockDb,
    scan_range: &ScanRange,
    #[cfg(feature = "tui")] tui_handle: Option<&defrag::AppHandle>,
) -> Result<Vec<BlockMeta>, anyhow::Error> {
    info!("Fetching {}", scan_range);
    #[cfg(feature = "tui")]
    if let Some(handle) = tui_handle {
        handle.set_fetching_range(Some(scan_range.block_range().clone()));
    }
    let mut start = service::BlockId::default();
    start.height = scan_range.block_range().start.into();
    let mut end = service::BlockId::default();
    end.height = (scan_range.block_range().end - 1).into();
    let range = service::BlockRange {
        start: Some(start),
        end: Some(end),
        pool_types: Default::default(),
    };
    let block_meta_stream = client
        .get_block_range(range)
        .await
        .map_err(anyhow::Error::from)?
        .into_inner()
        .and_then(|block| async move {
            let (sapling_outputs_count, orchard_actions_count) = block
                .vtx
                .iter()
                .map(|tx| (tx.outputs.len() as u32, tx.actions.len() as u32))
                .fold((0, 0), |(acc_sapling, acc_orchard), (sapling, orchard)| {
                    (acc_sapling + sapling, acc_orchard + orchard)
                });

            let meta = BlockMeta {
                height: block.height(),
                block_hash: block.hash(),
                block_time: block.time,
                sapling_outputs_count,
                orchard_actions_count,
            };

            let encoded = block.encode_to_vec();
            let mut block_file = File::create(get_block_path(fsblockdb_root, &meta)).await?;
            block_file.write_all(&encoded).await?;
            // Without a flush, the write can still be pending when the scanner reads the file.
            block_file.flush().await?;

            #[cfg(feature = "tui")]
            if let Some(handle) = tui_handle {
                handle.set_fetched(block.height());
            }

            Ok(meta)
        });
    let block_meta: Vec<BlockMeta> = block_meta_stream.try_collect().await?;

    db_cache
        .write_block_metadata(&block_meta)
        .map_err(error::Error::from)?;

    #[cfg(feature = "tui")]
    if let Some(handle) = tui_handle {
        handle.set_fetching_range(None);
    }
    Ok(block_meta)
}

/// The server gave a block whose previous-block hash has the wrong length.
#[derive(Debug, thiserror::Error)]
#[error("the server gave a previous-block hash of {length} bytes for the block at height {height}")]
struct PrevHashLength {
    height: BlockHeight,
    length: usize,
}

/// Gets the chain state from which to scan the block after `block_height`.
///
/// # Preconditions
/// None.
///
/// # Inputs
/// - `client`: the connection to the server.
/// - `params`: the network that the server follows.
/// - `block_height`: the height of the last block before the scan range.
///
/// # Outputs
/// The hash and the note commitment trees of the chain as of the block at `block_height`.
/// Returns an error if a request to the server fails, or if the response of the server is
/// malformed.
///
/// # Side effects
/// Sends one request to the server. The request shows `block_height` to the server.
async fn download_chain_state<P: Parameters>(
    client: &mut CompactTxStreamerClient<Channel>,
    params: &P,
    block_height: BlockHeight,
) -> Result<ChainState, anyhow::Error> {
    // The server gives no tree state for a block below Sapling activation, which includes
    // the genesis block. The note commitment trees are empty there, so the wallet builds
    // the chain state itself. The next block names the hash of the block at `block_height`.
    if !params.is_nu_active(NetworkUpgrade::Sapling, block_height) {
        let next_height = block_height + 1;
        let next = client
            .get_block(BlockId {
                height: next_height.into(),
                hash: vec![],
            })
            .await?
            .into_inner();
        let block_hash = BlockHash::try_from_slice(&next.prev_hash).ok_or(PrevHashLength {
            height: next_height,
            length: next.prev_hash.len(),
        })?;
        return Ok(ChainState::empty(block_height, block_hash));
    }

    let tree_state = client
        .get_tree_state(BlockId {
            height: block_height.into(),
            hash: vec![],
        })
        .await?;

    Ok(tree_state.into_inner().to_chain_state()?)
}

fn delete_cached_blocks(fsblockdb_root: &Path, block_meta: Vec<BlockMeta>) -> JoinHandle<()> {
    let fsblockdb_root = fsblockdb_root.to_owned();
    tokio::spawn(async move {
        for meta in block_meta {
            if let Err(e) = tokio::fs::remove_file(get_block_path(&fsblockdb_root, &meta)).await {
                // A file already removed (e.g. by a reorg rewind that deleted the
                // orphaned suffix) is not an error worth reporting.
                if e.kind() != std::io::ErrorKind::NotFound {
                    error!("Failed to remove {:?}: {}", meta, e);
                }
            }
        }
    })
}

/// Scans the given block range and checks for scanning errors that indicate the wallet's
/// chain tip is out of sync with blockchain history.
///
/// Returns `true` if scanning these blocks materially changed the suggested scan ranges.
#[allow(clippy::too_many_arguments)]
fn scan_blocks<P: Parameters + zip315::Parameters + Send + 'static>(
    params: &P,
    fsblockdb_root: &Path,
    db_cache: &mut FsBlockDb,
    db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
    initial_chain_state: &ChainState,
    scan_range: &ScanRange,
    #[cfg(feature = "tui")] tui_handle: Option<&defrag::AppHandle>,
    chain_tip: BlockHeight,
) -> Result<bool, anyhow::Error> {
    info!("Scanning {}", scan_range);
    #[cfg(feature = "tui")]
    if let Some(handle) = tui_handle {
        handle.set_scanning_range(Some(scan_range.block_range().clone()));
    }
    let scan_result = scan_cached_blocks(
        params,
        db_cache,
        db_data,
        scan_range.block_range().start,
        initial_chain_state,
        scan_range.len(),
    );
    #[cfg(feature = "tui")]
    if let Some(handle) = tui_handle {
        handle.set_scanning_range(None);
        handle.set_wallet_summary(db_data.get_wallet_summary(ConfirmationsPolicy::default())?);
    }

    match scan_result {
        Err(ChainError::Scan(err)) if err.is_continuity_error() => {
            // Pick a height to rewind to, which must be at least one block before the
            // height at which the error occurred, but may be an earlier height determined
            // based on heuristics such as the platform, available bandwidth, size of
            // recent CompactBlocks, etc.
            let rewind_height = err.at_height().saturating_sub(REORG_REWIND_MARGIN);
            info!(
                "Chain reorg detected at {}, rewinding to {} (scan error: {:?})",
                err.at_height(),
                rewind_height,
                err,
            );

            rewind(
                db_data,
                db_cache,
                fsblockdb_root,
                err.at_height(),
                rewind_height,
                chain_tip,
            )?;

            // The database was truncated, invalidating prior suggested ranges.
            Ok(true)
        }
        Ok(_) => {
            if let Some(summary) = db_data.get_wallet_summary(ConfirmationsPolicy::MIN)? {
                info!(
                    "Scan complete for range {}; progress is {}/{}",
                    scan_range,
                    summary.progress().scan().numerator()
                        + summary.progress().recovery().map_or(0, |p| *p.numerator()),
                    summary.progress().scan().denominator()
                        + summary
                            .progress()
                            .recovery()
                            .map_or(0, |p| *p.denominator()),
                )
            }

            // If scanning these blocks caused a suggested range to be added that has a
            // higher priority than the current range, invalidate the current ranges.
            let latest_ranges = db_data.suggest_scan_ranges()?;
            #[cfg(feature = "tui")]
            if let Some(handle) = tui_handle
                && handle.set_scan_ranges(&latest_ranges, chain_tip)
            {
                // TUI exited.
                return Ok(false);
            }

            Ok(if let Some(range) = latest_ranges.first() {
                range.priority() > scan_range.priority()
            } else {
                false
            })
        }
        Err(e) => Err(anyhow!("{:?}", e)),
    }
}

/// Refreshes the given account's view of UTXOs that exist starting at the given height.
///
/// ## Note about UTXO tracking
///
/// (Extracted from [a comment in the Android SDK].)
///
/// We no longer clear UTXOs here, as `WalletDb::put_received_transparent_utxo` now uses
/// an upsert instead of an insert. This means that now-spent UTXOs would previously have
/// been deleted, but now are left in the database (like shielded notes).
///
/// Due to the fact that the `lightwalletd` query only returns _current_ UTXOs, we don't
/// learn about recently-spent UTXOs here, so the transparent balance does not get updated
/// here.
///
/// Instead, when a received shielded note is "enhanced" by downloading the full
/// transaction, we mark any UTXOs spent in that transaction as spent in the database.
/// This relies on two current properties:
/// - UTXOs are only ever spent in shielding transactions.
/// - At least one shielded note from each shielding transaction is always enhanced.
///
/// However, for greater reliability, we may want to alter the Data Access API to support
/// "inferring spentness" from what is _not_ returned as a UTXO, or alternatively fetch
/// TXOs from `lightwalletd` instead of just UTXOs.
///
/// [a comment in the Android SDK]: https://github.com/Electric-Coin-Company/zcash-android-wallet-sdk/blob/855204fc8ae4057fdac939f98df4aa38c8e662f1/sdk-lib/src/main/java/cash/z/ecc/android/sdk/block/processor/CompactBlockProcessor.kt#L979-L991
async fn refresh_utxos<P: Parameters + zip315::Parameters>(
    params: &P,
    client: &mut CompactTxStreamerClient<Channel>,
    db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
    account_id: AccountUuid,
    start_height: BlockHeight,
) -> Result<(), anyhow::Error> {
    // The server finds the coins of each receiver by the address that the wallet looks up for
    // it: a transparent address for a legacy receiver, and the post-quantum-only Unified
    // Address for a post-quantum receiver.
    let receivers: std::collections::HashMap<String, zcash_keys::address::TransparentReceiver> =
        db_data
            .get_transparent_receivers(account_id, true, true)?
            .into_keys()
            .map(|receiver| {
                (
                    zcash_keys::address::Address::from(receiver)
                        .to_zcash_address(params)
                        .encode(),
                    receiver,
                )
            })
            .collect();

    if receivers.is_empty() {
        return Ok(());
    }

    let request = service::GetAddressUtxosArg {
        addresses: receivers.keys().cloned().collect(),
        start_height: start_height.into(),
        max_entries: 0,
    };

    if request.addresses.is_empty() {
        info!("{:?} has no transparent receivers", account_id);
    } else {
        client
            .get_address_utxos_stream(request)
            .await?
            .into_inner()
            .map_err(anyhow::Error::from)
            .and_then(|reply| {
                let receivers = &receivers;
                async move {
                    let outpoint =
                        OutPoint::new(reply.txid[..].try_into()?, reply.index.try_into()?);
                    let value = Zatoshis::from_nonnegative_i64(reply.value_zat)?;
                    let height = Some(BlockHeight::from(u32::try_from(reply.height)?));
                    // A UTXO fetched from lightwalletd carries no wallet-account context; the
                    // wallet associates it on store.
                    match receivers.get(&reply.address).and_then(|r| r.zip273()) {
                        Some(pq) => Ok(WalletTransparentOutput::from_pq_coin(
                            outpoint,
                            zcash_keys::keys::zip273::receiver_output(pq, value),
                            height,
                            None,
                            None,
                            None,
                        )),
                        None => WalletTransparentOutput::from_parts(
                            outpoint,
                            TxOut::new(value, Script(script::Code(reply.script))),
                            height,
                            None,
                            None,
                            None,
                        )
                        .ok_or(anyhow!(
                            "Received UTXO that doesn't correspond to a valid P2PKH or P2SH address"
                        )),
                    }
                }
            })
            .try_for_each(|output| {
                let res = db_data.put_received_transparent_utxo(&output).map(|_| ());
                async move { res.map_err(anyhow::Error::from) }
            })
            .await?;
    }

    Ok(())
}

// `Tui::new` needs a terminal, which a test run may not have.
#[cfg(all(test, not(feature = "tui")))]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::{
        config::WalletConfig,
        data::{Network, init_dbs},
        remote::{
            ConnectionMode, Servers,
            testing::{Response, StalledServer},
        },
    };

    #[tokio::test]
    async fn when_the_user_requests_shutdown_during_a_stalled_request_sync_returns() {
        let wallet = tempfile::tempdir().unwrap();
        let wallet_dir = Some(wallet.path().to_str().unwrap().to_owned());
        init_dbs(Network::Main, wallet_dir.as_ref()).unwrap();
        WalletConfig::init_without_mnemonic(
            wallet_dir.as_ref(),
            BlockHeight::from_u32(500_000),
            Network::Main,
        )
        .unwrap();

        let server = StalledServer::start(Response::Nothing).await;
        let command = Command {
            connection: ConnectionArgs {
                server: Servers::parse(&server.address).unwrap(),
                connection: ConnectionMode::Direct,
                disable_tor: false,
            },
            enhance: false,
        };
        let (signal_tx, signal_rx) = tokio::sync::oneshot::channel();
        let request_shutdown = async {
            server.request_received.await.unwrap();
            signal_tx.send(()).unwrap();
        };

        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                command.run(ShutdownListener::from_signal(signal_rx), wallet_dir),
                request_shutdown,
            )
        })
        .await
        .expect("sync returns soon after the shutdown request");
        result.unwrap();
    }
}
