use std::collections::BTreeSet;

use anyhow::anyhow;
use clap::Args;
use futures_util::StreamExt;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tonic::{Code, transport::Channel};
use tracing::info;
use zcash_client_backend::{
    data_api::{
        TransactionDataRequest, TransactionStatus, WalletRead, WalletWrite,
        wallet::decrypt_and_store_transaction,
    },
    proto::service::{
        self, BlockRange, RawTransaction, compact_tx_streamer_client::CompactTxStreamerClient,
    },
};
use zcash_client_sqlite::{WalletDb, util::SystemClock};
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    zip315,
};

use crate::{config::get_wallet_network, remote::ConnectionArgs, wallet_db::open_wallet_db};

// Options accepted for the `enhance` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// Enhance only this transaction, instead of the transactions that the wallet has
    /// outstanding data requests for.
    ///
    /// The command fetches the transaction from the server, decrypts it with every viewing
    /// key that the wallet holds, and stores it, even if the wallet did not ask for it.
    #[arg(long)]
    #[arg(value_parser = TxId::from_hex)]
    txid: Option<TxId>,

    #[command(flatten)]
    connection: ConnectionArgs,
}

fn parse_raw_transaction<P: Parameters>(
    params: &P,
    chain_tip: BlockHeight,
    tx: RawTransaction,
) -> Result<(Transaction, Option<BlockHeight>), anyhow::Error> {
    let mined_height = (tx.height > 0 && tx.height <= u64::from(u32::MAX))
        .then(|| BlockHeight::from_u32(u32::try_from(tx.height).unwrap()));

    let tx = Transaction::read(
        &tx.data[..],
        // We assume unmined transactions are created with the current consensus branch ID.
        BranchId::for_height(params, mined_height.unwrap_or(chain_tip)),
    )?;

    Ok((tx, mined_height))
}

async fn fetch_transaction<P: Parameters>(
    client: &mut CompactTxStreamerClient<Channel>,
    params: &P,
    chain_tip: BlockHeight,
    txid: TxId,
) -> Result<Option<(Transaction, Option<BlockHeight>)>, anyhow::Error> {
    let request = service::TxFilter {
        hash: txid.as_ref().to_vec(),
        ..Default::default()
    };

    let raw_tx = match client.get_transaction(request).await {
        Ok(response) => Ok(Some(response.into_inner())),
        Err(status) => {
            if status.code() == Code::NotFound {
                Ok(None)
            } else {
                Err(status)
            }
        }
    }?;

    raw_tx
        .map(|raw_tx| parse_raw_transaction(params, chain_tip, raw_tx))
        .transpose()
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = get_wallet_network(wallet_dir.as_ref())?;
        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;

        // TODO:
        // - Create a shared Tor client.
        // - Create an isolated `lightwalletd` connection for each transaction.
        // - Spread transactions across all available servers.
        // - Fetch transactions in parallel, with timing noise.
        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;

        match self.txid {
            Some(txid) => enhance_transaction(&mut client, &params, &mut db_data, txid).await,
            None => run_enhance(&mut client, &params, &mut db_data).await,
        }
    }
}

/// Gets the height of the chain tip that the wallet knows.
///
/// - Preconditions: None.
/// - Inputs: `db_data` is the wallet.
/// - Outputs: the height of the chain tip. An error if the wallet has no chain height, or if
///   the wallet cannot be read.
/// - Side effects: None.
fn wallet_chain_tip<P: Parameters + zip315::Parameters + Clone>(
    db_data: &WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
) -> Result<BlockHeight, anyhow::Error> {
    db_data.chain_height()?.ok_or_else(|| {
        anyhow!("Chain height must be available to perform transaction enhancement.")
    })
}

/// Fetches one transaction and stores it in the wallet, whether or not the wallet has a data
/// request for it.
///
/// - Preconditions: None.
/// - Inputs: `client` is a connection to a lightwalletd server. `params` is the wallet's
///   network. `db_data` is the wallet. `txid` names the transaction.
/// - Outputs: `Ok(())` when the wallet has stored the transaction. An error if the wallet has
///   no chain height, if the server does not recognize `txid` or returns another error, or if
///   the wallet cannot store the transaction.
/// - Side effects: fetches the transaction from the server; stores it in the wallet; logs the
///   result. If the server does not recognize `txid`, the wallet is not changed.
async fn enhance_transaction<P: Parameters + zip315::Parameters + Clone>(
    client: &mut CompactTxStreamerClient<Channel>,
    params: &P,
    db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
    txid: TxId,
) -> Result<(), anyhow::Error> {
    let chain_tip = wallet_chain_tip(db_data)?;
    let (tx, mined_height) = fetch_transaction(client, params, chain_tip, txid)
        .await?
        .ok_or_else(|| anyhow!("The server does not recognize the txid {txid}."))?;

    decrypt_and_store_transaction(params, db_data, &tx, mined_height)?;
    match mined_height {
        Some(height) => info!("Stored tx {txid} mined in block {height}"),
        None => info!("Stored tx {txid} (no mined height reported)"),
    }

    Ok(())
}

/// Services the wallet's transaction data requests until none is left that this run has not
/// already handled.
///
/// - Preconditions: None.
/// - Inputs: `client` is a connection to a lightwalletd server. `params` is the wallet's
///   network. `db_data` is the wallet.
/// - Outputs: `Ok(())` when every request has been serviced. An error if the wallet has no
///   chain height, if the server returns an error other than "not found", or if the wallet
///   cannot store a result.
/// - Side effects: fetches transactions from the server; stores each transaction, status and
///   address history in the wallet; logs each request.
pub(crate) async fn run_enhance<P: Parameters + zip315::Parameters + Clone>(
    client: &mut CompactTxStreamerClient<Channel>,
    params: &P,
    db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
) -> Result<(), anyhow::Error> {
    let chain_tip = wallet_chain_tip(db_data)?;
    let mut satisfied_requests = BTreeSet::new();
    loop {
        let mut new_request_encountered = false;
        for data_request in db_data.transaction_data_requests()? {
            if satisfied_requests.contains(&data_request) {
                continue;
            } else {
                new_request_encountered = true;
            }

            info!("Fetching data for request {:?}", data_request);
            match &data_request {
                TransactionDataRequest::GetStatus(txid) => {
                    let status = fetch_transaction(client, params, chain_tip, *txid)
                        .await?
                        .map_or(TransactionStatus::TxidNotRecognized, |(_, mined_height)| {
                            mined_height
                                .map_or(TransactionStatus::NotInMainChain, TransactionStatus::Mined)
                        });
                    info!("Got status {:?}", status);
                    db_data.set_transaction_status(*txid, status)?;
                }
                TransactionDataRequest::Enhancement(txid) => {
                    match fetch_transaction(client, params, chain_tip, *txid).await? {
                        None => {
                            info!("Txid not recognized {:?}", txid);
                            db_data.set_transaction_status(
                                *txid,
                                TransactionStatus::TxidNotRecognized,
                            )?;
                        }
                        Some((tx, mined_height)) => {
                            info!(
                                "Enhancing tx {:?} with mined height {:?}",
                                txid, mined_height
                            );
                            decrypt_and_store_transaction(params, db_data, &tx, mined_height)?;
                        }
                    }
                }
                TransactionDataRequest::TransactionsInvolvingAddress(tia) => {
                    // The backend names the address to look up: a transparent address for
                    // a legacy receiver, or the post-quantum-only Unified Address of a
                    // post-quantum receiver.
                    let address = tia.lookup_address(params).encode();
                    let request = service::TransparentAddressBlockFilter {
                        address: address.clone(),
                        range: Some(BlockRange {
                            start: Some(service::BlockId {
                                height: u64::from(tia.block_range_start()),
                                ..Default::default()
                            }),
                            end: tia.block_range_end().map(|h| service::BlockId {
                                height: u64::from(h - 1), // `BlockRange` end is inclusive.
                                ..Default::default()
                            }),
                            pool_types: Default::default(),
                        }),
                    };

                    let mut stream = client.get_taddress_txids(request).await?.into_inner();
                    while let Some(raw_tx) = stream.next().await {
                        let (tx, mined_height) = parse_raw_transaction(params, chain_tip, raw_tx?)?;
                        info!(
                            "Found tx {:?} for address {} with mined height {:?}",
                            tx.txid(),
                            address,
                            mined_height
                        );
                        decrypt_and_store_transaction(params, db_data, &tx, mined_height)?
                    }
                }
            }

            satisfied_requests.insert(data_request);
        }

        if !new_request_encountered {
            break;
        }
    }

    Ok(())
}
