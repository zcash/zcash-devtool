//! The output of `wallet send-manual`: a dry-run report, a file, or a broadcast.

use std::{fs::File, io::Write as _, path::Path};

use tonic::transport::Channel;
use zcash_client_backend::{
    data_api::{WalletRead, WalletWrite, wallet::decrypt_and_store_transaction},
    proto::service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
};
use zcash_client_sqlite::error::SqliteClientError;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{consensus::Parameters, value::Zatoshis};

use super::{Prepared, error::SendManualError};

/// Prints the target height, inputs, outputs, change, fee, ZIP 233 amount and anchor heights
/// of `prepared`.
///
/// Preconditions: None.
///
/// Inputs: `prepared` is the transaction that [`super::prepare`] returned.
///
/// Outputs: None.
///
/// Side effects: writes to standard output.
pub(crate) fn print_plan<P>(prepared: &Prepared<P>) {
    let shape = &prepared.shape;
    println!("Target height: {}", shape.target_height);
    for (input, _) in &shape.inputs {
        println!(
            "Input  {} ({} zat, account {})",
            input.input,
            input.value.into_u64(),
            input.account.expose_uuid()
        );
    }
    for output in &shape.outputs {
        println!("Output {} -> {} pool", output.spec, output.recipient.pool());
    }
    match prepared.settlement.change {
        Some(change) => println!(
            "Change {} zat -> {} pool",
            change.into_u64(),
            shape.change_recipient.pool()
        ),
        None => println!("Change none"),
    }
    println!("Fee {} zat", prepared.settlement.fee.into_u64());
    if shape.zip233 > Zatoshis::ZERO {
        println!("ZIP 233 amount {} zat", shape.zip233.into_u64());
    }
    for (pool, anchor) in [
        ("Sapling", shape.anchors.sapling.map(|(h, _)| h)),
        ("Orchard", shape.anchors.orchard.map(|(h, _)| h)),
        ("Ironwood", shape.anchors.ironwood.map(|(h, _)| h)),
    ] {
        if let Some(height) = anchor {
            println!("{pool} anchor height {height}");
        }
    }
}

/// Writes `tx` to a new file at `path`.
///
/// Preconditions: None.
///
/// Inputs: `tx` is the signed transaction; `path` names a file that does not exist.
///
/// Outputs: None. Errors: [`SendManualError::Io`], including when the file exists.
///
/// Side effects: creates the file and writes the serialized transaction to it. The function
/// serializes the transaction before it creates the file, so a serialization failure creates
/// no file.
pub(crate) fn write_transaction(tx: &Transaction, path: &Path) -> Result<(), SendManualError> {
    let mut bytes = vec![];
    tx.write(&mut bytes)?;
    let mut file = File::create_new(path)?;
    file.write_all(&bytes)?;
    file.flush()?;
    Ok(())
}

/// Sends `tx` to the light wallet server.
///
/// Preconditions: None.
///
/// Inputs: `client` is a connection to the server; `tx` is the signed transaction.
///
/// Outputs: None. Errors: [`SendManualError::BroadcastFailed`] when the request fails;
/// [`SendManualError::BroadcastRejected`] when the server refuses the transaction.
///
/// Side effects: one request to the server.
pub(crate) async fn broadcast(
    client: &mut CompactTxStreamerClient<Channel>,
    tx: &Transaction,
) -> Result<(), SendManualError> {
    let mut raw = service::RawTransaction::default();
    tx.write(&mut raw.data)?;
    let response = client
        .send_transaction(raw)
        .await
        .map_err(|status| SendManualError::BroadcastFailed(Box::new(status)))?
        .into_inner();
    if response.error_code != 0 {
        return Err(SendManualError::BroadcastRejected {
            code: response.error_code,
            message: response.error_message,
        });
    }
    Ok(())
}

/// Records a broadcast transaction in the wallet.
///
/// Preconditions: the server has accepted `tx`.
///
/// Inputs: `params` is the wallet's network; `db` is the wallet; `tx` is the transaction.
///
/// Outputs: None. Errors: [`SendManualError::StoreAfterBroadcast`].
///
/// Side effects: writes to the wallet. The function marks each wallet input as spent, and
/// stores each output that pays a wallet receiver.
pub(crate) fn record<P, DbT>(
    params: &P,
    db: &mut DbT,
    tx: &Transaction,
) -> Result<(), SendManualError>
where
    P: Parameters,
    DbT: WalletWrite + WalletRead<Error = SqliteClientError>,
{
    decrypt_and_store_transaction(params, db, tx, None).map_err(|e| {
        SendManualError::StoreAfterBroadcast {
            txid: tx.txid(),
            cause: Box::new(e),
        }
    })
}
