use std::path::Path;

use anyhow::{Context, anyhow, ensure};
use tonic::{Code, transport::Channel};
use zcash_client_backend::proto::{
    compact_formats::CompactBlock,
    service::{BlockId, Empty, TxFilter, compact_tx_streamer_client::CompactTxStreamerClient},
};
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, BranchId};

use crate::{data::Network, remote::ConnectionArgs};

use super::{complete, transaction::PreviousTransactions};

#[derive(Debug)]
pub(crate) struct Lightwalletd {
    inner: CompactTxStreamerClient<Channel>,
    parameters: Network,
}

impl Lightwalletd {
    pub(super) async fn connect(
        connection: &ConnectionArgs,
        expected: Option<Network>,
    ) -> anyhow::Result<Self> {
        // Custom endpoints are independent of the network passed to the server selector.
        let mut inner = connection
            .connect(expected.unwrap_or(Network::Main), None::<&Path>)
            .await?;
        let info = inner.get_lightd_info(Empty {}).await?.into_inner();
        let reported = Network::parse(&info.chain_name).map_err(|error| anyhow!(error))?;
        if let Some(expected) = expected {
            ensure!(
                reported.name() == expected.name(),
                "lightwalletd reports network {}, expected {}",
                reported.name(),
                expected.name()
            );
        }
        Ok(Self {
            inner,
            parameters: expected.unwrap_or(reported),
        })
    }

    pub(crate) async fn lookup_block_hash(
        &mut self,
        candidate: [u8; 32],
    ) -> anyhow::Result<Option<CompactBlock>> {
        let request = BlockId {
            hash: candidate.into(),
            ..Default::default()
        };
        match self.inner.get_block(request).await {
            Ok(response) => Ok(Some(response.into_inner())),
            Err(status)
                if matches!(status.code(), Code::NotFound | Code::Unimplemented)
                    || (status.code() == Code::InvalidArgument
                        && status
                            .message()
                            .contains("Block hash specifier is not yet implemented")) =>
            {
                Ok(None)
            }
            Err(status) => Err(status.into()),
        }
    }

    /// Fetches the previous transactions as a set from this server.
    pub(super) async fn lookup_prevouts(
        &mut self,
        txids: &[TxId],
    ) -> anyhow::Result<PreviousTransactions> {
        let mut previous = PreviousTransactions::new();
        for txid in txids {
            let (tx, _) = self
                .lookup_txid(*txid)
                .await
                .with_context(|| format!("could not fetch previous transaction {txid}"))?
                .with_context(|| format!("missing previous transaction {txid}"))?;
            previous.insert(*txid, tx);
        }
        Ok(previous)
    }

    pub(crate) fn network(&self) -> Network {
        self.parameters
    }

    pub(crate) async fn lookup_txid(
        &mut self,
        candidate: TxId,
    ) -> anyhow::Result<Option<(Transaction, Option<BlockHeight>)>> {
        let request = TxFilter {
            hash: (*candidate.as_ref()).into(),
            ..Default::default()
        };
        let response = match self.inner.get_transaction(request).await {
            Ok(response) => response.into_inner(),
            Err(status) if status.code() == Code::NotFound => return Ok(None),
            Err(status) => return Err(status.into()),
        };
        // The branch used to decode older transactions does not affect their txid.
        // Inspect derives the signing branch separately, using confirmed chain data or context.
        let tx = read_checked_transaction(&response.data, BranchId::Nu5, candidate)?;
        Ok(Some((tx, mined_height(response.height))))
    }
}

fn mined_height(height: u64) -> Option<BlockHeight> {
    // Lightwalletd uses 0 for mempool transactions and represents -1 for transactions
    // outside the main chain as a u64. Neither is a mined block height.
    BlockHeight::try_from(height)
        .ok()
        .filter(|height| *height != BlockHeight::from_u32(0))
}

fn read_checked_transaction(
    data: &[u8],
    branch: BranchId,
    expected: TxId,
) -> anyhow::Result<Transaction> {
    let tx = complete(data, |reader| Transaction::read(reader, branch))
        .context("lightwalletd returned invalid transaction bytes")?;
    ensure!(
        tx.txid() == expected,
        "lightwalletd returned transaction {}, expected {expected}",
        tx.txid()
    );
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unmined_lightwalletd_sentinels_are_not_block_heights() {
        assert_eq!(mined_height(0), None);
        assert_eq!(mined_height(u64::MAX), None);
        assert_eq!(mined_height(123), Some(BlockHeight::from_u32(123)));
    }

    #[test]
    fn previous_transactions_must_match_the_requested_id_and_consume_all_bytes() {
        let mut bytes = hex::decode("01000000000000000000").unwrap();
        let txid = Transaction::read(bytes.as_slice(), BranchId::Sprout)
            .unwrap()
            .txid();
        assert!(read_checked_transaction(&bytes, BranchId::Sprout, txid).is_ok());
        let wrong = TxId::from_bytes([0; 32]);
        let error = read_checked_transaction(&bytes, BranchId::Sprout, wrong).unwrap_err();
        assert!(error.to_string().contains(&format!("expected {wrong}")));

        bytes.push(0);
        let error = read_checked_transaction(&bytes, BranchId::Sprout, txid).unwrap_err();
        assert!(error.to_string().contains("invalid transaction bytes"));
    }
}
