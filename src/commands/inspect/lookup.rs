use std::path::Path;

use anyhow::{Context, anyhow, ensure};
use tonic::transport::Channel;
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

    pub(crate) async fn lookup_block_hash(&mut self, candidate: [u8; 32]) -> Option<CompactBlock> {
        let request = BlockId {
            hash: candidate.into(),
            ..Default::default()
        };
        self.inner
            .get_block(request)
            .await
            .ok()
            .map(|b| b.into_inner())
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
    ) -> anyhow::Result<(Transaction, Option<BlockHeight>)> {
        let request = TxFilter {
            hash: (*candidate.as_ref()).into(),
            ..Default::default()
        };
        let response = self.inner.get_transaction(request).await?.into_inner();

        // `RawTransaction.height` has type u64 in the protobuf format, but is documented
        // as using -1 for the "not mined" sentinel. Given that we only support u32 block
        // heights, -1 in two's complement will fall outside that range.
        let mined_height = response.height.try_into().ok();

        let branch = mined_height
            .map(|height| BranchId::for_height(&self.parameters, height))
            .unwrap_or(BranchId::Nu5);
        Ok((
            read_checked_transaction(&response.data, branch, candidate)?,
            mined_height,
        ))
    }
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
