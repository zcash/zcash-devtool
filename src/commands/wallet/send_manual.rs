//! `wallet send-manual`: builds a transaction from the inputs and outputs that the operator
//! names, bypassing the wallet backend's input selection, change strategy and proposal checks.

use clap::Args;

pub(crate) mod error;
pub(crate) mod keys;
pub(crate) mod recipient;
pub(crate) mod resolve;
pub(crate) mod settle;
pub(crate) mod shape;
pub(crate) mod spelling;

use secrecy::SecretVec;
use zcash_client_backend::data_api::{
    Account as _, InputSource, WalletCommitmentTrees, WalletRead,
};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError, wallet::commitment_tree};
use zcash_primitives::transaction::{Transaction, TxVersion, fees::zip317};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    value::Zatoshis,
};

use self::{
    error::SendManualError,
    settle::{Settlement, Totals, settle_fee, sum},
    shape::TxShape,
    spelling::{InputRef, OutputPool, OutputSpec},
};

// Options accepted for the `wallet send-manual` command
#[derive(Debug, Args)]
pub(crate) struct Command {}

impl Command {
    pub(crate) async fn run(self, _wallet_dir: Option<String>) -> anyhow::Result<()> {
        Ok(())
    }
}

/// What the operator asks `wallet send-manual` to build.
#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub(crate) inputs: Vec<InputRef>,
    pub(crate) outputs: Vec<OutputSpec>,
    pub(crate) change_pool: Option<OutputPool>,
    pub(crate) change_account: Option<AccountUuid>,
    pub(crate) change_address: Option<String>,
    pub(crate) fee: Option<Zatoshis>,
    pub(crate) anchor_height: Option<BlockHeight>,
    pub(crate) target_height: Option<BlockHeight>,
    pub(crate) expiry_height: Option<BlockHeight>,
    pub(crate) tx_version: Option<TxVersion>,
    pub(crate) zip233: Zatoshis,
}

/// A transaction with every input, output, anchor, fee and change chosen, ready to sign.
pub(crate) struct Prepared<P> {
    pub(crate) shape: TxShape<P>,
    pub(crate) settlement: Settlement,
}

/// Resolves a request against the wallet and settles its fee and change.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet; `params` is its network; `request` is the operator's request.
///
/// Outputs: the prepared transaction. The default anchor of each pool is at or below the lower
/// of the chain tip and the block before the target block. Errors:
/// [`SendManualError::ScanRequired`] when the wallet has no chain tip; the errors of input
/// resolution, recipient choice, spend data, anchor choice and fee settlement;
/// [`SendManualError::ChangeAccountWithoutSeed`] when the Orchard change pairs with a spend
/// that a change account without a key derivation would have to sign; the errors of
/// [`TxShape::populate`] for the settled transaction.
///
/// Side effects: None. The wallet is read and not written.
pub(crate) fn prepare<P, DbT>(
    db: &mut DbT,
    params: &P,
    request: &Request,
) -> Result<Prepared<P>, SendManualError>
where
    P: Parameters + Clone,
    DbT: InputSource<AccountId = AccountUuid, Error = SqliteClientError>
        + WalletRead<AccountId = AccountUuid, Error = SqliteClientError>
        + WalletCommitmentTrees<Error = commitment_tree::Error>,
{
    let chain_tip = db.chain_height()?.ok_or(SendManualError::ScanRequired)?;
    let target_height = request.target_height.unwrap_or(chain_tip + 1);
    let inputs = resolve::resolve_inputs(db, &request.inputs, target_height.into())?;
    let mut spend_data = keys::spend_data(db, &inputs)?;
    let outputs = request
        .outputs
        .iter()
        .map(|spec| recipient::plan_output(params, target_height, spec))
        .collect::<Result<Vec<_>, _>>()?;
    let change_recipient = recipient::change_recipient(
        params,
        target_height,
        db,
        &inputs,
        request.change_pool,
        request.change_account,
        request.change_address.as_deref(),
    )?;
    let change_account = match request.change_address {
        Some(_) => None,
        None => Some(
            request
                .change_account
                .map_or_else(|| recipient::default_change_account(&inputs), Ok)?,
        ),
    };
    // The change account may own no input; its key still controls the Orchard change and
    // its outgoing viewing key still encrypts the outputs.
    if let Some(account) = change_account
        && !spend_data.ufvks.contains_key(&account)
    {
        let ufvk = db
            .get_account(account)?
            .and_then(|a| a.ufvk().cloned())
            .ok_or(SendManualError::NoChangeReceiver {
                account: account.expose_uuid(),
                pool: change_recipient.pool(),
            })?;
        spend_data.ufvks.insert(account, ufvk);
    }
    let totals = Totals {
        inputs: sum(inputs.iter().map(|i| i.value))?,
        outputs: sum(outputs.iter().map(|o| o.spec.value))?,
        zip233: request.zip233,
    };
    // An anchor must be in a block below the target block.
    let anchor_search_top = chain_tip.min(target_height - 1);
    let (anchors, inputs) =
        shape::witness_inputs(db, inputs, anchor_search_top, request.anchor_height)?;
    let shape = TxShape {
        params: params.clone(),
        target_height,
        expiry_height: request.expiry_height,
        version: request.tx_version,
        anchors,
        inputs,
        spend_data,
        outputs,
        change_recipient,
        change_account,
        zip233: request.zip233,
    };
    let settlement = settle_fee(
        &totals,
        request.fee,
        || shape.zip317_fee(true),
        || shape.zip317_fee(false),
    )?;
    if let Some(account) = shape.orchard_change_account()
        && settlement.change.is_some()
        && db
            .get_account(account)?
            .is_none_or(|a| a.source().key_derivation().is_none())
    {
        return Err(SendManualError::ChangeAccountWithoutSeed {
            account: account.expose_uuid(),
        });
    }
    // Populating the settled transaction once reports the builder's refusals before signing.
    shape.populate(settlement.change)?;
    Ok(Prepared { shape, settlement })
}

/// A change output whose value is at or below the ZIP 317 marginal fee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UneconomicChange {
    pub(crate) change: Zatoshis,
    pub(crate) marginal_fee: Zatoshis,
}

impl<P: Parameters + Clone> Prepared<P> {
    /// Reports a change output that the wallet backend would classify as uneconomic.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the change value and the ZIP 317 marginal fee at the target height, when the
    /// transaction has a change output whose value is at or below that fee; `None` otherwise.
    ///
    /// Side effects: None.
    pub(crate) fn uneconomic_change(&self) -> Option<UneconomicChange> {
        let marginal_fee = zip317::marginal_fee(&self.shape.params, self.shape.target_height);
        self.settlement
            .change
            .filter(|change| *change <= marginal_fee)
            .map(|change| UneconomicChange {
                change,
                marginal_fee,
            })
    }

    /// Derives the signing keys from `seed` and returns the signed transaction.
    ///
    /// Preconditions: `db` is the wallet that [`prepare`] read.
    ///
    /// Inputs: `seed` is the wallet's seed; the provers create the Sapling proofs.
    ///
    /// Outputs: the signed transaction. Errors: those of [`keys::signing_keys`] and
    /// [`TxShape::sign`].
    ///
    /// Side effects: None.
    pub(crate) fn sign<DbT, SP, OP>(
        &self,
        db: &DbT,
        seed: &SecretVec<u8>,
        spend_prover: &SP,
        output_prover: &OP,
    ) -> Result<Transaction, SendManualError>
    where
        DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
        SP: sapling::prover::SpendProver,
        OP: sapling::prover::OutputProver,
    {
        let inputs: Vec<_> = self.shape.inputs.iter().map(|(i, _)| i.clone()).collect();
        let change_signer = self
            .settlement
            .change
            .and(self.shape.orchard_change_account());
        let keys = keys::signing_keys(
            db,
            &self.shape.params,
            seed,
            &inputs,
            &self.shape.spend_data,
            change_signer,
        )?;
        self.shape
            .sign(&self.settlement, &keys, spend_prover, output_prover)
    }
}

#[cfg(test)]
mod tests;
