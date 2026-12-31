use anyhow::anyhow;
use serde::Deserialize;
use transparent::{
    address::{Script, TransparentAddress},
    builder::{SpendInfo, TransparentInputInfo},
    bundle::{OutPoint, TxOut},
};
use zcash_keys::address::{Address, Receiver};
use zcash_primitives::transaction::{builder::Builder, fees::zip317};
use zcash_protocol::{PoolType, consensus, memo::MemoBytes, value::Zatoshis};
use zcash_script::script;

use crate::error;

pub(crate) fn parse_coins(s: &str) -> anyhow::Result<Vec<Coin>> {
    Ok(serde_json::from_str(s)?)
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Coin {
    txid: String,
    pub(crate) out_index: u32,
    pub(crate) value: Option<u64>,
    script_pubkey: Option<String>,
    pubkey: Option<secp256k1::PublicKey>,
    redeem_script: Option<String>,
}

impl Coin {
    /// Returns a pointer to this coin in the Zcash chain.
    pub(crate) fn outpoint(&self) -> anyhow::Result<OutPoint> {
        let hash: [u8; 32] = {
            let mut bytes = hex::decode(&self.txid)?;
            bytes.reverse();
            bytes
                .as_slice()
                .try_into()
                .map_err(|e| anyhow!("Invalid coin outpoint hash: {e}"))?
        };

        Ok(OutPoint::new(hash, self.out_index))
    }

    /// Returns the coin itself, if provided.
    pub(crate) fn coin(&self) -> anyhow::Result<Option<TxOut<Zatoshis>>> {
        self.value
            .zip(self.script_pubkey.as_ref())
            .map(|(value, script_pubkey)| {
                let value = Zatoshis::from_u64(value).map_err(|_| error::Error::InvalidAmount)?;
                let script_pubkey = Script(script::Code(hex::decode(script_pubkey)?));
                Ok(TxOut::new(value, script_pubkey))
            })
            .transpose()
    }

    /// Returns the information needed to spend this coin.
    pub(crate) fn spend_info(&self) -> anyhow::Result<SpendInfo> {
        match (&self.pubkey, &self.redeem_script) {
            (None, None) => Err(anyhow!("Missing either `pubkey` or `redeem_script")),
            (Some(_), Some(_)) => Err(anyhow!("Cannot provide both `pubkey` and `redeem_script`")),
            (Some(pubkey), None) => Ok(SpendInfo::P2pkh { pubkey: *pubkey }),
            (None, Some(script_hex)) => {
                let script_bytes = hex::decode(script_hex)?;
                let redeem_script = script::FromChain::parse(&script::Code(script_bytes))
                    .map_err(|e| anyhow!("{e:?}"))?;
                Ok(SpendInfo::P2sh { redeem_script })
            }
        }
    }
}

pub(crate) fn handle_recipient<C, T>(
    recipient: Address,
    ctx: C,
    on_transparent: impl FnOnce(TransparentAddress, C) -> anyhow::Result<T>,
    on_sapling: impl FnOnce(sapling::PaymentAddress, C) -> anyhow::Result<T>,
    on_orchard: impl FnOnce(orchard::Address, C) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    match recipient {
        Address::Sapling(payment_address) => on_sapling(*payment_address, ctx),
        Address::Transparent(transparent_address) => on_transparent(transparent_address, ctx),
        Address::Unified(unified_address) => match unified_address
            .as_understood_receivers()
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("Recipient is UA with no understood receivers"))?
        {
            Receiver::Orchard(address) => on_orchard(address, ctx),
            Receiver::Sapling(payment_address) => on_sapling(payment_address, ctx),
            Receiver::Transparent(transparent_address) => on_transparent(transparent_address, ctx),
            Receiver::Zip273(_) => Err(anyhow!("Manual PCZTs do not support post-quantum outputs")),
        },
        // Only supported inputs are transparent, so it's fine to send directly to
        // a TEX address.
        Address::Tex(p2pkh_hash) => {
            on_transparent(TransparentAddress::PublicKeyHash(p2pkh_hash), ctx)
        }
    }
}

pub(crate) fn add_inputs<P: consensus::Parameters, U: sapling::builder::ProverProgress>(
    builder: &mut Builder<P, U>,
    transparent_inputs: Vec<TransparentInputInfo<Zatoshis>>,
) -> anyhow::Result<()> {
    for input in transparent_inputs.into_iter() {
        builder.add_transparent_input(input);
    }
    Ok(())
}

pub(crate) fn add_recipient<P: consensus::Parameters, U: sapling::builder::ProverProgress>(
    builder: &mut Builder<P, U>,
    recipient: Address,
    value: Zatoshis,
    memo: Option<MemoBytes>,
) -> anyhow::Result<PoolType> {
    handle_recipient(
        recipient,
        (builder, memo),
        |to, (builder, _)| {
            builder
                .add_transparent_output(&to, value)
                .map_err(|e| anyhow!("{e}"))?;
            Ok(PoolType::LEGACY_TRANSPARENT)
        },
        |to, (builder, memo)| {
            builder.add_sapling_output::<zip317::FeeError>(
                None,
                to,
                value,
                memo.unwrap_or(MemoBytes::empty()),
            )?;
            Ok(PoolType::SAPLING)
        },
        |recipient, (builder, memo)| {
            builder.add_orchard_output::<zip317::FeeError>(
                None,
                recipient,
                value,
                memo.unwrap_or(MemoBytes::empty()),
            )?;
            Ok(PoolType::ORCHARD)
        },
    )
}
