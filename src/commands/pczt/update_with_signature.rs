use anyhow::{Context, anyhow, ensure};
use clap::Args;
use pczt::{Pczt, roles::signer::Signer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, stdin, stdout};
use transparent::sighash::SighashType;
use zcash_protocol::{
    PoolType,
    consensus::{NetworkType, Parameters},
};

use crate::data::Network;

// Options accepted for the `pczt update-with-signature` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The pool that the signature is for. External signature import supports `transparent`.
    #[arg(value_parser = parse_pool_type)]
    pool: PoolType,

    /// The zero-based index of the transparent input.
    index: usize,

    /// The hex-encoded DER signature followed by the SIGHASH_ALL byte (01).
    signature: String,

    /// The network of the PCZT: "main", "test" or "regtest" (requires the `regtest_support`
    /// feature). The Signer refuses a PCZT whose coin type or recipient addresses are not of
    /// this network.
    #[arg(short, long)]
    #[arg(value_parser = Network::parse)]
    network: Network,
}

impl Command {
    pub(crate) async fn run(self) -> anyhow::Result<()> {
        let sig_bytes = hex::decode(self.signature)?;

        let mut buf = vec![];
        stdin().read_to_end(&mut buf).await?;

        let pczt = Pczt::parse(&buf).map_err(|e| anyhow!("Failed to read PCZT: {:?}", e))?;

        ensure!(
            self.pool == PoolType::LEGACY_TRANSPARENT,
            "External signature import supports transparent inputs"
        );
        let pczt = add_transparent(pczt, self.network.network_type(), self.index, &sig_bytes)?;

        let pczt_bytes = pczt
            .serialize()
            .map_err(|e| anyhow!("Failed to serialize PCZT: {:?}", e))?;
        stdout().write_all(&pczt_bytes).await?;

        Ok(())
    }
}

fn parse_pool_type(s: &str) -> anyhow::Result<PoolType> {
    match s {
        "transparent" => Ok(PoolType::LEGACY_TRANSPARENT),
        "sapling" => Ok(PoolType::SAPLING),
        "orchard" => Ok(PoolType::ORCHARD),
        _ => Err(anyhow!(
            "Invalid pool type '{s}', must be one of ['transparent', 'sapling', 'orchard']"
        )),
    }
}

fn add_transparent(
    pczt: Pczt,
    network: NetworkType,
    index: usize,
    sig_bytes: &[u8],
) -> anyhow::Result<Pczt> {
    let (sighash_type, sig_der) = sig_bytes.split_last().context("Invalid signature bytes")?;
    ensure!(
        *sighash_type == SighashType::ALL.encode(),
        "Expected a SIGHASH_ALL signature suffix"
    );
    let signature =
        secp256k1::ecdsa::Signature::from_der(sig_der).context("Invalid DER signature")?;
    // The signer's default policy also requires SIGHASH_ALL on the input itself.
    let mut signer = Signer::new(pczt, network).map_err(|error| anyhow!("{error:?}"))?;
    signer
        .append_transparent_signature(index, signature)
        .map_err(|error| anyhow!("{error:?}"))?;
    Ok(signer.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pczt::roles::{
        creator::Creator, io_finalizer::IoFinalizer, spend_finalizer::SpendFinalizer,
        updater::Updater,
    };
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use transparent::{
        address::TransparentAddress,
        bundle::{OutPoint, TxOut},
    };
    use zcash_primitives::transaction::{
        TxVersion,
        builder::{BuildConfig, Builder, BundlePadding},
        fees::zip317,
    };
    use zcash_protocol::{
        consensus::{BlockHeight, Parameters, TEST_NETWORK},
        value::Zatoshis,
    };

    #[test]
    fn imports_and_finalizes_external_p2pkh_signatures_for_v5_v6_and_v7() {
        let secret = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = secret.public_key();
        let address = TransparentAddress::from_pubkey(&public_key);
        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            let mut builder = Builder::new(
                TEST_NETWORK,
                BlockHeight::from_u32(4_726_000),
                BuildConfig::Standard {
                    sapling_anchor: None,
                    orchard_anchor: None,
                    ironwood_anchor: None,
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            builder
                .propose_version::<zip317::FeeError>(version)
                .unwrap();
            let input = TxOut::new(
                Zatoshis::from_u64(100_000).unwrap(),
                address.script().into(),
            );
            builder
                .add_transparent_p2pkh_input(public_key, OutPoint::new([2; 32], 0), input)
                .unwrap();
            builder
                .add_transparent_output(&address, Zatoshis::from_u64(98_000).unwrap())
                .unwrap();
            let parts = builder
                .build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard())
                .unwrap()
                .pczt_parts;
            let pczt = Creator::build_from_parts(parts).unwrap();
            let pczt = Updater::new(pczt)
                .unwrap()
                .update_transparent_with(|mut updater| {
                    updater.update_input_with(0, |mut input| {
                        input.set_hash160_preimage(public_key.serialize().to_vec());
                        Ok(())
                    })
                })
                .unwrap()
                .finish();
            let pczt = IoFinalizer::new(pczt)
                .finalize_io(UnwrapErr(SysRng))
                .unwrap();
            let digest = Signer::new(pczt.clone(), TEST_NETWORK.network_type())
                .unwrap()
                .transparent_sighash(0)
                .unwrap();
            let signature =
                secp256k1::ecdsa::sign(secp256k1::Message::from_digest(digest), &secret);
            let mut encoded = signature.serialize_der().to_vec();
            encoded.push(SighashType::NONE.encode());
            assert!(
                add_transparent(pczt.clone(), TEST_NETWORK.network_type(), 0, &encoded).is_err()
            );
            *encoded.last_mut().unwrap() = SighashType::ALL.encode();
            let signed = add_transparent(pczt, TEST_NETWORK.network_type(), 0, &encoded).unwrap();
            SpendFinalizer::new(signed).finalize_spends().unwrap();
        }
    }
}
