use anyhow::anyhow;
use clap::Args;
use pczt::{
    Pczt,
    roles::{low_level_signer, signer::EffectsOnly},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, stdin, stdout};
use zcash_primitives::transaction::sighash::{PrecomputedSighashData, SignableInput};
use zcash_protocol::PoolType;

// Options accepted for the `pczt update-with-signature` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The pool that the signature is for.
    #[arg(value_parser = parse_pool_type)]
    pool: PoolType,

    /// The index of the transparent input or shielded spend that the signature is for.
    index: usize,

    /// The hex-encoded signature.
    signature: String,
}

impl Command {
    pub(crate) async fn run(self) -> anyhow::Result<()> {
        let sig_bytes = hex::decode(self.signature)?;

        let mut buf = vec![];
        stdin().read_to_end(&mut buf).await?;

        let pczt = Pczt::parse(&buf).map_err(|e| anyhow!("Failed to read PCZT: {:?}", e))?;

        let context = pczt
            .transparent_signing_context()
            .map_err(|error| anyhow!("{error:?}"))?;
        let tx_data = pczt.clone().into_effects().map_err(|e| anyhow!("{e:?}"))?;
        let sighash_data = PrecomputedSighashData::new_zip244_with_context(tx_data, &(), &context)
            .map_err(|e| anyhow!("{e}"))?;

        let signer = low_level_signer::Signer::new(pczt);

        let signer = match self.pool {
            PoolType::Transparent => add_transparent(signer, &sighash_data, self.index, sig_bytes),
            PoolType::SAPLING => Err(anyhow!("TODO: Maybe support this")),
            PoolType::ORCHARD => Err(anyhow!("TODO: Maybe support this")),
            // Ironwood spends are Orchard-shaped; signing support here is stubbed for
            // both, pending shielded-signing support in general.
            PoolType::IRONWOOD => Err(anyhow!("TODO: Maybe support this")),
        }
        .map_err(|e| anyhow!("{e:?}"))?;

        let pczt = signer.finish();

        let pczt_bytes = pczt
            .serialize()
            .map_err(|e| anyhow!("Failed to serialize PCZT: {:?}", e))?;
        stdout().write_all(&pczt_bytes).await?;

        Ok(())
    }
}

fn parse_pool_type(s: &str) -> anyhow::Result<PoolType> {
    match s {
        "transparent" => Ok(PoolType::Transparent),
        "sapling" => Ok(PoolType::SAPLING),
        "orchard" => Ok(PoolType::ORCHARD),
        _ => Err(anyhow!(
            "Invalid pool type '{s}', must be one of ['transparent', 'sapling', 'orchard']"
        )),
    }
}

fn add_transparent(
    signer: low_level_signer::Signer,
    sighash_data: &PrecomputedSighashData<EffectsOnly>,
    index: usize,
    sig_bytes: Vec<u8>,
) -> anyhow::Result<low_level_signer::Signer> {
    // Signature has to have the SighashType appended to it.
    let (sighash_type, sig_der) = sig_bytes
        .split_last()
        .ok_or_else(|| anyhow!("Invalid signature bytes"))?;
    let sig = secp256k1::ecdsa::Signature::from_der(sig_der)
        .map_err(|_| anyhow!("Invalid signature bytes"))?;

    let mut found = false;

    let signer = signer
        .sign_transparent_with(|_, bundle, _| {
            if let Some(input) = bundle.inputs_mut().get_mut(index) {
                found = true;
                if *sighash_type != input.sighash_type().encode() {
                    return Err(TempError::Parser(
                        transparent::pczt::ParseError::InvalidSighashType,
                    ));
                }
                input.try_append_signature_with_sighash_policy(
                    index,
                    |input| {
                        sighash_data
                            .signature_hash(&SignableInput::Transparent(input))
                            .map(|digest| *digest.as_ref())
                            .map_err(TempError::Sighash)
                    },
                    sig,
                    transparent::sighash::SighashPolicy::ALL_ONLY,
                )?;
            }
            Ok::<_, TempError>(())
        })
        .map_err(|e| anyhow!("{e:?}"))?;

    if found {
        Ok(signer)
    } else {
        Err(anyhow!("No inputs matched the given derivation path"))
    }
}

#[allow(unused)]
#[derive(Debug)]
enum TempError {
    Parser(transparent::pczt::ParseError),
    Signer(transparent::pczt::SignerError),
    Sighash(zcash_primitives::transaction::sighash::SighashError),
}

impl From<transparent::pczt::ParseError> for TempError {
    fn from(e: transparent::pczt::ParseError) -> Self {
        Self::Parser(e)
    }
}

impl From<transparent::pczt::SignerError> for TempError {
    fn from(e: transparent::pczt::SignerError) -> Self {
        Self::Signer(e)
    }
}
