use anyhow::anyhow;
use clap::Args;

use zcash_address::unified::{Encoding, Ufvk};
use zcash_client_backend::{
    data_api::{AccountPurpose, WalletWrite, Zip32Derivation},
    proto::service,
};
use zcash_keys::{encoding::decode_extfvk_with_network, keys::UnifiedFullViewingKey};
use zcash_protocol::consensus::NetworkType;
use zip32::fingerprint::SeedFingerprint;

use crate::{
    config::WalletConfig,
    data::{Network, init_dbs},
    parse_hex,
    remote::ConnectionArgs,
};

// Options accepted for the `init-fvk` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// A name for the account
    #[arg(long)]
    name: String,

    /// Serialized full viewing key (Unified or Sapling) to initialize the wallet with
    #[arg(long)]
    fvk: String,

    /// The wallet's birthday (default is current chain height)
    #[arg(long)]
    birthday: Option<u32>,

    /// Hex encoding of the ZIP 32 fingerprint for the seed from which the UFVK was derived
    #[arg(long)]
    #[arg(value_parser = parse_hex)]
    seed_fingerprint: Option<std::vec::Vec<u8>>,

    /// ZIP 32 account index corresponding to the UFVK
    #[arg(long)]
    hd_account_index: Option<u32>,

    /// For a regtest viewing key: a TOML file that gives the validator's activation height
    /// of each network upgrade, as for `init -n regtest`. The wallet keeps these heights.
    /// Without this option, a regtest wallet uses the built-in default heights, where NU8
    /// is not active. Refused for a Mainnet or Testnet viewing key.
    #[cfg(feature = "regtest_support")]
    #[arg(long)]
    activation_heights: Option<std::path::PathBuf>,

    #[command(flatten)]
    connection: ConnectionArgs,
}

/// A wrong option of a command that creates a wallet from a key.
#[cfg(feature = "regtest_support")]
#[derive(Debug, thiserror::Error)]
enum InitFvkError {
    /// `--activation-heights` was given with a key of Mainnet or Testnet.
    #[error("--activation-heights is only valid with a regtest key")]
    ActivationHeightsNotRegtest,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let opts = self;

        let (network_type, ufvk) = Ufvk::decode(&opts.fvk)
            .map_err(anyhow::Error::new)
            .and_then(
                |(network, _revision, ufvk)| -> Result<(NetworkType, UnifiedFullViewingKey), anyhow::Error> {
                    let ufvk = UnifiedFullViewingKey::parse(&ufvk)?;
                    Ok((network, ufvk))
                },
            )
            .or_else(
                |_| -> Result<(NetworkType, UnifiedFullViewingKey), anyhow::Error> {
                    let (network, sfvk) = decode_extfvk_with_network(&opts.fvk)?;
                    let ufvk = UnifiedFullViewingKey::from_sapling_extended_full_viewing_key(sfvk)?;
                    Ok((network, ufvk))
                },
            )?;

        let network = network_of_key(
            network_type,
            #[cfg(feature = "regtest_support")]
            opts.activation_heights.as_deref(),
        )?;

        let mut client = opts
            .connection
            .connect(network, wallet_dir.as_ref())
            .await?;

        // Get the current chain height (for the wallet's birthday recover-until height).
        let chain_tip: u32 = client
            .get_latest_block(service::ChainSpec::default())
            .await?
            .into_inner()
            .height
            .try_into()
            .expect("block heights must fit into u32");

        let birthday = super::init::Command::get_wallet_birthday(
            client,
            &network,
            opts.birthday
                .unwrap_or(chain_tip.saturating_sub(100))
                .into(),
            Some(chain_tip.into()),
        )
        .await?;

        let purpose = match (opts.seed_fingerprint, opts.hd_account_index) {
            (Some(seed_fingerprint), Some(hd_account_index)) => Ok(AccountPurpose::Spending {
                derivation: Some(Zip32Derivation::new(
                    SeedFingerprint::from_bytes(
                        seed_fingerprint
                            .as_slice()
                            .try_into()
                            .map_err(|_| anyhow!("Incorrect seed_fingerprint length"))?,
                    ),
                    zip32::AccountId::try_from(hd_account_index)?,
                    None,
                )),
            }),
            (None, None) => Ok(AccountPurpose::ViewOnly),
            _ => Err(anyhow!(
                "Need either both (for spending) or neither (for view-only) of seed_fingerprint and hd_account_index"
            )),
        }?;

        // Save the wallet config to disk.
        WalletConfig::init_without_mnemonic(wallet_dir.as_ref(), birthday.height(), network)?;

        let mut wallet_db = init_dbs(network, wallet_dir.as_ref())?;
        wallet_db.import_account_ufvk(&opts.name, &ufvk, &birthday, purpose, None)?;

        Ok(())
    }
}

/// Returns the network of a wallet that a command creates from a key.
///
/// Preconditions: None.
///
/// Inputs: `network_type` is the network that the encoding of the key names;
/// `activation_heights` is the path of a regtest activation heights file, if any.
///
/// Outputs: the network. For a regtest key without `activation_heights`, the network has the
/// built-in default heights. An error if `activation_heights` is given for a key of another
/// network, if the file is not valid, or if the tool is built without regtest support.
///
/// Side effects: None.
pub(crate) fn network_of_key(
    network_type: NetworkType,
    #[cfg(feature = "regtest_support")] activation_heights: Option<&std::path::Path>,
) -> anyhow::Result<Network> {
    #[cfg(feature = "regtest_support")]
    if network_type != NetworkType::Regtest && activation_heights.is_some() {
        return Err(InitFvkError::ActivationHeightsNotRegtest.into());
    }
    match network_type {
        NetworkType::Main => Ok(Network::Main),
        NetworkType::Test => Ok(Network::Test),
        #[cfg(feature = "regtest_support")]
        NetworkType::Regtest => match activation_heights {
            Some(path) => Ok(Network::Regtest(crate::data::load_activation_heights(
                path,
            )?)),
            None => Ok(Network::default_regtest()),
        },
        #[cfg(not(feature = "regtest_support"))]
        NetworkType::Regtest => Err(anyhow!(
            "the regtest network requires the `regtest_support` feature"
        )),
    }
}
