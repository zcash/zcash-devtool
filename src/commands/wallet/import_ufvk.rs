use anyhow::anyhow;
use clap::Args;

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_address::unified::{self, Encoding};
use zcash_client_backend::{
    data_api::{AccountPurpose, WalletWrite, Zip32Derivation},
    proto::service,
};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_protocol::consensus;
use zip32::fingerprint::SeedFingerprint;

use crate::{data::Network, parse_hex, remote::ConnectionArgs, wallet_db::open_wallet_db};

// Options accepted for the `import-ufvk` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// A name for the account
    #[arg(long)]
    name: String,

    /// The Unified Full Viewing Key to import
    ufvk: String,

    /// The UFVK's birthday
    birthday: u32,

    /// Hex encoding of the ZIP 32 fingerprint for the seed from which the UFVK was derived
    #[arg(long)]
    #[arg(value_parser = parse_hex)]
    seed_fingerprint: Option<std::vec::Vec<u8>>,

    /// ZIP 32 account index corresponding to the UFVK
    #[arg(long)]
    hd_account_index: Option<u32>,

    #[command(flatten)]
    connection: ConnectionArgs,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let (network, _revision, ufvk) = unified::Ufvk::decode(&self.ufvk)?;
        let ufvk = UnifiedFullViewingKey::parse(&ufvk).map_err(|e| anyhow!("{e}"))?;

        let params = match network {
            consensus::NetworkType::Main => Network::Main,
            consensus::NetworkType::Test => Network::Test,
            #[cfg(feature = "regtest_support")]
            consensus::NetworkType::Regtest => Network::default_regtest(),
            #[cfg(not(feature = "regtest_support"))]
            consensus::NetworkType::Regtest => {
                return Err(anyhow!(
                    "UFVK is for regtest, which requires the `regtest_support` feature"
                ));
            }
        };

        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;

        // Construct an `AccountBirthday` for the account's birthday.
        let birthday = {
            let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;

            let tip_height = client
                .get_latest_block(service::ChainSpec::default())
                .await?
                .get_ref()
                .height
                .try_into()
                .expect("block heights must fit into u32");

            super::init::Command::get_wallet_birthday(
                client,
                &params,
                self.birthday.into(),
                Some(tip_height),
            )
            .await?
        };

        let purpose = match (self.seed_fingerprint, self.hd_account_index) {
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

        // Import the UFVK.
        db_data.import_account_ufvk(&self.name, &ufvk, &birthday, purpose, None)?;

        Ok(())
    }
}
