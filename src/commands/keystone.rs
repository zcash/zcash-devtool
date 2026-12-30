use std::time::Duration;

use anyhow::anyhow;
use clap::{Args, Subcommand, ValueEnum};
use minicbor::data::{Int, Tag};
use qrcode::{QrCode, render::unicode};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tokio::io::{AsyncWriteExt, stdout};
use uuid::Uuid;
use zcash_address::unified::{Encoding, Ufvk};
use zcash_client_backend::data_api::Account;
use zcash_client_sqlite::{WalletDb, util::SystemClock};
use zcash_protocol::consensus::{NetworkConstants as _, NetworkType};

use crate::{ShutdownListener, config::WalletConfig, data::get_db_paths};

use super::select_account;

const ZCASH_ACCOUNTS: &str = "zcash-accounts";
/// The start of each part of the UR that holds the accounts of a hardware signer.
const UR_ZCASH_ACCOUNTS: &str = "ur:zcash-accounts";

#[cfg(feature = "pczt-qr")]
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Emulate the Keystone enrollment protocol
    Enroll(Enroll),
    /// Read the accounts that a hardware signer shows as QR codes
    ///
    /// The hardware signer shows its Zcash accounts when a wallet is connected to it. This
    /// command scans those QR codes with a camera. It prints the seed fingerprint and the
    /// viewing key of each account: the values that `wallet init-fvk` needs to make a wallet
    /// without a seed for the hardware signer.
    ReadAccounts(ReadAccounts),
}

/// The network that `keystone read-accounts` encodes a viewing key for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyNetwork {
    Main,
    Test,
    Regtest,
}

impl From<KeyNetwork> for NetworkType {
    fn from(network: KeyNetwork) -> Self {
        match network {
            KeyNetwork::Main => NetworkType::Main,
            KeyNetwork::Test => NetworkType::Test,
            KeyNetwork::Regtest => NetworkType::Regtest,
        }
    }
}

// Options accepted for the `keystone read-accounts` command
#[derive(Debug, Args)]
pub(crate) struct ReadAccounts {
    /// The duration in milliseconds to wait between scans for QR codes (default is 500)
    #[arg(long)]
    #[arg(default_value_t = 500)]
    interval: u64,

    /// Don't show the camera feed in the terminal
    #[arg(long)]
    no_preview: bool,

    /// Select the camera whose name contains this text (case-insensitive)
    #[arg(long)]
    camera: Option<String>,

    /// Also print each viewing key in the encoding of this network
    ///
    /// A hardware signer encodes a viewing key for the network that it is set to. The key
    /// of an account depends on the coin type of that network, which is 133 on Mainnet and
    /// 1 on Testnet and regtest. Use this option to make a wallet on regtest from the keys
    /// of a device that is set to Testnet. The command refuses a network with another coin
    /// type, because the device holds another key for the account on that network.
    #[arg(long, value_enum)]
    network: Option<KeyNetwork>,
}

/// A failure to read the accounts that a hardware signer shows.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReadAccountsError {
    /// The scanned data is not the CBOR encoding of an account list.
    #[error("the QR codes do not hold a Zcash account list: {0}")]
    Cbor(minicbor::decode::Error),
    /// A map or an array of the account list has no stated length.
    #[error("the account list has a map or an array without a length")]
    IndefiniteLength,
    #[error("the account list has no seed fingerprint")]
    MissingSeedFingerprint,
    #[error("the seed fingerprint has {0} bytes, not 32")]
    SeedFingerprintLength(usize),
    #[error("an account of the list has the CBOR tag {0}, not the tag of a viewing key")]
    UnexpectedTag(u64),
    #[error("an account of the list has no viewing key")]
    MissingViewingKey,
    #[error("an account of the list has no account index")]
    MissingAccountIndex,
    #[error("the account list holds no account")]
    NoAccount,
    #[error("a viewing key of the list is not a unified full viewing key: {0}")]
    ViewingKey(zcash_address::unified::ParseError),
    /// The device encoded the viewing key for a network whose coin type differs from that
    /// of the requested network, so the key is not the key of the account there.
    #[error(
        "the device gives the viewing key for {key_network:?}, whose coin type differs from that of {requested:?}, so it is not the key of the account on {requested:?}; set the device to a network with the coin type of {requested:?} and read the accounts again"
    )]
    CoinTypeMismatch {
        /// The network that the device encoded the key for.
        key_network: NetworkType,
        /// The network of `--network`.
        requested: NetworkType,
    },
}

/// Decodes the account list of a `zcash-accounts` UR.
fn decode_accounts(bytes: &[u8]) -> Result<ZcashAccounts, ReadAccountsError> {
    use ReadAccountsError as E;
    let mut d = minicbor::Decoder::new(bytes);
    let mut seed_fingerprint = None;
    let mut accounts = vec![];
    for _ in 0..d.map().map_err(E::Cbor)?.ok_or(E::IndefiniteLength)? {
        match d.u8().map_err(E::Cbor)? {
            SEED_FINGERPRINT => {
                let bytes = d.bytes().map_err(E::Cbor)?;
                seed_fingerprint = Some(
                    <[u8; 32]>::try_from(bytes)
                        .map_err(|_| E::SeedFingerprintLength(bytes.len()))?,
                );
            }
            ACCOUNTS => {
                for _ in 0..d.array().map_err(E::Cbor)?.ok_or(E::IndefiniteLength)? {
                    let tag = d.tag().map_err(E::Cbor)?.as_u64();
                    if tag != ZCASH_UNIFIED_FULL_VIEWING_KEY {
                        return Err(E::UnexpectedTag(tag));
                    }
                    let (mut ufvk, mut index, mut name) = (None, None, None);
                    for _ in 0..d.map().map_err(E::Cbor)?.ok_or(E::IndefiniteLength)? {
                        match d.u8().map_err(E::Cbor)? {
                            UFVK => ufvk = Some(d.str().map_err(E::Cbor)?.to_owned()),
                            INDEX => index = Some(d.u32().map_err(E::Cbor)?),
                            NAME => name = Some(d.str().map_err(E::Cbor)?.to_owned()),
                            _ => d.skip().map_err(E::Cbor)?,
                        }
                    }
                    accounts.push(ZcashUnifiedFullViewingKey {
                        ufvk: ufvk.ok_or(E::MissingViewingKey)?,
                        index: index.ok_or(E::MissingAccountIndex)?,
                        name,
                    });
                }
            }
            _ => d.skip().map_err(E::Cbor)?,
        }
    }
    if accounts.is_empty() {
        return Err(E::NoAccount);
    }
    Ok(ZcashAccounts {
        seed_fingerprint: seed_fingerprint.ok_or(E::MissingSeedFingerprint)?,
        accounts,
    })
}

/// Selects the viewing key for `wallet init-fvk`.
///
/// - Preconditions: None.
/// - Inputs: `ufvk` is the key from the hardware signer. `network` is the optional
///   target network from `--network`.
/// - Outputs: The original network and the key encoded for the target network.
///   Without a target, the key retains its original encoding.
///   Returns [`ReadAccountsError::ViewingKey`] for an invalid key or
///   [`ReadAccountsError::CoinTypeMismatch`] if the networks use different coin types.
/// - Side effects: None.
fn encode_for_network(
    ufvk: &str,
    network: Option<NetworkType>,
) -> Result<(NetworkType, String), ReadAccountsError> {
    let (encoded_for, _revision, key) =
        Ufvk::decode(ufvk).map_err(ReadAccountsError::ViewingKey)?;
    let Some(network) = network else {
        return Ok((encoded_for, ufvk.to_owned()));
    };
    if encoded_for.coin_type() != network.coin_type() {
        return Err(ReadAccountsError::CoinTypeMismatch {
            key_network: encoded_for,
            requested: network,
        });
    }
    Ok((encoded_for, key.encode(&network)))
}

impl ReadAccounts {
    pub(crate) async fn run(self, mut shutdown: ShutdownListener) -> Result<(), anyhow::Error> {
        eprintln!("Show the Zcash account QR codes of the hardware signer to the camera.");
        let Some(bytes) = super::pczt::qr::scan_ur(
            UR_ZCASH_ACCOUNTS,
            self.camera.as_deref(),
            self.interval,
            self.no_preview,
            &mut shutdown,
        )
        .await?
        else {
            return Ok(());
        };
        let list = decode_accounts(&bytes)?;
        let fingerprint = hex::encode(list.seed_fingerprint);
        println!("Seed fingerprint: {fingerprint}");
        for account in &list.accounts {
            let (encoded_for, key) =
                encode_for_network(&account.ufvk, self.network.map(NetworkType::from))?;
            let name = account.name.as_deref().unwrap_or("no name");
            println!("Account {} ({name}):", account.index);
            println!("  Viewing key ({encoded_for:?}): {}", account.ufvk);
            if let Some(network) = self.network {
                println!("  Viewing key ({:?}): {key}", NetworkType::from(network));
            }
            println!(
                "  To make a wallet without a seed for this account:\n    zcash-devtool wallet -w <DIR> init-fvk --name <NAME> --fvk {key} --seed-fingerprint {fingerprint} --hd-account-index {} -s <SERVER>",
                account.index
            );
        }
        Ok(())
    }
}

// Options accepted for the `keystone enroll` command
#[derive(Debug, Args)]
pub(crate) struct Enroll {
    /// The UUID of the account to enroll
    account_id: Option<Uuid>,

    /// The duration in milliseconds to wait between QR codes (default is 500)
    #[arg(long)]
    #[arg(default_value_t = 500)]
    interval: u64,
}

impl Enroll {
    pub(crate) async fn run(
        self,
        mut shutdown: ShutdownListener,
        wallet_dir: Option<String>,
    ) -> Result<(), anyhow::Error> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let (_, db_data) = get_db_paths(wallet_dir.as_ref());
        let db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;
        let account = select_account(&db_data, self.account_id)?;

        let key_derivation = account
            .source()
            .key_derivation()
            .ok_or(anyhow!("Cannot enroll account without spending key"))?;

        let mut accounts_packet = vec![];
        minicbor::encode(
            &ZcashAccounts {
                seed_fingerprint: key_derivation.seed_fingerprint().to_bytes(),
                accounts: vec![ZcashUnifiedFullViewingKey {
                    ufvk: account
                        .ufvk()
                        .ok_or(anyhow!("Cannot enroll account without UFVK"))?
                        .encode(&params)?,
                    index: key_derivation.account_index().into(),
                    name: account.name().map(String::from),
                }],
            },
            &mut accounts_packet,
        )
        .map_err(|e| anyhow!("Failed to encode accounts packet: {:?}", e))?;

        let mut encoder = ur::Encoder::new(&accounts_packet, 100, ZCASH_ACCOUNTS)
            .map_err(|e| anyhow!("Failed to build UR encoder: {e}"))?;

        let mut stdout = stdout();
        let mut interval = tokio::time::interval(Duration::from_millis(self.interval));
        loop {
            interval.tick().await;

            if shutdown.requested() {
                return Ok(());
            }

            let ur = encoder
                .next_part()
                .map_err(|e| anyhow!("Failed to encode PCZT part: {e}"))?;
            let code = QrCode::new(ur.to_uppercase())?;
            let string = code
                .render::<unicode::Dense1x2>()
                .dark_color(unicode::Dense1x2::Light)
                .light_color(unicode::Dense1x2::Dark)
                .quiet_zone(true)
                .build();

            stdout.write_all(format!("{string}\n").as_bytes()).await?;
            stdout.write_all(format!("{ur}\n\n\n\n").as_bytes()).await?;
            stdout.flush().await?;
        }
    }
}

struct ZcashAccounts {
    seed_fingerprint: [u8; 32],
    accounts: Vec<ZcashUnifiedFullViewingKey>,
}

struct ZcashUnifiedFullViewingKey {
    ufvk: String,
    index: u32,
    name: Option<String>,
}

const SEED_FINGERPRINT: u8 = 1;
const ACCOUNTS: u8 = 2;
const ZCASH_UNIFIED_FULL_VIEWING_KEY: u64 = 49203;
const UFVK: u8 = 1;
const INDEX: u8 = 2;
const NAME: u8 = 3;

impl<C> minicbor::Encode<C> for ZcashAccounts {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut minicbor::Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.map(2)?;

        e.int(Int::from(SEED_FINGERPRINT))?
            .bytes(&self.seed_fingerprint)?;

        e.int(Int::from(ACCOUNTS))?
            .array(self.accounts.len() as u64)?;
        for account in &self.accounts {
            e.tag(Tag::new(ZCASH_UNIFIED_FULL_VIEWING_KEY))?;
            ZcashUnifiedFullViewingKey::encode(account, e, _ctx)?;
        }

        Ok(())
    }
}

impl<C> minicbor::Encode<C> for ZcashUnifiedFullViewingKey {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut minicbor::Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.map(2 + u64::from(self.name.is_some()))?;

        e.int(Int::from(UFVK))?.str(&self.ufvk)?;
        e.int(Int::from(INDEX))?.u32(self.index)?;

        if let Some(name) = &self.name {
            e.int(Int::from(NAME))?.str(name)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use zcash_address::unified::{Encoding, Ufvk};
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_protocol::consensus::{MAIN_NETWORK, NetworkType, Parameters, TEST_NETWORK};

    use super::{
        ReadAccountsError, ZcashAccounts, ZcashUnifiedFullViewingKey, decode_accounts,
        encode_for_network,
    };

    /// The viewing key of account 0 of one seed on `network`, in the encoding of `network`,
    /// as a hardware signer that is set to `network` gives it.
    fn ufvk_on(network: &impl Parameters) -> String {
        UnifiedSpendingKey::from_seed(network, &[7; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .encode(network)
            .unwrap()
    }

    /// A viewing key in the Mainnet encoding, as a hardware signer gives it.
    fn mainnet_ufvk() -> String {
        ufvk_on(&MAIN_NETWORK)
    }

    fn encoded(list: &ZcashAccounts) -> Vec<u8> {
        let mut bytes = vec![];
        minicbor::encode(list, &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn an_account_list_decodes_to_what_was_encoded() {
        let list = ZcashAccounts {
            seed_fingerprint: [9; 32],
            accounts: vec![
                ZcashUnifiedFullViewingKey {
                    ufvk: mainnet_ufvk(),
                    index: 0,
                    name: Some("Keystone".into()),
                },
                ZcashUnifiedFullViewingKey {
                    ufvk: mainnet_ufvk(),
                    index: 3,
                    name: None,
                },
            ],
        };
        let decoded = decode_accounts(&encoded(&list)).unwrap();
        assert_eq!(decoded.seed_fingerprint, [9; 32]);
        assert_eq!(decoded.accounts.len(), 2);
        for (decoded, expected) in decoded.accounts.iter().zip(&list.accounts) {
            assert_eq!(decoded.ufvk, expected.ufvk);
            assert_eq!(decoded.index, expected.index);
            assert_eq!(decoded.name, expected.name);
        }
    }

    #[test]
    fn a_list_that_is_not_an_account_list_is_refused() {
        let empty = ZcashAccounts {
            seed_fingerprint: [9; 32],
            accounts: vec![],
        };
        assert!(matches!(
            decode_accounts(&encoded(&empty)),
            Err(ReadAccountsError::NoAccount)
        ));
        // A CBOR text string, not a map.
        assert!(matches!(
            decode_accounts(&[0x61, b'a']),
            Err(ReadAccountsError::Cbor(_))
        ));
        // A map with a seed fingerprint of 2 bytes.
        assert!(matches!(
            decode_accounts(&[0xa1, 0x01, 0x42, 0, 0]),
            Err(ReadAccountsError::SeedFingerprintLength(2))
        ));
    }

    #[test]
    fn read_accounts_preserves_a_testnet_key_without_a_target_network() {
        let ufvk = ufvk_on(&TEST_NETWORK);
        assert_eq!(
            encode_for_network(&ufvk, None).unwrap(),
            (NetworkType::Test, ufvk)
        );
    }

    #[test]
    fn a_testnet_viewing_key_keeps_its_items_in_the_regtest_encoding() {
        let ufvk = ufvk_on(&TEST_NETWORK);
        let (encoded_for, regtest) = encode_for_network(&ufvk, Some(NetworkType::Regtest)).unwrap();
        assert_eq!(encoded_for, NetworkType::Test);
        assert_ne!(regtest, ufvk);
        let (network, _, key) = Ufvk::decode(&regtest).unwrap();
        assert_eq!(network, NetworkType::Regtest);
        let (_, _, original) = Ufvk::decode(&ufvk).unwrap();
        assert_eq!(key, original);
        assert!(matches!(
            encode_for_network("not a key", Some(NetworkType::Regtest)),
            Err(ReadAccountsError::ViewingKey(_))
        ));
    }

    #[test]
    fn a_mainnet_viewing_key_is_not_the_key_of_the_account_on_regtest() {
        // The same seed and account give other key bytes under the coin type of Testnet
        // and regtest.
        let (_, _, mainnet_key) = Ufvk::decode(&mainnet_ufvk()).unwrap();
        let (_, _, testnet_key) = Ufvk::decode(&ufvk_on(&TEST_NETWORK)).unwrap();
        assert_ne!(mainnet_key, testnet_key);

        for network in [NetworkType::Test, NetworkType::Regtest] {
            assert!(matches!(
                encode_for_network(&mainnet_ufvk(), Some(network)),
                Err(ReadAccountsError::CoinTypeMismatch {
                    key_network: NetworkType::Main,
                    requested,
                }) if requested == network
            ));
        }
        assert!(matches!(
            encode_for_network(&ufvk_on(&TEST_NETWORK), Some(NetworkType::Main)),
            Err(ReadAccountsError::CoinTypeMismatch { .. })
        ));
        assert!(encode_for_network(&mainnet_ufvk(), Some(NetworkType::Main)).is_ok());
    }
}
