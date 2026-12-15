use std::{
    fs,
    io::Cursor,
    path::{Path, PathBuf},
};

use anyhow::{Context, anyhow, ensure};
use clap::{Args, Subcommand};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::{ExposeSecret, SecretVec};
use transparent::{
    address::TransparentAddress,
    builder::{PqInputInfo, TransparentSigningSet},
    bundle::{OutPoint, pq},
};
use uuid::Uuid;
use zcash_client_backend::{data_api::Account, proto::service};
use zcash_client_sqlite::{WalletDb, util::SystemClock};
use zcash_keys::{
    address::UnifiedAddress,
    encoding::AddressCodec,
    keys::transparent::{
        AccountPrivKey, NonHardenedChildIndex,
        pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver},
    },
};
use zcash_primitives::transaction::{
    Transaction, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters},
    value::Zatoshis,
};
use zcash_script::script;
use zip32::{AccountId, Scope, fingerprint::SeedFingerprint};

use crate::{
    commands::select_account,
    config::WalletConfig,
    data::{Network, get_db_paths},
    remote::ConnectionArgs,
};

pub(crate) mod multisig;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Derive the Testnet or regtest Bonsai-only Unified Address at a ZIP 333 key index.
    /// Reusing an index for the same account links payments to that receiver publicly.
    Address(KeyArgs),
    /// Sweep one wallet-owned legacy P2PKH output to the wallet's Bonsai address, minus the fee.
    Fund(Fund),
    /// Sweep one wallet-owned Bonsai output to a legacy transparent address, minus the fee.
    Spend(Spend),
    /// Submit a raw Bonsai v7 transaction to a Testnet or regtest lightwallet server.
    Broadcast(Broadcast),
    /// Set up a k-of-n post-quantum threshold wallet of Bonsai keys on Testnet or regtest,
    /// show its addresses, pay to it and spend from it.
    #[command(subcommand)]
    Multisig(multisig::Command),
}

#[derive(Debug, Args)]
pub(crate) struct KeyArgs {
    /// The UUID of the account, required if the wallet has more than one account.
    #[arg(long)]
    account: Option<Uuid>,
    /// The age identity file used with this wallet.
    #[arg(short, long)]
    identity: String,
    /// The external ZIP 333 key index. Record this index so you can recover the output.
    #[arg(long, default_value_t = 0)]
    key_index: u32,
}

#[derive(Debug, Args)]
struct Transfer {
    #[command(flatten)]
    key: KeyArgs,
    /// The binary-encoded transaction containing the unspent output.
    #[arg(long)]
    previous_transaction: PathBuf,
    /// The output's transaction-wide index. Legacy outputs come before Bonsai outputs.
    #[arg(long)]
    output_index: u32,
    /// The next block height on the chain where the transaction will be submitted.
    #[arg(long)]
    target_height: u32,
    /// Write the signed binary transaction to a new file for inspection or broadcast.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct Fund {
    #[command(flatten)]
    transfer: Transfer,
    /// The external BIP 44 address index of the selected P2PKH output.
    #[arg(long, default_value_t = 0)]
    transparent_index: u32,
}

#[derive(Debug, Args)]
pub(crate) struct Spend {
    #[command(flatten)]
    transfer: Transfer,
    /// The recipient's legacy transparent address on the wallet's network.
    #[arg(long)]
    address: String,
}

#[derive(Debug, Args)]
pub(crate) struct Broadcast {
    /// The signed binary transaction to submit.
    #[arg(long)]
    transaction: PathBuf,
    #[command(flatten)]
    connection: ConnectionArgs,
}

/// The option of a command that builds a transaction to also submit it, and the server
/// that receives it.
#[derive(Debug, Args)]
pub(crate) struct BroadcastArgs {
    /// Also submit the transaction to the lightwallet server, as `bonsai broadcast` does.
    /// The command still writes the transaction file. `--server` and `--connection` have
    /// no effect without this option.
    #[arg(long)]
    broadcast: bool,
    /// The server and the connection mode. Ignored without `--broadcast`.
    #[command(flatten)]
    connection: ConnectionArgs,
}

impl BroadcastArgs {
    /// Returns the connection that the user selected for the broadcast, or `None` if the
    /// user did not ask for a broadcast.
    fn target(&self) -> Option<&ConnectionArgs> {
        self.broadcast.then_some(&self.connection)
    }

    /// Submits `tx` to the lightwallet server if the user asked for a broadcast.
    ///
    /// - Inputs: `tx` is a Bonsai v7 transaction of the NU8 branch. `wallet_dir` is the
    ///   wallet whose configuration gives the network.
    /// - Outputs: an error if the user asked for a broadcast and the wallet has no
    ///   configuration, the server is on another network or branch, or the server
    ///   refuses the transaction.
    /// - Side effects: with `--broadcast`, one request to the server, and one line on the
    ///   standard error stream. Without it, none.
    pub(crate) async fn submit(
        &self,
        tx: &Transaction,
        wallet_dir: Option<&String>,
    ) -> anyhow::Result<()> {
        let Some(connection) = self.target() else {
            return Ok(());
        };
        let network = WalletConfig::read(wallet_dir)?.network();
        broadcast_transaction(tx, connection, network, wallet_dir).await?;
        eprintln!("The server accepted the transaction.");
        Ok(())
    }
}

/// A failure to load the seed of a wallet account for a Bonsai command.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum SeedError {
    /// The wallet is a Mainnet wallet.
    #[error("the experimental Bonsai commands require a Testnet or regtest wallet")]
    MainnetWallet,
    /// The selected wallet account is not derived from a seed.
    #[error("the selected wallet account is not derived from a seed")]
    AccountWithoutSeed,
    /// The wallet holds no seed.
    #[error("the wallet holds no seed")]
    WalletWithoutSeed,
    /// The seed of the wallet is not the seed of the selected wallet account.
    #[error("the wallet seed is not the seed of the selected wallet account")]
    SeedAccountMismatch,
}

/// The seed of a Testnet or regtest wallet, checked against the selected wallet account.
struct WalletSeed {
    network: Network,
    /// The ZIP 32 account index of the selected wallet account.
    account: AccountId,
    fingerprint: SeedFingerprint,
    seed: SecretVec<u8>,
}

/// Loads the seed of the wallet account `account` (or of the only account), decrypted
/// with the age identity file `identity`.
///
/// The single-key commands and the multisig commands both use this function, so that one
/// place holds the Mainnet refusal and the check of the seed against the account.
fn load_wallet_seed(
    account: Option<Uuid>,
    identity: &str,
    wallet_dir: Option<&String>,
) -> anyhow::Result<WalletSeed> {
    let mut config = WalletConfig::read(wallet_dir)?;
    let network = config.network();
    if network.network_type() == NetworkType::Main {
        return Err(SeedError::MainnetWallet.into());
    }
    let (_, path) = get_db_paths(wallet_dir);
    let wallet = WalletDb::for_path(path, network, SystemClock, UnwrapErr(SysRng))?;
    let account = select_account(&wallet, account)?;
    let derivation = account
        .source()
        .key_derivation()
        .ok_or(SeedError::AccountWithoutSeed)?;
    let identities = age::IdentityFile::from_file(identity.to_owned())?.into_identities()?;
    let seed = config
        .decrypt_seed(identities.iter().map(|identity| identity.as_ref() as _))?
        .ok_or(SeedError::WalletWithoutSeed)?;
    if SeedFingerprint::from_seed(seed.expose_secret()).as_ref()
        != Some(derivation.seed_fingerprint())
    {
        return Err(SeedError::SeedAccountMismatch.into());
    }
    Ok(WalletSeed {
        network,
        account: derivation.account_index(),
        fingerprint: *derivation.seed_fingerprint(),
        seed,
    })
}

impl KeyArgs {
    fn load(
        &self,
        wallet_dir: Option<&String>,
    ) -> anyhow::Result<(Network, AccountId, SecretVec<u8>)> {
        let wallet = load_wallet_seed(self.account, &self.identity, wallet_dir)?;
        Ok((wallet.network, wallet.account, wallet.seed))
    }

    fn origin(&self, network: Network, account: AccountId) -> anyhow::Result<PqKeyOrigin> {
        Ok(PqKeyOrigin::zip333(
            network.network_type(),
            account,
            Scope::External,
            PqKeyIndex::from_u32(self.key_index)
                .context("ZIP 333 key index must be smaller than 2^31")?,
            pq::Scheme::BONSAI,
            pq::bonsai::KeyMode::default(),
        ))
    }
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        match self {
            Self::Address(key) => {
                let (network, account, seed) = key.load(wallet_dir.as_ref())?;
                let key = SeedPqSigner::new(seed)?.public_key(&key.origin(network, account)?)?;
                println!(
                    "{}",
                    UnifiedAddress::from_pq_p2sh_receiver(None, pq_receiver(&key), None, None)
                        .encode(&network)
                );
                Ok(())
            }
            Self::Fund(command) => command.run(wallet_dir.as_ref()),
            Self::Spend(command) => command.run(wallet_dir.as_ref()),
            Self::Broadcast(command) => command.run(wallet_dir.as_ref()).await,
            Self::Multisig(command) => command.run(wallet_dir).await,
        }
    }
}

impl Fund {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let (network, account, seed) = self.transfer.key.load(wallet_dir)?;
        let address_index = NonHardenedChildIndex::from_index(self.transparent_index)
            .context("Transparent address index must be smaller than 2^31")?;
        let account_key = AccountPrivKey::from_seed(&network, seed.expose_secret(), account)?;
        let key = account_key.derive_external_secret_key(address_index)?;
        let mut signing_set = TransparentSigningSet::new();
        let pubkey = signing_set.add_key(key);
        let origin = self.transfer.key.origin(network, account)?;
        let signer = SeedPqSigner::new(seed)?;
        let pq_pubkey = signer.public_key(&origin)?;
        let previous = read_transaction(&self.transfer.previous_transaction)?;
        let coin = previous
            .transparent_bundle()
            .and_then(|bundle| bundle.vout().get(self.transfer.output_index as usize))
            .context("The selected output is not a legacy transparent output")?;
        let outpoint = OutPoint::new(*previous.txid().as_ref(), self.transfer.output_index);
        let receiver = pq_receiver(&pq_pubkey);
        self.transfer.build(
            network,
            coin.value(),
            &signing_set,
            &signer,
            |builder, value| {
                builder.add_transparent_p2pkh_input(pubkey, outpoint.clone(), coin.clone())?;
                builder.add_transparent_pq_output(pq::Output::new(
                    value,
                    pq::Scheme::from_byte(receiver.scheme().to_u8()),
                    pq::Commitment::from_bytes(*receiver.commitment()),
                ));
                Ok(())
            },
        )
    }
}

impl Spend {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let (network, account, seed) = self.transfer.key.load(wallet_dir)?;
        let destination = TransparentAddress::decode(&network, &self.address)
            .map_err(|error| anyhow!("Invalid legacy transparent recipient: {error}"))?;
        let origin = self.transfer.key.origin(network, account)?;
        let previous = read_transaction(&self.transfer.previous_transaction)?;
        self.build(
            network,
            destination,
            SeedPqSigner::new(seed)?,
            origin,
            &previous,
        )
    }

    fn build(
        &self,
        network: Network,
        destination: TransparentAddress,
        mut signer: SeedPqSigner,
        origin: PqKeyOrigin,
        previous: &Transaction,
    ) -> anyhow::Result<()> {
        let key = signer.public_key(&origin)?;
        let body = script::Code(key.single_key_body().to_vec());
        signer.register(origin, key);
        let coin = previous
            .transparent_bundle()
            .and_then(|bundle| {
                bundle
                    .pq_outputs()
                    .iter()
                    .enumerate()
                    .find(|(index, _)| {
                        bundle.pq_output_index(*index) == Some(self.transfer.output_index)
                    })
                    .map(|(_, coin)| coin)
            })
            .context("The selected output is not a post-quantum transparent output")?;
        ensure!(
            coin.scheme() == pq::Scheme::BONSAI,
            "The selected output is not a format-0 Bonsai coin"
        );
        let outpoint = OutPoint::new(*previous.txid().as_ref(), self.transfer.output_index);
        let input = PqInputInfo::from_parts(outpoint, coin.clone(), body)
            .context("The selected output does not match the derived Bonsai key")?;
        self.transfer.build(
            network,
            coin.value(),
            &TransparentSigningSet::new(),
            &signer,
            |builder, value| {
                builder.add_transparent_pq_input(input.clone());
                builder.add_transparent_output(&destination, value)?;
                Ok(())
            },
        )
    }
}

impl Transfer {
    fn build(
        &self,
        network: Network,
        input_value: Zatoshis,
        signing_set: &TransparentSigningSet,
        signer: &SeedPqSigner,
        configure: impl Fn(&mut Builder<Network, ()>, Zatoshis) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let target = BlockHeight::from_u32(self.target_height);
        if !network.is_nu_active(NetworkUpgrade::Nu8, target) {
            #[cfg(feature = "regtest_support")]
            if let Network::Regtest(_) = network {
                anyhow::bail!(
                    "NU8 is not active at the requested target height. Set the wallet's `nu8` activation height to match the regtest node and use a target height at or above it"
                );
            }
            anyhow::bail!("NU8 is not active at the requested target height");
        }
        let prepare = |value| -> anyhow::Result<_> {
            let mut builder = transparent_builder(network, target)?;
            configure(&mut builder, value)?;
            Ok(builder)
        };
        let rule = zip317::FeeRule::standard();
        let fee = prepare(Zatoshis::ZERO)?
            .get_fee(&rule)
            .map_err(|error| anyhow!("{error}"))?;
        let value = (input_value - fee)
            .filter(|amount| *amount > Zatoshis::ZERO)
            .context("The selected output cannot pay the fee and leave a positive payment")?;
        let prover = LocalTxProver::bundled();
        let result = prepare(value)?.build(
            signing_set,
            signer,
            &[],
            &[],
            UnwrapErr(SysRng),
            &prover,
            &prover,
            &rule,
        )?;
        let tx = result.transaction();
        export_transaction(tx, &self.output)?;
        println!(
            "Transaction ID: {}\nOutput: {} zatoshis\nFee: {} zatoshis",
            tx.txid(),
            value.into_u64(),
            fee.into_u64()
        );
        Ok(())
    }
}

impl Broadcast {
    async fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let network = WalletConfig::read(wallet_dir)?.network();
        let tx = read_transaction(&self.transaction)?;
        broadcast_transaction(&tx, &self.connection, network, wallet_dir).await?;
        println!("{}", tx.txid());
        Ok(())
    }
}

/// Submits the Bonsai transaction `tx` to the lightwallet server of `connection`.
///
/// - Inputs: `network` is the network of the wallet in `wallet_dir`.
/// - Outputs: an error if `network` is Mainnet, `tx` is not a Bonsai v7 transaction of the
///   NU8 branch, the server reports another network or branch, the transaction has
///   expired, or the server refuses it.
/// - Side effects: two requests to the server.
async fn broadcast_transaction(
    tx: &Transaction,
    connection: &ConnectionArgs,
    network: Network,
    wallet_dir: Option<&String>,
) -> anyhow::Result<()> {
    ensure_test_network(network)?;
    ensure!(
        tx.version() == TxVersion::V7
            && tx.consensus_branch_id() == BranchId::Nu8
            && tx
                .transparent_bundle()
                .is_some_and(|bundle| bundle.has_pq()),
        "Expected a Bonsai v7 transaction on the NU8 branch"
    );
    let mut client = connection.connect(network, wallet_dir).await?;
    let info = client
        .get_lightd_info(service::Empty {})
        .await?
        .into_inner();
    check_broadcast_target(network, &info, tx.expiry_height())?;
    let mut data = Vec::new();
    tx.write(&mut data)?;
    let response = client
        .send_transaction(service::RawTransaction { data, height: 0 })
        .await?
        .into_inner();
    ensure!(
        response.error_code == 0,
        "Broadcast failed ({}): {}",
        response.error_code,
        response.error_message
    );
    Ok(())
}

fn transparent_builder(
    network: Network,
    target: BlockHeight,
) -> anyhow::Result<Builder<Network, ()>> {
    let mut builder = Builder::new(
        network,
        target,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder.propose_version::<zip317::FeeError>(TxVersion::V7)?;
    Ok(builder)
}

fn check_broadcast_target(
    network: Network,
    info: &service::LightdInfo,
    expiry_height: BlockHeight,
) -> anyhow::Result<()> {
    ensure!(
        info.chain_name == network.name(),
        "The server reports a different network"
    );
    let next_height = BlockHeight::try_from(
        info.block_height
            .checked_add(1)
            .context("Invalid server block height")?,
    )?;
    ensure!(
        info.consensus_branch_id
            .eq_ignore_ascii_case(&format!("{:08x}", u32::from(BranchId::Nu8)))
            && network.is_nu_active(NetworkUpgrade::Nu8, next_height),
        "The server does not report the NU8 branch"
    );
    ensure!(
        expiry_height == BlockHeight::from_u32(0) || expiry_height >= next_height,
        "The transaction has expired"
    );
    Ok(())
}

fn export_transaction(tx: &Transaction, path: &Path) -> anyhow::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // A named temporary file is owner-only on Unix. Keeping it beside the
    // destination lets us publish the complete file without replacing an existing one.
    let mut output = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("Creating a temporary export in {}", dir.display()))?;
    tx.write(output.as_file_mut())?;
    output.as_file().sync_all()?;
    output
        .persist_noclobber(path)
        .with_context(|| format!("Publishing {}", path.display()))?;
    Ok(())
}

fn read_transaction(path: &Path) -> anyhow::Result<Transaction> {
    let data = fs::read(path).with_context(|| format!("Reading {}", path.display()))?;
    let mut reader = Cursor::new(&data);
    let tx = Transaction::read(&mut reader, BranchId::Nu8)?;
    ensure!(
        reader.position() == data.len() as u64,
        "Unexpected bytes after the transaction"
    );
    Ok(tx)
}

fn ensure_test_network(network: Network) -> anyhow::Result<()> {
    ensure!(
        network.network_type() != NetworkType::Main,
        "The experimental Bonsai commands require Testnet or regtest"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use transparent::bundle::TxOut;

    fn test_transfer(dir: &Path) -> Transfer {
        Transfer {
            key: KeyArgs {
                account: None,
                identity: String::new(),
                key_index: 0,
            },
            previous_transaction: dir.join("fund.bin"),
            output_index: 0,
            target_height: 4_726_000,
            output: dir.join("spend.bin"),
        }
    }

    #[test]
    fn requires_a_positive_payment_after_fees() {
        let dir = tempfile::tempdir().unwrap();
        let transfer = test_transfer(dir.path());
        let signer = SeedPqSigner::new(SecretVec::new(vec![7; 32])).unwrap();
        let mut signing_set = TransparentSigningSet::new();
        let key = signing_set.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
        let address = TransparentAddress::from_pubkey(&key);
        let configure =
            |builder: &mut Builder<Network, ()>, input_value, output_value| -> anyhow::Result<()> {
                builder.add_transparent_p2pkh_input(
                    key,
                    OutPoint::new([1; 32], 0),
                    TxOut::new(input_value, address.script().into()),
                )?;
                builder.add_transparent_output(&address, output_value)?;
                Ok(())
            };
        let value = |n| Zatoshis::from_u64(n).unwrap();
        let mut builder =
            transparent_builder(Network::Test, transfer.target_height.into()).unwrap();
        configure(&mut builder, value(100_000), Zatoshis::ZERO).unwrap();
        let fee = builder
            .get_fee(&zip317::FeeRule::standard())
            .unwrap()
            .into_u64();
        for (input, payment) in [(fee - 1, None), (fee, None), (fee + 1, Some(value(1)))] {
            let result = transfer.build(
                Network::Test,
                value(input),
                &signing_set,
                &signer,
                |builder, output_value| configure(builder, value(input), output_value),
            );
            if let Some(payment) = payment {
                result.unwrap();
                let tx = read_transaction(&transfer.output).unwrap();
                assert_eq!(tx.transparent_bundle().unwrap().vout()[0].value(), payment);
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "The selected output cannot pay the fee and leave a positive payment"
                );
                assert!(!transfer.output.exists());
            }
        }
    }

    #[cfg(feature = "regtest_support")]
    #[test]
    fn inactive_regtest_names_the_nu8_activation_setting() {
        let dir = tempfile::tempdir().unwrap();
        let error = test_transfer(dir.path())
            .build(
                Network::default_regtest(),
                Zatoshis::ZERO,
                &TransparentSigningSet::new(),
                &SeedPqSigner::new(SecretVec::new(vec![7; 32])).unwrap(),
                |_, _| unreachable!("activation is checked before building the transaction"),
            )
            .unwrap_err();
        assert!(error.to_string().contains("Set the wallet's `nu8`"));
    }

    #[test]
    fn broadcast_checks_the_next_block_and_accepts_disabled_expiry() {
        let mut info = service::LightdInfo {
            chain_name: "test".into(),
            consensus_branch_id: "42e13092".into(),
            block_height: 4_726_000,
            ..Default::default()
        };
        let expiry = BlockHeight::from_u32(4_726_001);
        assert!(check_broadcast_target(Network::Test, &info, expiry).is_ok());
        info.block_height += 1;
        assert!(check_broadcast_target(Network::Test, &info, expiry).is_err());
        assert!(check_broadcast_target(Network::Test, &info, BlockHeight::from_u32(0)).is_ok());
        info.consensus_branch_id = "77190ad9".into();
        assert!(check_broadcast_target(Network::Test, &info, BlockHeight::from_u32(0)).is_err());
    }

    #[test]
    fn spends_the_bonsai_output_at_its_transaction_wide_index() {
        let dir = tempfile::tempdir().unwrap();
        let mut spend = Spend {
            transfer: test_transfer(dir.path()),
            address: String::new(),
        };
        let seed = || SeedPqSigner::new(SecretVec::new(vec![7; 32])).unwrap();
        let origin = spend
            .transfer
            .key
            .origin(Network::Test, AccountId::ZERO)
            .unwrap();
        let public_key = seed().public_key(&origin).unwrap();
        let receiver = pq_receiver(&public_key);
        let mut signing_set = TransparentSigningSet::new();
        let legacy_key =
            signing_set.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
        let legacy = TransparentAddress::from_pubkey(&legacy_key);
        let value = |n| Zatoshis::from_u64(n).unwrap();
        let target = BlockHeight::from_u32(spend.transfer.target_height);
        let rule = zip317::FeeRule::standard();
        let mut builder = transparent_builder(Network::Test, target).unwrap();
        builder
            .add_transparent_p2pkh_input(
                legacy_key,
                OutPoint::new([1; 32], 0),
                TxOut::new(value(203_000), legacy.script().into()),
            )
            .unwrap();
        builder
            .add_transparent_output(&legacy, value(100_000))
            .unwrap();
        builder.add_transparent_pq_output(pq::Output::new(
            value(100_000),
            pq::Scheme::from_byte(receiver.scheme().to_u8()),
            pq::Commitment::from_bytes(*receiver.commitment()),
        ));
        let prover = LocalTxProver::bundled();
        let previous = builder
            .build(
                &signing_set,
                &seed(),
                &[],
                &[],
                UnwrapErr(SysRng),
                &prover,
                &prover,
                &rule,
            )
            .unwrap();
        let previous = previous.transaction();

        let error = spend
            .build(Network::Test, legacy, seed(), origin, previous)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not a post-quantum transparent output")
        );
        assert!(!spend.transfer.output.exists());
        spend.transfer.output_index = 1;
        spend
            .build(Network::Test, legacy, seed(), origin, previous)
            .unwrap();
        let signed = read_transaction(&spend.transfer.output).unwrap();
        let outpoint = signed.transparent_bundle().unwrap().pq_inputs()[0].prevout();
        assert_eq!(outpoint.hash(), previous.txid().as_ref());
        assert_eq!(outpoint.n(), 1);

        let mut with_trailing_byte = fs::read(&spend.transfer.output).unwrap();
        with_trailing_byte.push(0);
        let malformed = dir.path().join("trailing-byte.bin");
        fs::write(&malformed, with_trailing_byte).unwrap();
        assert_eq!(
            read_transaction(&malformed).unwrap_err().to_string(),
            "Unexpected bytes after the transaction"
        );

        // Re-exporting to the same path preserves the first complete transaction.
        assert!(export_transaction(previous, &spend.transfer.output).is_err());
        assert_eq!(
            read_transaction(&spend.transfer.output).unwrap().txid(),
            signed.txid()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&spend.transfer.output)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
        }
    }
}
