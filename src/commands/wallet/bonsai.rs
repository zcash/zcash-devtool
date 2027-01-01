use std::{
    collections::BTreeSet,
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, anyhow, bail, ensure};
use clap::{Args, Subcommand, ValueEnum};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::{ExposeSecret, SecretVec};
use transparent::{
    address::TransparentAddress,
    builder::{PqInputInfo, SpendInfo, TransparentInputInfo, TransparentSigningSet},
    bundle::{OutPoint, TxOut, pq},
};
use uuid::Uuid;
use zcash_address::{ZcashAddress, unified::Zip273Receiver};
use zcash_client_backend::{data_api::Account, proto::service};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::{
    address::{Address, TransparentReceiver, UnifiedAddress},
    keys::{
        transparent::{AccountPrivKey, NonHardenedChildIndex},
        zip273::{KeyOrigin, PqKeyIndex, SeedSigner, public_key_receiver},
    },
};
use zcash_primitives::transaction::{
    Transaction, TxId, TxVersion,
    builder::{BuildConfig, BuildResult, Builder, BundlePadding},
    fees::{transparent::OutputView, zip317},
};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_script::script;
use zip32::{AccountId, Scope, fingerprint::SeedFingerprint};

use crate::{
    commands::select_account, config::WalletConfig, data::Network, remote::ConnectionArgs,
    wallet_db::open_wallet_db,
};

pub(crate) mod multisig;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Derive the Testnet or regtest Bonsai-only Unified Address at a ZIP 333 key index.
    /// Reusing an index for the same account links payments to that receiver publicly.
    Address(AddressArgs),
    /// Pay a Bonsai receiver from wallet-owned P2PKH outputs, or sweep one to this wallet.
    Fund(Fund),
    /// Spend a wallet-owned Bonsai output, with exact payment or a full sweep.
    Spend(Spend),
    /// Submit a raw Bonsai v7 transaction to a Testnet or regtest lightwallet server.
    Broadcast(Broadcast),
    /// Set up a k-of-n post-quantum threshold wallet of Bonsai keys on Testnet or regtest,
    /// show its addresses, pay to it and spend from it.
    #[command(subcommand)]
    Multisig(multisig::Command),
}

#[derive(Debug, Args)]
pub(crate) struct AddressArgs {
    #[command(flatten)]
    key: KeyArgs,
    /// Print the public key, single-key body, and receiver bytes as hex, alongside the UA.
    #[arg(long)]
    details: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyMode {
    Regular,
    HighVolume,
}

#[derive(Debug, Args)]
struct KeyArgs {
    /// The UUID of the account, required if the wallet has more than one account.
    #[arg(long)]
    account: Option<Uuid>,
    /// The age identity file used with this wallet.
    #[arg(short, long)]
    identity: String,
    /// The external ZIP 333 key index. Record this index so you can recover the output.
    #[arg(long, default_value_t = 0)]
    key_index: u32,
    /// The ZIP 333 mode for this account. Use the same mode for address derivation and spending.
    #[arg(long, value_enum, default_value = "regular")]
    key_mode: KeyMode,
    /// Allow a Mainnet wallet. These commands are experimental: use them on Mainnet only
    /// with small amounts.
    #[arg(long)]
    mainnet: bool,
}

#[derive(Debug, Args)]
struct Transfer {
    #[command(flatten)]
    key: KeyArgs,
    /// The binary-encoded transaction containing the unspent output.
    #[arg(long, requires = "output_index")]
    previous_transaction: Option<PathBuf>,
    /// The output's transaction-wide index. Legacy outputs come before Bonsai outputs.
    #[arg(long, requires = "previous_transaction")]
    output_index: Option<u32>,
    /// The next block height on the chain where the transaction will be submitted.
    #[arg(long)]
    target_height: u32,
    /// Write binary bytes to a new file instead of printing signed hex.
    #[arg(long, conflicts_with = "broadcast")]
    output: Option<PathBuf>,
    /// Submit the signed transaction to the server and print its txid instead of signed hex.
    #[arg(long)]
    broadcast: bool,
    #[command(flatten)]
    connection: ConnectionArgs,
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("source").args(["previous_transaction", "input"]).required(true)))]
pub(crate) struct Fund {
    #[command(flatten)]
    transfer: Transfer,
    /// The external BIP 44 address index for a binary-transaction sweep.
    #[arg(long, default_value_t = 0, requires = "previous_transaction")]
    transparent_index: u32,
    /// A wallet-owned coin: TXID:VOUT:ZATOSHIS:SCOPE:INDEX. Repeat for multiple coins
    /// from the selected account. SCOPE is external or internal.
    #[arg(long, requires_all = ["address", "value"])]
    input: Vec<LegacyCoin>,
    /// A Unified Address on this network containing the PQ receiver to pay.
    #[arg(long, requires = "input")]
    address: Option<String>,
    /// The exact payment in zatoshis. Change returns to the first input's address.
    #[arg(long, requires = "input", value_parser = parse_payment)]
    value: Option<Zatoshis>,
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("source").args(["previous_transaction", "input"]).required(true)))]
pub(crate) struct Spend {
    #[command(flatten)]
    transfer: Transfer,
    /// A legacy transparent address or Unified Address on the wallet's network.
    #[arg(long)]
    address: String,
    /// Allow payment to a Unified Address's legacy transparent receiver when its
    /// Sapling receiver cannot receive a Bonsai spend.
    #[arg(long)]
    allow_transparent_fallback: bool,
    /// The coin to spend: TXID:VOUT:ZATOSHIS. VOUT is the transaction-wide output index.
    #[arg(long, requires = "value")]
    input: Option<ExplicitCoin>,
    /// The exact payment in zatoshis. Change returns to the same PQ receiver.
    #[arg(long, requires = "input", value_parser = parse_payment)]
    value: Option<Zatoshis>,
    /// An amount in zatoshis to remove from circulation as a ZIP 233 (Network
    /// Sustainability Mechanism) donation. The transaction carries it as its ZIP 233 amount,
    /// and the coin pays it in addition to the payment and the fee.
    #[arg(long, value_parser = parse_payment)]
    nsm_donation: Option<Zatoshis>,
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
        broadcast_transaction(tx, connection, network, wallet_dir, false).await?;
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
    /// The wallet does not hold the seed of the selected wallet account.
    #[error("the wallet does not hold the seed of the selected wallet account")]
    SeedNotHeld,
}

/// The seed of the selected wallet account of a Testnet or regtest wallet.
struct WalletSeed {
    network: Network,
    /// The ZIP 32 account index of the selected wallet account.
    account: AccountId,
    fingerprint: SeedFingerprint,
    seed: SecretVec<u8>,
}

/// A wallet account of a Testnet or regtest wallet that is derived from a seed. The
/// wallet does not need to hold the seed: a hardware signer can hold it.
struct SeedAccount {
    network: Network,
    /// The ZIP 32 account index of the wallet account.
    account: AccountId,
    /// The ZIP 32 fingerprint of the seed that derives the wallet account.
    fingerprint: SeedFingerprint,
}

/// Loads the wallet account `account` (or the only account), without its seed.
///
/// - Inputs: `account` is the UUID of the wallet account, or `None` if the wallet has one
///   account. `wallet_dir` is the wallet directory. `allow_mainnet` is true if the caller
///   accepts a Mainnet wallet.
/// - Outputs: the network of the wallet, and the account index and the seed fingerprint
///   of the wallet account. The errors are [`SeedError::MainnetWallet`] for a Mainnet
///   wallet when `allow_mainnet` is false, and [`SeedError::AccountWithoutSeed`] for an
///   account that records no seed fingerprint.
/// - Side effects: reads the wallet configuration and the wallet database.
fn load_seed_account(
    account: Option<Uuid>,
    wallet_dir: Option<&String>,
    allow_mainnet: bool,
) -> anyhow::Result<SeedAccount> {
    let network = WalletConfig::read(wallet_dir)?.network();
    if network.network_type() == NetworkType::Main && !allow_mainnet {
        return Err(SeedError::MainnetWallet.into());
    }
    let wallet = open_wallet_db(wallet_dir, network, SystemClock, UnwrapErr(SysRng))?;
    let account = select_account(&wallet, account)?;
    let derivation = account
        .source()
        .key_derivation()
        .ok_or(SeedError::AccountWithoutSeed)?;
    Ok(SeedAccount {
        network,
        account: derivation.account_index(),
        fingerprint: *derivation.seed_fingerprint(),
    })
}

/// Loads the seed of the wallet account `account` (or of the only account), decrypted
/// with the age identity file `identity`.
///
/// The single-key commands and the multisig commands both use this function, so that one
/// place finds the seed of the account. [`load_seed_account`] holds the Mainnet refusal.
fn load_wallet_seed(
    account: Option<Uuid>,
    identity: &str,
    wallet_dir: Option<&String>,
    allow_mainnet: bool,
) -> anyhow::Result<WalletSeed> {
    let SeedAccount {
        network,
        account,
        fingerprint,
    } = load_seed_account(account, wallet_dir, allow_mainnet)?;
    let identities = age::IdentityFile::from_file(identity.to_owned())?.into_identities()?;
    let seed = WalletConfig::read(wallet_dir)?
        .decrypt_seed_with_fingerprint(&identities, &fingerprint)?
        .ok_or(SeedError::SeedNotHeld)?
        .into_bytes();
    Ok(WalletSeed {
        network,
        account,
        fingerprint,
        seed,
    })
}

#[derive(Clone, Debug)]
struct ExplicitCoin {
    outpoint: OutPoint,
    value: Zatoshis,
}

impl FromStr for ExplicitCoin {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let [txid, vout, value] = s
            .split(':')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| anyhow!("Expected TXID:VOUT:ZATOSHIS"))?;
        let txid = TxId::from_hex(txid).context("Expected a 32-byte transaction ID")?;
        let outpoint = OutPoint::new(txid.into(), vout.parse().context("Invalid output index")?);
        ensure!(
            outpoint != OutPoint::NULL,
            "A coin must have a non-null outpoint"
        );
        Ok(Self {
            outpoint,
            value: Zatoshis::from_u64(value.parse().context("Invalid coin value in zatoshis")?)?,
        })
    }
}

#[derive(Clone, Debug)]
struct LegacyCoin {
    coin: ExplicitCoin,
    scope: Scope,
    index: NonHardenedChildIndex,
}

impl FromStr for LegacyCoin {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (path, index) = s
            .rsplit_once(':')
            .context("Expected TXID:VOUT:ZATOSHIS:SCOPE:INDEX")?;
        let (coin, scope) = path
            .rsplit_once(':')
            .context("Expected TXID:VOUT:ZATOSHIS:SCOPE:INDEX")?;
        let scope = match scope {
            "external" => Scope::External,
            "internal" => Scope::Internal,
            _ => bail!("Transparent scope must be external or internal"),
        };
        Ok(Self {
            coin: coin.parse()?,
            scope,
            index: transparent_index(index.parse().context("Invalid transparent address index")?)?,
        })
    }
}

fn transparent_index(index: u32) -> anyhow::Result<NonHardenedChildIndex> {
    NonHardenedChildIndex::from_index(index)
        .context("Transparent address index must be smaller than 2^31")
}

fn parse_payment(s: &str) -> anyhow::Result<Zatoshis> {
    let amount = Zatoshis::from_u64(s.parse().context("Invalid payment amount in zatoshis")?)?;
    ensure!(amount > Zatoshis::ZERO, "Payment amount must be positive");
    Ok(amount)
}

impl KeyArgs {
    fn load(
        &self,
        wallet_dir: Option<&String>,
    ) -> anyhow::Result<(Network, AccountId, SecretVec<u8>)> {
        let wallet = load_wallet_seed(self.account, &self.identity, wallet_dir, self.mainnet)?;
        Ok((wallet.network, wallet.account, wallet.seed))
    }

    fn origin(&self, network: Network, account: AccountId) -> anyhow::Result<KeyOrigin> {
        Ok(KeyOrigin::zip333(
            network.network_type(),
            account,
            Scope::External,
            PqKeyIndex::from_u32(self.key_index)
                .context("ZIP 333 key index must be smaller than 2^31")?,
            pq::Scheme::BONSAI,
            match self.key_mode {
                KeyMode::Regular => pq::bonsai::KeyMode::Regular,
                KeyMode::HighVolume => pq::bonsai::KeyMode::HighVolume,
            },
        ))
    }
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        match self {
            Self::Address(AddressArgs { key, details }) => {
                let (network, account, seed) = key.load(wallet_dir.as_ref())?;
                let key = SeedSigner::new(seed)?.public_key(&key.origin(network, account)?)?;
                let receiver = public_key_receiver(&key);
                let address = UnifiedAddress::from_zip273_receiver(None, receiver, None, None)
                    .encode(&network);
                if details {
                    println!("Public key: {}", hex::encode(key.as_bytes()));
                    println!("Single-key body: {}", hex::encode(key.single_key_body()));
                    println!("Receiver: {}", hex::encode(receiver.to_bytes()));
                    println!("Unified Address: {address}");
                } else {
                    println!("{address}");
                }
                Ok(())
            }
            Self::Fund(command) => command.run(wallet_dir.as_ref()).await,
            Self::Spend(command) => command.run(wallet_dir.as_ref()).await,
            Self::Broadcast(command) => command.run(wallet_dir.as_ref()).await,
            Self::Multisig(command) => command.run(wallet_dir).await,
        }
    }
}

impl Fund {
    async fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let (network, account, seed) = self.transfer.key.load(wallet_dir)?;
        let account_key = AccountPrivKey::from_seed(&network, seed.expose_secret(), account)?;
        let mut signing_set = TransparentSigningSet::new();
        let signer = SeedSigner::new(seed)?;
        let (inputs, receiver, change_address, expiry) = if let Some(address) = &self.address {
            let (receiver, expiry) =
                fund_receiver(network, address, self.transfer.target_height.into())?;
            let mut outpoints = BTreeSet::new();
            let mut inputs = Vec::with_capacity(self.input.len());
            let mut change_address = None;
            for LegacyCoin { coin, scope, index } in self.input {
                ensure!(
                    outpoints.insert(coin.outpoint.clone()),
                    "Duplicate input: {}:{}",
                    TxId::from_bytes(*coin.outpoint.hash()),
                    coin.outpoint.n()
                );
                let pubkey =
                    signing_set.add_key(account_key.derive_secret_key(scope.into(), index)?);
                let address = TransparentAddress::from_pubkey(&pubkey);
                change_address.get_or_insert(address);
                inputs.push(TransparentInputInfo::from_parts(
                    coin.outpoint,
                    TxOut::new(coin.value, address.script().into()),
                    SpendInfo::P2pkh { pubkey },
                )?);
            }
            (inputs, receiver, change_address, expiry)
        } else {
            let index = transparent_index(self.transparent_index)?;
            let pubkey = signing_set.add_key(account_key.derive_external_secret_key(index)?);
            let origin = self.transfer.key.origin(network, account)?;
            let receiver = public_key_receiver(&signer.public_key(&origin)?);
            let (previous, index) = self.transfer.previous_output()?;
            let coin = previous
                .transparent_bundle()
                .and_then(|bundle| bundle.vout().get(index as usize))
                .context("The selected output is not a legacy transparent output")?;
            let input = TransparentInputInfo::from_parts(
                OutPoint::new(*previous.txid().as_ref(), index),
                coin.clone(),
                SpendInfo::P2pkh { pubkey },
            )?;
            (vec![input], receiver, None, None)
        };
        let input_value = inputs
            .iter()
            .map(|input| input.coin().value())
            .sum::<Option<Zatoshis>>()
            .context("Total input value is out of range")?;
        let payment = self.transfer.build(
            network,
            input_value,
            self.value,
            &signing_set,
            &signer,
            |target, value, change| {
                let mut builder = bonsai_builder(network, target, expiry, false)?;
                for input in &inputs {
                    builder.add_transparent_input(input.clone());
                }
                builder.add_transparent_pq_output(pq_output(&receiver, value));
                if let Some((address, value)) = change_address.zip(change) {
                    builder.add_transparent_output(&address, value)?;
                }
                Ok(builder)
            },
        )?;
        self.transfer.finish(network, wallet_dir, payment).await
    }
}

impl Spend {
    async fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let (network, account, seed) = self.transfer.key.load(wallet_dir)?;
        let (destination, expiry) = spend_destination(
            network,
            &self.address,
            self.transfer.target_height.into(),
            self.allow_transparent_fallback,
        )?;
        let origin = self.transfer.key.origin(network, account)?;
        let mut signer = SeedSigner::new(seed)?;
        let key = signer.public_key(&origin)?;
        let receiver = public_key_receiver(&key);
        let (outpoint, coin) = if let Some(ExplicitCoin { outpoint, value }) = &self.input {
            (outpoint.clone(), pq_output(&receiver, *value))
        } else {
            let (previous, index) = self.transfer.previous_output()?;
            previous_pq_coin(&previous, index)?
        };
        let input =
            PqInputInfo::from_parts(outpoint, coin, script::Code(key.single_key_body().to_vec()))
                .context("The selected output does not match the derived Bonsai key")?;
        signer.register(origin, key);
        let payment = self.build(network, destination, expiry, &signer, input, receiver)?;
        if let Some(donation) = self.nsm_donation {
            eprintln!(
                "NSM donation (ZIP 233 amount): {} zatoshis",
                donation.into_u64()
            );
        }
        self.transfer.finish(network, wallet_dir, payment).await
    }

    fn build(
        &self,
        network: Network,
        destination: SpendDestination,
        expiry: Option<BlockHeight>,
        signer: &SeedSigner,
        input: PqInputInfo<Zatoshis>,
        receiver: Zip273Receiver,
    ) -> anyhow::Result<Payment> {
        let donation = self.nsm_donation.unwrap_or(Zatoshis::ZERO);
        let available = (input.coin().value() - donation)
            .context("The selected coin cannot cover the NSM donation")?;
        self.transfer.build(
            network,
            available,
            self.value,
            &TransparentSigningSet::new(),
            signer,
            |target, value, change| {
                let ironwood = matches!(destination, SpendDestination::Ironwood(_));
                let mut builder = bonsai_builder(network, target, expiry, ironwood)?;
                builder.set_zip233_amount(donation);
                builder.add_transparent_pq_input(input.clone());
                match destination {
                    SpendDestination::Transparent(address) => {
                        builder.add_transparent_output(&address, value)?;
                    }
                    SpendDestination::Ironwood(address) => {
                        builder.add_ironwood_output::<zip317::FeeError>(
                            None,
                            address,
                            value,
                            MemoBytes::empty(),
                        )?;
                    }
                }
                if let Some(change) = change {
                    builder.add_transparent_pq_output(pq_output(&receiver, change));
                }
                Ok(builder)
            },
        )
    }
}

#[derive(Debug)]
enum SpendDestination {
    Transparent(TransparentAddress),
    Ironwood(orchard::Address),
}

fn fund_receiver(
    network: Network,
    encoded: &str,
    target: BlockHeight,
) -> anyhow::Result<(Zip273Receiver, Option<BlockHeight>)> {
    let address = UnifiedAddress::decode(&network, encoded)?;
    let receiver = *address
        .zip273()
        .context("The Unified Address has no PQ receiver")?;
    Ok((receiver, address_expiry(&address, target)?))
}

fn spend_destination(
    network: Network,
    encoded: &str,
    target: BlockHeight,
    allow_transparent_fallback: bool,
) -> anyhow::Result<(SpendDestination, Option<BlockHeight>)> {
    let address = ZcashAddress::try_from_encoded(encoded)
        .context("Invalid recipient address")?
        .convert_if_network::<Address>(network.network_type())
        .map_err(|error| anyhow!("Invalid recipient address: {error}"))?;
    const SAPLING_DEPOSIT: &str = "NU8 does not allow a Sapling deposit from a Bonsai input";
    match address {
        Address::Transparent(address) => Ok((SpendDestination::Transparent(address), None)),
        Address::Sapling(_) => bail!(SAPLING_DEPOSIT),
        Address::Tex(_) => {
            bail!(
                "ZIP 320 requires legacy P2PKH or P2SH inputs for a TEX recipient; a Bonsai input is not eligible"
            )
        }
        Address::Unified(ua) => {
            let expiry = address_expiry(&ua, target)?;
            let recipient = if let Some(address) = ua.orchard() {
                // NU8 payments to Orchard receivers enter Ironwood.
                SpendDestination::Ironwood(*address)
            } else if let Some(TransparentReceiver::Legacy(address)) = ua.transparent() {
                ensure!(
                    !ua.has_sapling() || allow_transparent_fallback,
                    "{SAPLING_DEPOSIT}; use --allow-transparent-fallback to pay the Unified Address's legacy transparent receiver"
                );
                SpendDestination::Transparent(*address)
            } else if ua.has_sapling() {
                bail!(SAPLING_DEPOSIT);
            } else {
                bail!("The Unified Address has no supported payment receiver");
            };
            Ok((recipient, expiry))
        }
    }
}

fn previous_pq_coin(
    previous: &Transaction,
    index: u32,
) -> anyhow::Result<(OutPoint, pq::Output<Zatoshis>)> {
    let coin = previous
        .transparent_bundle()
        .and_then(|bundle| {
            (index as usize)
                .checked_sub(bundle.vout().len())
                .and_then(|pq_index| bundle.pq_outputs().get(pq_index))
        })
        .context("The selected output is not a post-quantum transparent output")?;
    ensure!(
        coin.scheme() == pq::Scheme::BONSAI,
        "The selected output is not a format-0 Bonsai coin"
    );
    Ok((
        OutPoint::new(*previous.txid().as_ref(), index),
        coin.clone(),
    ))
}

#[derive(Debug)]
struct Payment {
    built: BuildResult,
    value: Zatoshis,
    change: Option<Zatoshis>,
    fee: Zatoshis,
}

impl Transfer {
    fn previous_output(&self) -> anyhow::Result<(Transaction, u32)> {
        let path = self
            .previous_transaction
            .as_ref()
            .context("Missing previous transaction")?;
        let index = self.output_index.context("Missing output index")?;
        Ok((read_transaction(path)?, index))
    }

    fn build(
        &self,
        network: Network,
        input_value: Zatoshis,
        amount: Option<Zatoshis>,
        signing_set: &TransparentSigningSet,
        signer: &SeedSigner,
        prepare: impl Fn(
            BlockHeight,
            Zatoshis,
            Option<Zatoshis>,
        ) -> anyhow::Result<Builder<Network, ()>>,
    ) -> anyhow::Result<Payment> {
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
        let rule = zip317::FeeRule::standard();
        let fee_for = |change| -> anyhow::Result<_> {
            prepare(target, amount.unwrap_or(Zatoshis::ZERO), change)?
                .get_fee(&rule)
                .map_err(|error| anyhow!("{error}"))
        };
        let fee = fee_for(None)?;
        let (value, change, fee) = if let Some(amount) = amount {
            let remainder = (input_value - amount)
                .filter(|remainder| *remainder >= fee)
                .context("The selected inputs cannot cover the payment and ZIP 317 fee")?;
            if remainder == fee {
                (amount, None, fee)
            } else {
                let fee = fee_for(Some(Zatoshis::ZERO))?;
                let change = (remainder - fee)
                    .filter(|change| *change > Zatoshis::ZERO)
                    .context("The remainder cannot cover the ZIP 317 fee with a positive change output; choose a different payment amount")?;
                (amount, Some(change), fee)
            }
        } else {
            let value = (input_value - fee)
                .filter(|amount| *amount > Zatoshis::ZERO)
                .context("The selected output cannot pay the fee and leave a positive payment")?;
            (value, None, fee)
        };
        let builder = prepare(target, value, change)?;
        check_dust_outputs(&builder)?;
        let prover = LocalTxProver::bundled();
        let built = builder.build(
            signing_set,
            signer,
            &[],
            &[],
            UnwrapErr(SysRng),
            &prover,
            &prover,
            &rule,
        )?;
        Ok(Payment {
            built,
            value,
            change,
            fee,
        })
    }

    async fn finish(
        &self,
        network: Network,
        wallet_dir: Option<&String>,
        Payment {
            built,
            value,
            change,
            fee,
        }: Payment,
    ) -> anyhow::Result<()> {
        let tx = built.transaction();
        if let Some(path) = &self.output {
            export_transaction(tx, path)?;
            println!(
                "Transaction ID: {}\nOutput: {} zatoshis\nFee: {} zatoshis",
                tx.txid(),
                value.into_u64(),
                fee.into_u64()
            );
            if let Some(change) = change {
                println!("Change: {} zatoshis", change.into_u64());
            }
        } else if self.broadcast {
            broadcast_transaction(tx, &self.connection, network, wallet_dir, self.key.mainnet)
                .await?;
            println!("{}", tx.txid());
        } else {
            let mut data = Vec::new();
            tx.write(&mut data)?;
            println!("{}", hex::encode(data));
        }
        Ok(())
    }
}

fn check_dust_outputs(builder: &Builder<Network, ()>) -> anyhow::Result<()> {
    // Zebra applies zcashd's default relay dust formula to both output encodings.
    // The spend-size estimate is 148 bytes even for PQ, and the fee rate of 100
    // zatoshis/1000 bytes is rounded down before applying the multiplier of 3.
    let legacy = builder.transparent_outputs().iter().map(|output| {
        (
            "Legacy transparent",
            output.value(),
            output.serialized_size(),
        )
    });
    let pq = builder
        .transparent_pq_outputs()
        .iter()
        .map(|output| ("PQ transparent", output.value(), output.serialized_size()));
    for (kind, value, size) in legacy.chain(pq) {
        let minimum = 3 * (100 * (size + 148) / 1000);
        ensure!(
            value.into_u64() >= minimum as u64,
            "{kind} output of {} zatoshis is dust (minimum {minimum}); choose a different payment amount or different inputs",
            value.into_u64()
        );
    }
    Ok(())
}

impl Broadcast {
    async fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let network = WalletConfig::read(wallet_dir)?.network();
        let tx = read_transaction(&self.transaction)?;
        broadcast_transaction(&tx, &self.connection, network, wallet_dir, false).await?;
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
    allow_mainnet: bool,
) -> anyhow::Result<()> {
    if !allow_mainnet {
        ensure_test_network(network)?;
    }
    ensure!(
        tx.version() == TxVersion::V7
            && tx.consensus_branch_id() == BranchId::Nu8
            && tx
                .transparent_bundle()
                .is_some_and(|bundle| bundle.has_pq()),
        "Expected a Bonsai v7 transaction on the NU8 branch"
    );
    let mut client = connection.connect(network, wallet_dir).await?;
    let info = crate::remote::server_info(&mut client).await?;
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

fn pq_output(receiver: &Zip273Receiver, value: Zatoshis) -> pq::Output<Zatoshis> {
    pq::Output::new(
        value,
        pq::Scheme::from_byte(receiver.scheme().to_u8()),
        pq::Commitment::from_bytes(*receiver.commitment()),
    )
}

fn address_expiry(
    address: &UnifiedAddress,
    target: BlockHeight,
) -> anyhow::Result<Option<BlockHeight>> {
    let expiry = address.expiry_height();
    ensure!(
        expiry.is_none_or(|expiry| target.saturating_sub(1) <= expiry),
        "The Unified Address has expired at the chain tip"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    ensure!(
        address
            .expiry_time()
            .is_none_or(|expiry| now.as_secs() <= expiry),
        "The Unified Address has expired"
    );
    Ok(expiry)
}

fn bonsai_builder(
    network: Network,
    target: BlockHeight,
    expiry: Option<BlockHeight>,
    ironwood: bool,
) -> anyhow::Result<Builder<Network, ()>> {
    let mut builder = Builder::new(
        network,
        target,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: ironwood.then(orchard::Anchor::empty_tree),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    if let Some(expiry) = expiry {
        let tx_expiry = builder.expiry_height();
        ensure!(
            tx_expiry != BlockHeight::from_u32(0) && tx_expiry <= expiry,
            "The transaction's normal expiry height {tx_expiry} does not fit the Unified Address's expiry height {expiry}; request a new address"
        );
    }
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
    use crate::testing::{self, DiskWallet};
    use transparent::bundle::TxOut;

    fn test_transfer(dir: &Path) -> Transfer {
        Transfer {
            key: KeyArgs {
                account: None,
                identity: String::new(),
                key_index: 0,
                key_mode: KeyMode::Regular,
                mainnet: false,
            },
            previous_transaction: Some(dir.join("fund.bin")),
            output_index: Some(0),
            target_height: 4_726_000,
            output: Some(dir.join("spend.bin")),
            broadcast: false,
            connection: ConnectionArgs {
                server: crate::remote::Servers::parse("zecrocks").unwrap(),
                connection: crate::remote::ConnectionMode::Direct,
                disable_tor: false,
            },
        }
    }

    #[test]
    fn requires_a_positive_payment_after_fees() {
        let dir = tempfile::tempdir().unwrap();
        let transfer = test_transfer(dir.path());
        let signer = SeedSigner::new(SecretVec::new(vec![7; 32])).unwrap();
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
            bonsai_builder(Network::Test, transfer.target_height.into(), None, false).unwrap();
        configure(&mut builder, value(100_000), Zatoshis::ZERO).unwrap();
        let fee = builder
            .get_fee(&zip317::FeeRule::standard())
            .unwrap()
            .into_u64();
        for (input, payment) in [(fee - 1, None), (fee, None), (fee + 54, Some(value(54)))] {
            let result = transfer.build(
                Network::Test,
                value(input),
                None,
                &signing_set,
                &signer,
                |height, output_value, _| {
                    let mut builder = bonsai_builder(Network::Test, height, None, false)?;
                    configure(&mut builder, value(input), output_value)?;
                    Ok(builder)
                },
            );
            if let Some(payment) = payment {
                let result = result.unwrap();
                let tx = result.built.transaction();
                assert_eq!(tx.transparent_bundle().unwrap().vout()[0].value(), payment);
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "The selected output cannot pay the fee and leave a positive payment"
                );
            }
        }
    }

    #[test]
    fn exact_payment_accounts_for_change_in_the_fee() {
        let dir = tempfile::tempdir().unwrap();
        let transfer = test_transfer(dir.path());
        let mut signing_set = TransparentSigningSet::new();
        let pubkey = signing_set.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
        let address = TransparentAddress::from_pubkey(&pubkey);
        let signer = SeedSigner::new(SecretVec::new(vec![7; 32])).unwrap();
        let key = signer
            .public_key(&transfer.key.origin(Network::Test, AccountId::ZERO).unwrap())
            .unwrap();
        let receiver = public_key_receiver(&key);
        let value = |n| Zatoshis::from_u64(n).unwrap();
        let input_value = value(100_000);
        let prepare = |height, payment, change| -> anyhow::Result<_> {
            let mut builder = bonsai_builder(Network::Test, height, None, false)?;
            builder.add_transparent_p2pkh_input(
                pubkey,
                OutPoint::new([1; 32], 0),
                TxOut::new(input_value, address.script().into()),
            )?;
            builder.add_transparent_pq_output(pq_output(&receiver, payment));
            if let Some(change) = change {
                builder.add_transparent_output(&address, change)?;
            }
            Ok(builder)
        };
        let build = |payment| {
            transfer.build(
                Network::Test,
                input_value,
                Some(value(payment)),
                &signing_set,
                &signer,
                prepare,
            )
        };

        assert!(
            build(98_001)
                .unwrap_err()
                .to_string()
                .contains("cannot cover the payment")
        );
        let exact = build(98_000).unwrap();
        assert_eq!(exact.fee, value(2_000));
        assert_eq!(exact.change, None);
        for amount in [97_999, 97_000] {
            assert!(
                build(amount)
                    .unwrap_err()
                    .to_string()
                    .contains("positive change output")
            );
        }
        for payment in [96_999, 96_947] {
            let error = build(payment).unwrap_err().to_string();
            assert!(error.contains("is dust (minimum 54)"), "{error}");
        }
        let with_change = build(96_946).unwrap();
        let tx = with_change.built.transaction();
        assert_eq!(tx.fee_amount(), Some(value(3_000)));
        let bundle = tx.transparent_bundle().unwrap();
        assert_eq!(bundle.vout()[0].value(), value(54));
        assert_eq!(bundle.pq_outputs()[0].value(), value(96_946));
        let error = build(56).unwrap_err().to_string();
        assert!(error.contains("PQ transparent output of 56 zatoshis is dust (minimum 57)"));
        let smallest_pq = build(57).unwrap();
        assert_eq!(smallest_pq.value, value(57));
    }

    #[test]
    fn dust_policy_checks_legacy_p2sh_payments_and_pq_change() {
        let height = 4_726_000.into();
        let p2sh = TransparentAddress::ScriptHash([7; 20]);
        let receiver = Zip273Receiver::from_bytes([1; 33]);
        for (legacy, pq, expected) in [
            (53, 57, Some("Legacy")),
            (54, 56, Some("PQ")),
            (54, 57, None),
        ] {
            let mut builder = bonsai_builder(Network::Test, height, None, false).unwrap();
            builder
                .add_transparent_output(&p2sh, Zatoshis::const_from_u64(legacy))
                .unwrap();
            builder.add_transparent_pq_output(pq_output(&receiver, Zatoshis::const_from_u64(pq)));
            let result = check_dust_outputs(&builder);
            match expected {
                Some(expected) => assert!(result.unwrap_err().to_string().starts_with(expected)),
                None => result.unwrap(),
            }
        }
    }

    #[test]
    fn mixed_unified_address_uses_pq_for_funding_and_ironwood_for_spending() {
        let orchard_key = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        let orchard_address = orchard::keys::FullViewingKey::from(&orchard_key)
            .address_at(0u32, orchard::keys::Scope::External);
        let receiver = Zip273Receiver::from_bytes([1; 33]);
        let address = UnifiedAddress::from_zip273_receiver(
            Some(orchard_address),
            receiver,
            Some(4_726_005.into()),
            None,
        );
        let encoded = address.encode(&Network::Test);
        let height = 4_726_000.into();
        assert_eq!(
            fund_receiver(Network::Test, &encoded, height).unwrap(),
            (receiver, address.expiry_height())
        );
        assert!(fund_receiver(Network::Main, &encoded, height).is_err());
        // Expiry is evaluated at the tip, one height below the transaction target.
        assert!(fund_receiver(Network::Test, &encoded, 4_726_006.into()).is_ok());
        assert!(fund_receiver(Network::Test, &encoded, 4_726_007.into()).is_err());
        assert!(matches!(
            spend_destination(Network::Test, &encoded, height, true).unwrap(),
            (SpendDestination::Ironwood(to), expiry)
                if to == orchard_address && expiry == address.expiry_height()
        ));
    }

    #[test]
    fn ua_expiry_must_accommodate_the_normal_transaction_expiry() {
        let height = 4_726_000.into();
        let expiry = bonsai_builder(Network::Test, height, None, false)
            .unwrap()
            .expiry_height();
        for address_expiry in [expiry, expiry + 1] {
            let builder =
                bonsai_builder(Network::Test, height, Some(address_expiry), false).unwrap();
            assert_eq!(builder.expiry_height(), expiry);
        }
        let error = bonsai_builder(Network::Test, height, Some(expiry.saturating_sub(1)), false)
            .err()
            .expect("a conflict with the normal expiry should fail")
            .to_string();
        assert!(error.contains("normal expiry height"), "{error}");
    }

    #[test]
    fn sapling_fallback_requires_consent_and_tex_requires_legacy_inputs() {
        let height = 4_726_000.into();
        let sapling = sapling::zip32::ExtendedSpendingKey::master(&[7; 32])
            .unwrap()
            .default_address()
            .1;
        let taddr = TransparentAddress::PublicKeyHash([7; 20]);
        let ua = UnifiedAddress::from_receivers(None, Some(sapling), Some(taddr), None, None)
            .unwrap()
            .encode(&Network::Test);
        let error = spend_destination(Network::Test, &ua, height, false).unwrap_err();
        assert!(error.to_string().contains("--allow-transparent-fallback"));
        assert!(matches!(
            spend_destination(Network::Test, &ua, height, true).unwrap(),
            (SpendDestination::Transparent(to), None) if to == taddr
        ));
        let sapling_only = Address::from(sapling).encode(&Network::Test);
        let error = spend_destination(Network::Test, &sapling_only, height, true).unwrap_err();
        assert!(error.to_string().contains("Sapling deposit"));
        let pq_only = UnifiedAddress::from_zip273_receiver(
            None,
            Zip273Receiver::from_bytes([1; 33]),
            None,
            None,
        )
        .encode(&Network::Test);
        let error = spend_destination(Network::Test, &pq_only, height, true).unwrap_err();
        assert!(error.to_string().contains("no supported payment receiver"));
        let tex = Address::Tex([7; 20]).encode(&Network::Test);
        let error = spend_destination(Network::Test, &tex, height, true).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires legacy P2PKH or P2SH inputs")
        );
    }

    #[cfg(feature = "regtest_support")]
    #[test]
    fn inactive_regtest_names_the_nu8_activation_setting() {
        let dir = tempfile::tempdir().unwrap();
        let error = test_transfer(dir.path())
            .build(
                Network::default_regtest(),
                Zatoshis::ZERO,
                None,
                &TransparentSigningSet::new(),
                &SeedSigner::new(SecretVec::new(vec![7; 32])).unwrap(),
                |_, _, _| unreachable!("activation is checked before building the transaction"),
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
    fn the_seed_of_a_bonsai_command_is_the_one_that_the_account_records() {
        let wallet = DiskWallet::new(Network::Test, None);
        wallet.store_seeds(&[&testing::seed(1), &testing::seed(2)]);
        let load = |account: &zcash_client_sqlite::wallet::Account| {
            load_wallet_seed(
                Some(account.id().expose_uuid()),
                &wallet.identity(),
                Some(&wallet.dir()),
                false,
            )
        };
        for byte in [1, 2] {
            let account = wallet.import_account_of(&testing::seed(byte), 3);
            let loaded = load(&account).unwrap();
            assert_eq!(loaded.seed.expose_secret(), &vec![byte; 32]);
            assert_eq!(loaded.account, AccountId::try_from(3).unwrap());
        }
        let account = wallet.import_account_of(&testing::seed(3), 0);
        assert_eq!(
            load(&account).err().unwrap().downcast_ref::<SeedError>(),
            Some(&SeedError::SeedNotHeld)
        );
    }

    #[test]
    fn spends_the_bonsai_output_at_its_transaction_wide_index() {
        let dir = tempfile::tempdir().unwrap();
        let spend = Spend {
            transfer: test_transfer(dir.path()),
            address: String::new(),
            allow_transparent_fallback: false,
            input: None,
            value: None,
            nsm_donation: None,
        };
        let seed = || SeedSigner::new(SecretVec::new(vec![7; 32])).unwrap();
        let origin = spend
            .transfer
            .key
            .origin(Network::Test, AccountId::ZERO)
            .unwrap();
        let public_key = seed().public_key(&origin).unwrap();
        let receiver = public_key_receiver(&public_key);
        let mut signing_set = TransparentSigningSet::new();
        let legacy_key =
            signing_set.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
        let legacy = TransparentAddress::from_pubkey(&legacy_key);
        let value = |n| Zatoshis::from_u64(n).unwrap();
        let target = BlockHeight::from_u32(spend.transfer.target_height);
        let rule = zip317::FeeRule::standard();
        let mut builder = bonsai_builder(Network::Test, target, None, false).unwrap();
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

        let error = previous_pq_coin(previous, 0).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not a post-quantum transparent output")
        );
        let path = spend.transfer.output.as_ref().unwrap();
        assert!(!path.exists());
        let (outpoint, coin) = previous_pq_coin(previous, 1).unwrap();
        let input = PqInputInfo::from_parts(
            outpoint,
            coin,
            script::Code(public_key.single_key_body().to_vec()),
        )
        .unwrap();
        let mut signer = seed();
        signer.register(origin, public_key);
        let payment = spend
            .build(
                Network::Test,
                SpendDestination::Transparent(legacy),
                None,
                &signer,
                input,
                receiver,
            )
            .unwrap();
        export_transaction(payment.built.transaction(), path).unwrap();
        let signed = read_transaction(path).unwrap();
        let outpoint = signed.transparent_bundle().unwrap().pq_inputs()[0].prevout();
        assert_eq!(outpoint.hash(), previous.txid().as_ref());
        assert_eq!(outpoint.n(), 1);

        let mut with_trailing_byte = fs::read(path).unwrap();
        with_trailing_byte.push(0);
        let malformed = dir.path().join("trailing-byte.bin");
        fs::write(&malformed, with_trailing_byte).unwrap();
        assert_eq!(
            read_transaction(&malformed).unwrap_err().to_string(),
            "Unexpected bytes after the transaction"
        );

        // Re-exporting to the same path preserves the first complete transaction.
        assert!(export_transaction(previous, path).is_err());
        assert_eq!(read_transaction(path).unwrap().txid(), signed.txid());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        }
    }
}
