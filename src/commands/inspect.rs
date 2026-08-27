use std::io;
use std::io::Cursor;
use std::path::PathBuf;
use std::process;

use anyhow::ensure;
use bech32::Bech32;
use bech32::primitives::decode::CheckedHrpstring;
use clap::Args;
use lazy_static::lazy_static;
use secrecy::Zeroize;

use zcash_address::{
    ZcashAddress,
    unified::{self, Encoding},
};
use zcash_keys::constants;
use zcash_primitives::{
    block::BlockHeader,
    transaction::{Transaction, TxId, TxVersion},
};
use zcash_proofs::{ZcashParameters, default_params_folder, load_parameters};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    memo::{Memo, MemoBytes},
};
use zip321::TransactionRequest;

mod context;
use context::{Context, ZUint256};

use crate::{
    data::Network,
    remote::{ConnectionArgs, Servers},
    ui::format_zec,
};

pub(crate) mod address;
pub(crate) mod block;
pub(crate) mod foreign_address;
pub(crate) mod keys;
pub(crate) mod lookup;
pub(crate) mod script;
pub(crate) mod transaction;

lazy_static! {
    static ref GROTH16_PARAMS: ZcashParameters = {
        let folder = default_params_folder().unwrap();
        load_parameters(
            &folder.join("sapling-spend.params"),
            &folder.join("sapling-output.params"),
            Some(&folder.join("sprout-groth16.params")),
        )
    };
}

#[derive(Debug, Args)]
pub(crate) struct Command {
    /// Query information from the chain to help determine what the data is
    #[arg(short, long)]
    lookup: bool,

    /// Network to use with --lookup (main, test, or regtest with regtest support).
    /// By default, try main then test for hosted servers, or use the custom server's network.
    #[arg(short, long, requires = "lookup", value_parser = Network::parse)]
    network: Option<Network>,

    /// Activation heights for a custom regtest chain, when looking up pre-V5 transactions by ID.
    #[cfg(feature = "regtest_support")]
    #[arg(long, requires = "network")]
    activation_heights: Option<PathBuf>,

    #[command(flatten)]
    connection: ConnectionArgs,

    /// Supply a binary previous transaction to resolve spent outputs. Repeat as needed.
    #[arg(long, value_name = "FILE")]
    previous_transaction: Vec<PathBuf>,

    /// String or hex-encoded bytes to inspect
    data: String,

    /// JSON object with keys corresponding to requested context information
    context: Option<Context>,
}

impl Command {
    pub(crate) async fn run(self) -> Result<(), anyhow::Error> {
        let mut opts = self;

        if let Ok(mnemonic) = bip0039::Mnemonic::from_phrase(&opts.data) {
            opts.data.zeroize();
            keys::inspect_mnemonic(mnemonic, opts.context);
        } else if let Ok(request) = TransactionRequest::from_uri(&opts.data) {
            inspect_zip321(request);
        } else if let Ok(bytes) = hex::decode(&opts.data) {
            let lookup = if opts.lookup {
                let network = opts.network;
                #[cfg(feature = "regtest_support")]
                let network = if let Some(path) = &opts.activation_heights {
                    ensure!(
                        matches!(network, Some(Network::Regtest(_))),
                        "--activation-heights requires --network regtest"
                    );
                    Some(Network::Regtest(crate::data::load_activation_heights(
                        path,
                    )?))
                } else {
                    network
                };
                Some(Lookup::new(
                    &opts.connection,
                    network,
                    opts.context.as_ref(),
                )?)
            } else {
                None
            };
            inspect_bytes(bytes, opts.context, lookup, &opts.previous_transaction).await;
        } else if let Ok(addr) = ZcashAddress::try_from_encoded(&opts.data) {
            address::inspect(addr);
        } else if let Some(addr) = foreign_address::detect(&opts.data) {
            foreign_address::inspect(addr);
        } else if let Ok((network, _revision, uivk)) = unified::Uivk::decode(&opts.data) {
            keys::view::inspect_uivk(uivk, network);
        } else if let Ok((network, _revision, ufvk)) = unified::Ufvk::decode(&opts.data) {
            keys::view::inspect_ufvk(ufvk, network);
        } else if let Ok(parsed) = CheckedHrpstring::new::<Bech32>(&opts.data) {
            let data = parsed.byte_iter().collect::<Vec<_>>();
            match parsed.hrp().as_str() {
                constants::mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY => {
                    keys::view::inspect_sapling_extfvk(data, NetworkType::Main);
                }
                constants::testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY => {
                    keys::view::inspect_sapling_extfvk(data, NetworkType::Test);
                }
                constants::regtest::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY => {
                    keys::view::inspect_sapling_extfvk(data, NetworkType::Regtest);
                }
                constants::mainnet::HRP_SAPLING_EXTENDED_SPENDING_KEY => {
                    keys::inspect_sapling_extsk(data, NetworkType::Main);
                }
                constants::testnet::HRP_SAPLING_EXTENDED_SPENDING_KEY => {
                    keys::inspect_sapling_extsk(data, NetworkType::Test);
                }
                constants::regtest::HRP_SAPLING_EXTENDED_SPENDING_KEY => {
                    keys::inspect_sapling_extsk(data, NetworkType::Regtest);
                }
                _ => {
                    // Unknown data format.
                    eprintln!("String does not match known Zcash data formats.");
                    process::exit(2);
                }
            }
        } else if let Ok(decoded) = bs58::decode(&opts.data).with_check(None).into_vec() {
            match decoded.as_slice() {
                // `constants::mainnet::B58_TRANSPARENT_SECRET_KEY_PREFIX`
                [0x80, data @ ..] => keys::inspect_transparent_sk(data, NetworkType::Main),
                // `constants::testnet::B58_TRANSPARENT_SECRET_KEY_PREFIX`
                // (also regtest but we can't distinguish the two)
                [0xEF, data @ ..] => keys::inspect_transparent_sk(data, NetworkType::Test),
                _ => {
                    // Unknown data format.
                    eprintln!("String does not match known Zcash data formats.");
                    process::exit(2);
                }
            }
        } else {
            // Unknown data format.
            eprintln!("String does not match known Zcash data formats.");
            process::exit(2);
        }

        Ok(())
    }
}

struct Lookup<'a> {
    connection: &'a ConnectionArgs,
    networks: Vec<Option<Network>>,
}

impl<'a> Lookup<'a> {
    fn new(
        connection: &'a ConnectionArgs,
        network: Option<Network>,
        context: Option<&Context>,
    ) -> anyhow::Result<Self> {
        let context_network = context.and_then(Context::network);
        if let Some((network, context)) = network.zip(context_network) {
            ensure!(
                network.name() == context.name(),
                "--network disagrees with the inspection context"
            );
        }
        let networks = if let Some(network) = network.or(context_network) {
            vec![Some(network)]
        } else if matches!(connection.server, Servers::Custom(_)) {
            vec![None]
        } else {
            vec![Some(Network::Main), Some(Network::Test)]
        };
        Ok(Self {
            connection,
            networks,
        })
    }
}

/// Ensures that the given reader completely consumes the given bytes.
fn complete<F, T>(bytes: &[u8], f: F) -> Option<T>
where
    F: FnOnce(&mut Cursor<&[u8]>) -> io::Result<T>,
{
    let mut cursor = Cursor::new(bytes);
    let res = f(&mut cursor);
    res.ok().filter(|_| cursor.position() >= bytes.len() as u64)
}

/// Prints the structural report of a transaction that the caller holds.
///
/// - Preconditions: None.
/// - Inputs: `tx` is the transaction. `network` is the network of `tx`. `mined_height` is the
///   height of the block that contains `tx`, if it is known. `held_transaction` gets another
///   transaction that the caller holds, or `None` if the caller does not hold it. The report
///   uses it to find the coins that the transparent inputs of `tx` spend.
/// - Outputs: `Ok(())` when the report is complete, or the first error of `held_transaction`.
/// - Side effects: writes the report to the standard error stream. Calls `held_transaction`
///   one time for each transaction whose coins `tx` spends.
pub(crate) fn inspect_held_transaction<E>(
    tx: Transaction,
    network: Network,
    mined_height: Option<BlockHeight>,
    held_transaction: impl Fn(TxId) -> Result<Option<Transaction>, E>,
) -> Result<(), E> {
    let previous = transaction::missing_previous_transactions(
        &tx,
        None,
        &transaction::PreviousTransactions::new(),
    )
    .into_iter()
    .filter_map(|txid| {
        held_transaction(txid)
            .map(|found| found.map(|tx| (txid, tx)))
            .transpose()
    })
    .collect::<Result<transaction::PreviousTransactions, E>>()?;
    transaction::inspect(
        tx,
        Some(Context::with_network(None, network)),
        mined_height.map(|height| (network.name(), height)),
        &previous,
    );
    Ok(())
}

async fn inspect_bytes(
    bytes: Vec<u8>,
    context: Option<Context>,
    lookup: Option<Lookup<'_>>,
    previous_transactions: &[PathBuf],
) {
    if let Some(block) = complete(&bytes, |r| block::Block::read(r)) {
        block::inspect(&block, context);
        return;
    } else if let Some(header) = complete(&bytes, |r| BlockHeader::read(r)) {
        block::inspect_header(&header, context);
        return;
    } else if let Some(tx) = complete(&bytes, |r| Transaction::read(r, BranchId::Nu5)) {
        let mut previous = transaction::read_previous_transactions(previous_transactions);
        let (context, mined) = if let Some(lookup) = &lookup {
            lookup_raw_prevouts(&tx, context, &mut previous, lookup).await
        } else {
            (context, None)
        };
        transaction::inspect(tx, context, mined, &previous);
        return;
    }
    if let (Some(lookup), Ok(hash)) = (&lookup, <[u8; 32]>::try_from(bytes.as_slice()))
        && inspect_possible_hash(hash, context.as_ref(), lookup, previous_transactions).await
    {
        return;
    }
    if let Ok(script) =
        zcash_script::script::FromChain::parse(&zcash_script::script::Code(bytes.clone()))
    {
        script::inspect(script);
    } else {
        // It's not a known variable-length format. check fixed-length data formats.
        match bytes.len() {
            32 => describe_possible_hash(bytes.try_into().unwrap()),
            64 => {
                // Could be a signature
                eprintln!("This is most likely a signature.");
            }
            _ => {
                eprintln!("Binary data does not match known Zcash data formats.");
                process::exit(2);
            }
        }
    }
}

fn inspect_zip321(request: TransactionRequest) {
    eprintln!("ZIP 321 payment request");

    let payments = request.payments();
    eprintln!(" - Payment count: {}", payments.len());

    match request.total() {
        Ok(Some(total)) => {
            let zats = total.into_u64();
            eprintln!(
                " - Total: {} zatoshis ({} ZEC)",
                zats,
                zats as f64 / 1_0000_0000f64
            );
        }
        Ok(None) => {
            eprintln!("One or more payments does not include a value; cannot compute total.");
        }
        Err(e) => {
            eprintln!("Error computing payment request total: {}", e);
        }
    }

    for (&index, payment) in payments {
        eprintln!();
        eprintln!(" Payment #{index}:");
        eprintln!("   - Address: {}", payment.recipient_address());
        match payment.amount() {
            Some(amount) => {
                let zats = amount.into_u64();
                // A ZIP 321 payment request is network-agnostic, so default the
                // ticker to mainnet's (ZEC) for display.
                eprintln!(
                    "   - Amount: {} zatoshis ({})",
                    zats,
                    format_zec(amount, NetworkType::Main)
                );
            }
            None => eprintln!("   - Amount: not specified"),
        }
        if let Some(memo) = payment.memo() {
            eprintln!("   - Memo: {}", render_memo(memo));
        }
        if let Some(label) = payment.label() {
            eprintln!("   - Label: {label}");
        }
        if let Some(message) = payment.message() {
            eprintln!("   - Message: {message}");
        }
        for (key, value) in payment.other_params() {
            eprintln!("   - {key}: {value}");
        }
    }
}

fn render_memo(memo_bytes: &MemoBytes) -> String {
    match Memo::try_from(memo_bytes) {
        Ok(Memo::Empty) => "empty".to_string(),
        Ok(Memo::Text(memo)) => format!("'{}'", String::from(memo)),
        Ok(memo) => format!("{memo:?}"),
        Err(e) => format!("invalid memo: {e}"),
    }
}

async fn lookup_raw_prevouts(
    tx: &Transaction,
    context: Option<Context>,
    previous: &mut transaction::PreviousTransactions,
    lookup: &Lookup<'_>,
) -> (Option<Context>, Option<(&'static str, BlockHeight)>) {
    let txids = transaction::missing_previous_transactions(tx, context.as_ref(), previous);
    let needs_mined_height = matches!(tx.version(), TxVersion::V3 | TxVersion::V4)
        && context.as_ref().and_then(Context::branch_id).is_none();
    if txids.is_empty() && !needs_mined_height {
        return (context, None);
    }
    let mut fallback = None;
    for expected in &lookup.networks {
        let mut lwd = match lookup::Lightwalletd::connect(lookup.connection, *expected).await {
            Ok(lwd) => lwd,
            Err(error) => {
                eprintln!("⚠️  Could not connect to lightwalletd for lookup: {error:#}");
                continue;
            }
        };
        let network = lwd.network();
        let mined_height = if needs_mined_height {
            match lwd.lookup_txid(tx.txid()).await {
                Ok(Some((_, height))) => height,
                Ok(None) => None,
                Err(error) => {
                    eprintln!("⚠️  Could not look up the transaction's mined height: {error:#}");
                    None
                }
            }
        } else {
            None
        };
        // Merge fetched data only after all required transactions were found on this server.
        // Once the subject's mined network is known, never use another server's prevouts.
        match lwd.lookup_prevouts(&txids).await {
            Ok(fetched) if !needs_mined_height || mined_height.is_some() => {
                previous.extend(fetched);
                return (
                    Some(Context::with_network(context, network)),
                    mined_height.map(|height| (network.name(), height)),
                );
            }
            Ok(fetched) => {
                fallback.get_or_insert((network, fetched));
            }
            Err(error) => {
                eprintln!("⚠️  Could not look up transparent previous outputs: {error:#}");
                if let Some(height) = mined_height {
                    return (
                        Some(Context::with_network(context, network)),
                        Some((network.name(), height)),
                    );
                }
            }
        }
    }
    if let Some((network, fetched)) = fallback {
        previous.extend(fetched);
        return (Some(Context::with_network(context, network)), None);
    }
    (context, None)
}

async fn inspect_possible_hash(
    bytes: [u8; 32],
    context: Option<&Context>,
    lookup: &Lookup<'_>,
    previous_transactions: &[PathBuf],
) -> bool {
    // Block hashes and txids are displayed in reverse byte order.
    let mut candidate = bytes;
    candidate.reverse();
    for network in &lookup.networks {
        let mut lwd = match lookup::Lightwalletd::connect(lookup.connection, *network).await {
            Ok(lwd) => lwd,
            Err(error) => {
                eprintln!("⚠️  Could not connect to lightwalletd for lookup: {error:#}");
                continue;
            }
        };
        let network = lwd.network();
        match lwd.lookup_block_hash(candidate).await {
            Ok(Some(block)) => {
                block::inspect_block_hash(&block, network.name());
                return true;
            }
            Ok(None) => {}
            Err(error) => eprintln!("⚠️  Block hash lookup failed: {error:#}"),
        }
        let (tx, mined_height) = match lwd.lookup_txid(TxId::from_bytes(candidate)).await {
            Ok(Some(found)) => found,
            Ok(None) => continue,
            Err(error) => {
                eprintln!("⚠️  Transaction ID lookup failed: {error:#}");
                continue;
            }
        };
        let mut previous = transaction::read_previous_transactions(previous_transactions);
        let txids = transaction::missing_previous_transactions(&tx, context, &previous);
        match lwd.lookup_prevouts(&txids).await {
            Ok(fetched) => previous.extend(fetched),
            Err(error) => {
                eprintln!("⚠️  Could not look up transparent previous outputs: {error:#}");
            }
        }
        transaction::inspect(
            tx,
            Some(Context::with_network(context.cloned(), network)),
            mined_height.map(|height| (network.name(), height)),
            &previous,
        );
        return true;
    }
    false
}

fn describe_possible_hash(bytes: [u8; 32]) {
    eprintln!("This is most likely a hash of some sort, or maybe a commitment or nullifier.");
    if bytes.starts_with(&[0; 4]) {
        eprintln!("- It could be a mainnet block hash.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::ConnectionMode;

    #[test]
    fn lookup_only_falls_back_when_no_network_or_custom_server_is_given() {
        let connection = ConnectionArgs {
            server: Servers::parse("zecrocks").unwrap(),
            connection: ConnectionMode::Direct,
            disable_tor: false,
        };
        let context: Context = r#"{"network":"test"}"#.parse().unwrap();
        let candidates = |connection, network, context| {
            Lookup::new(connection, network, context).map(|lookup| {
                lookup
                    .networks
                    .iter()
                    .map(|network| network.as_ref().map(Network::name))
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            candidates(&connection, None, None).unwrap(),
            [Some("main"), Some("test")]
        );
        assert_eq!(
            candidates(&connection, None, Some(&context)).unwrap(),
            [Some("test")]
        );
        assert!(Lookup::new(&connection, Some(Network::Main), Some(&context)).is_err());

        let local = ConnectionArgs {
            server: Servers::parse("127.0.0.1:19067").unwrap(),
            ..connection.clone()
        };
        assert_eq!(candidates(&local, None, None).unwrap(), [None]);
        assert_eq!(
            candidates(&local, Some(Network::Test), None).unwrap(),
            [Some("test")]
        );
    }
}
