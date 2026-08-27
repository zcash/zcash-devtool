use std::{
    collections::{BTreeSet, HashMap},
    convert::{TryFrom, TryInto},
    fs,
    path::PathBuf,
};

use anyhow::Context as _;
use group::GroupEncoding;
use sapling::{SaplingVerificationContext, note_encryption::SaplingDomain};

use ::transparent::{
    address::{Script, TransparentAddress},
    bundle as transparent,
    bundle::pq::verification::BonsaiSignatureChecker,
    sighash::{SighashType, TransparentAuthorizingContext, TransparentSigningContext},
};
use orchard::note_encryption::OrchardDomain;
use zcash_address::{
    ToAddress, ZcashAddress,
    unified::{self, Encoding},
};
use zcash_note_encryption::try_output_recovery_with_ovk;
#[allow(deprecated)]
use zcash_primitives::transaction::{
    Authorization, Transaction, TransactionData, TxId, TxVersion,
    components::sapling as sapling_serialization,
    sighash::{PrecomputedSighashData, SignableInput, V7SighashData, V7SignatureContext},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    memo::{Memo, MemoBytes},
    value::Zatoshis,
};
use zcash_script::{script, solver};

use super::{
    GROTH16_PARAMS,
    context::{Context, ZTxOut},
};

pub fn is_coinbase(tx: &Transaction) -> bool {
    zcash_primitives::transaction::coinbase::is_coinbase(tx)
}

pub fn extract_height_from_coinbase(tx: &Transaction) -> Option<BlockHeight> {
    if let Some(coinbase) = tx.coinbase_bundle() {
        return Some(coinbase.block_height());
    }
    tx.transparent_bundle()
        .and_then(|bundle| bundle.vin().first())
        .and_then(|input| script::Sig::parse(&input.script_sig().0).ok())
        .as_ref()
        .and_then(|script_sig| script_sig.0.first())
        .and_then(|opcode| {
            opcode.to_num().ok().and_then(|v| match v {
                // 0 will never occur as the first byte of a coinbase scriptSig.
                0 => None,
                v => v.try_into().ok(),
            })
        })
}

pub(crate) fn render_value(value: u64) -> String {
    format!(
        "{} zatoshis ({} ZEC)",
        value,
        (value as f64) / 1_0000_0000f64
    )
}

pub(crate) fn render_memo(memo_bytes: MemoBytes) -> String {
    match Memo::try_from(memo_bytes) {
        Ok(Memo::Empty) => "No memo".to_string(),
        Ok(Memo::Text(memo)) => format!("Text memo: '{}'", String::from(memo)),
        Ok(memo) => format!("{memo:?}"),
        Err(e) => format!("Invalid memo: {e}"),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TransparentAuth {
    all_prev_outputs: Vec<(transparent::OutPoint, transparent::TxOut<Zatoshis>)>,
}

impl transparent::Authorization for TransparentAuth {
    type ScriptSig = Script;
}

impl TransparentAuthorizingContext<Zatoshis> for TransparentAuth {
    fn spent_outputs<'a>(
        &'a self,
    ) -> impl ExactSizeIterator<Item = (&'a transparent::OutPoint, &'a transparent::TxOut<Zatoshis>)>
    where
        Zatoshis: 'a,
    {
        self.all_prev_outputs
            .iter()
            .map(|(outpoint, coin)| (outpoint, coin))
    }
}

struct MapTransparent {
    auth: TransparentAuth,
}

impl transparent::MapAuth<transparent::Authorized, TransparentAuth> for MapTransparent {
    fn map_script_sig(
        &self,
        s: <transparent::Authorized as transparent::Authorization>::ScriptSig,
    ) -> <TransparentAuth as transparent::Authorization>::ScriptSig {
        s
    }

    fn map_authorization(&self, _: transparent::Authorized) -> TransparentAuth {
        // TODO: This map should consume self, so we can move self.auth
        self.auth.clone()
    }
}

pub(crate) struct PrecomputedAuth;

impl Authorization for PrecomputedAuth {
    type TransparentAuth = TransparentAuth;
    type SaplingAuth = sapling::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

pub(crate) fn inspect(
    tx: Transaction,
    context: Option<Context>,
    mined_height: Option<(&'static str, BlockHeight)>,
    previous_transactions: &PreviousTransactions,
) {
    eprintln!("Zcash transaction");
    eprintln!(" - ID: {}", tx.txid());
    if let Some((chain, height)) = mined_height {
        eprintln!(" - Mined in {chain} block {height}");
    }
    eprintln!(" - Version: {:?}", tx.version());
    let signature_branch = signature_branch(
        &tx,
        context.as_ref(),
        mined_height.map(|(_, height)| height),
    );
    if let Some(branch) = signature_branch {
        eprintln!(" - Consensus branch ID: {branch:?}");
    } else if matches!(tx.version(), TxVersion::V3 | TxVersion::V4) {
        eprintln!(
            "  🔎 Skipping signature checks: the consensus branch is unknown or incompatible. Use --lookup for a mined transaction or supply its \"branchid\" in context."
        );
    } else {
        eprintln!("  🔎 Signature checks are not supported for pre-Overwinter transactions.");
    }

    let is_coinbase = is_coinbase(&tx);
    let height = if is_coinbase {
        eprintln!(" - Coinbase");
        extract_height_from_coinbase(&tx)
    } else {
        None
    };

    let transparent_coins = match (
        tx.transparent_bundle().is_some_and(|b| !b.vin().is_empty()),
        context.as_ref().and_then(|ctx| ctx.transparent_coins()),
    ) {
        (true, None) if !is_coinbase && !previous_transactions.is_empty() => {
            match legacy_coins(&tx, previous_transactions) {
                Ok(coins) => Some(coins),
                Err(error) => {
                    eprintln!("  🔎 Could not resolve legacy transparent inputs: {error:#}");
                    None
                }
            }
        }
        (true, coins) => coins,
        (false, Some(_)) => {
            eprintln!(
                "⚠️  Context was given \"transparentcoins\" but this transaction has no transparent inputs"
            );
            Some(vec![])
        }
        (false, None) => Some(vec![]),
    };

    let is_v7 = tx.version() == TxVersion::V7;
    let missing_transparent_coins = !is_v7 && transparent_coins.is_none();
    if is_v7 {
        eprintln!("  🔎 V7 legacy and shielded signature checks are not supported.");
    }
    let sighash_data = transparent_coins.as_ref().and_then(|coins| {
        if is_v7 {
            return None;
        }
        let branch = signature_branch?;
        let f_transparent = MapTransparent {
            auth: TransparentAuth {
                all_prev_outputs: tx
                    .transparent_bundle()
                    .into_iter()
                    .flat_map(|bundle| bundle.vin())
                    .zip(coins.iter())
                    .map(|(input, coin)| (input.prevout().clone(), coin.clone()))
                    .collect(),
            },
        };

        // We don't have tx.clone()
        let mut buf = vec![];
        tx.write(&mut buf).unwrap();
        let tx = Transaction::read(&buf[..], branch).unwrap();

        let tx: TransactionData<PrecomputedAuth> =
            tx.into_data().map_authorization(f_transparent, (), ());
        match PrecomputedSighashData::new(tx, &()) {
            Ok(data) => Some(data),
            Err(error) => {
                eprintln!("  ⚠️  Could not compute signature hashes: {error}");
                None
            }
        }
    });

    let common_sighash = sighash_data
        .as_ref()
        .and_then(|sighash_data| sighash_data.signature_hash(&SignableInput::Shielded).ok());
    if let Some(sighash) = &common_sighash
        && (tx.sprout_bundle().is_some()
            || tx.sapling_bundle().is_some()
            || tx.orchard_bundle().is_some())
    {
        eprintln!(
            " - Sighash for shielded signatures: {}",
            hex::encode(sighash.as_ref()),
        );
    }

    if let Some(fee) = tx.fee_amount() {
        eprintln!(" - Explicit fee: {}", render_value(fee.into_u64()));
    }
    if tx.zip233_amount() > Zatoshis::ZERO {
        eprintln!(
            " - ZIP 233 removal: {}",
            render_value(tx.zip233_amount().into_u64())
        );
    }
    if let Some(bundle) = tx.transparent_bundle() {
        if bundle.has_pq() {
            eprintln!(
                " - {} post-quantum transparent input(s)",
                bundle.pq_inputs().len()
            );
            for input in bundle.pq_inputs() {
                eprintln!(
                    "   - prevout: txid {}, index {}",
                    TxId::from_bytes(*input.prevout().hash()),
                    input.prevout().n()
                );
            }
            if !bundle.pq_inputs().is_empty()
                && let Err(error) = verify_pq_spends(
                    &tx,
                    bundle,
                    transparent_coins.as_deref(),
                    previous_transactions,
                )
            {
                eprintln!("  🔎 PQ spends not verified: {error:#}");
            }
            eprintln!(
                " - {} post-quantum transparent output(s)",
                bundle.pq_outputs().len()
            );
            for (index, output) in bundle.pq_outputs().iter().enumerate() {
                eprintln!(
                    "   - output {}: {} zatoshis, scheme {}, commitment {}",
                    bundle.vout().len() + index,
                    output.value().into_u64(),
                    output.scheme().to_byte(),
                    hex::encode(output.commitment().as_bytes())
                );
            }
        }
        if !(bundle.vin().is_empty() || is_coinbase) {
            eprintln!(" - {} transparent input(s)", bundle.vin().len());
            if let (Some(coins), Some(sighash_data)) = (&transparent_coins, &sighash_data) {
                if bundle.vin().len() != coins.len() {
                    eprintln!("  ⚠️  \"transparentcoins\" has length {}", coins.len());
                }

                for (i, (txin, coin)) in bundle.vin().iter().zip(coins).enumerate() {
                    eprintln!(
                        "   - prevout: txid {}, index {}",
                        TxId::from_bytes(*txin.prevout().hash()),
                        txin.prevout().n()
                    );
                    match script::PubKey::parse(&coin.script_pubkey().0)
                        .ok()
                        .as_ref()
                        .and_then(solver::standard)
                    {
                        Some(solver::ScriptKind::PubKeyHash { hash }) => {
                            let addr = TransparentAddress::PublicKeyHash(hash);
                            // Format is PushData(sig || [hash_type]) || PushData(pubkey)
                            // where [x] encodes a single byte.
                            let (sig_and_type, pubkey) = script::Sig::parse(&txin.script_sig().0)
                                .ok()
                                .as_ref()
                                .and_then(|script_sig| match script_sig.0.as_slice() {
                                    [sig_and_type, pubkey] => {
                                        Some((sig_and_type.value(), pubkey.value()))
                                    }
                                    _ => None,
                                })
                                .unzip();

                            if let Some(((&hash_type, sig), pubkey_bytes)) = sig_and_type
                                .as_ref()
                                .and_then(|b| b.split_last())
                                .zip(pubkey)
                            {
                                let sig = secp256k1::ecdsa::Signature::from_der(sig);
                                let hash_type = SighashType::parse(hash_type);
                                let pubkey = secp256k1::PublicKey::from_slice(&pubkey_bytes);

                                if let Err(e) = sig {
                                    eprintln!(
                                        "    ⚠️  Txin {i} has invalid signature encoding: {e}"
                                    );
                                }
                                if hash_type.is_none() {
                                    eprintln!("    ⚠️  Txin {i} has invalid sighash type");
                                }
                                if let Err(e) = pubkey {
                                    eprintln!("    ⚠️  Txin {i} has invalid pubkey encoding: {e}");
                                }
                                if let (Ok(sig), Some(hash_type), Ok(pubkey)) =
                                    (sig, hash_type, pubkey)
                                {
                                    if TransparentAddress::from_pubkey(&pubkey) != addr {
                                        eprintln!(
                                            "    ⚠️  Txin {i} pubkey does not match coin's script_pubkey"
                                        );
                                    }

                                    let sighash =
                                        sighash_data.signature_hash(&SignableInput::Transparent(
                                            ::transparent::sighash::SignableInput::from_parts(
                                                bundle,
                                                hash_type,
                                                i,
                                                // For P2PKH these are the same.
                                                coin.script_pubkey(),
                                                coin.script_pubkey(),
                                                coin.value(),
                                            )
                                            .expect("input index is within bundle bounds"),
                                        ));
                                    let sighash = match sighash {
                                        Ok(sighash) => sighash,
                                        Err(error) => {
                                            eprintln!(
                                                "    ⚠️  Could not compute input {i} signature hash: {error}"
                                            );
                                            continue;
                                        }
                                    };
                                    let msg = secp256k1::Message::from_digest(*sighash.as_ref());

                                    if let Err(e) = secp256k1::ecdsa::verify(&sig, msg, &pubkey) {
                                        eprintln!("    ⚠️  Spend {i} is invalid: {e}");
                                        eprintln!(
                                            "     - sighash is {}",
                                            hex::encode(sighash.as_ref())
                                        );
                                        eprintln!("     - pubkey is {}", hex::encode(pubkey_bytes));
                                    }
                                }
                            }
                        }
                        // TODO: Check P2SH structure.
                        Some(solver::ScriptKind::ScriptHash { .. }) => {
                            eprintln!("  🔎 \"transparentcoins\"[{i}] is a P2SH coin.");
                        }
                        Some(solver::ScriptKind::MultiSig { required, pubkeys }) => {
                            eprintln!(
                                "  🔎 \"transparentcoins\"[{i}] is a direct (non-P2SH) {required}-of-{} multi-sig coin.",
                                pubkeys.len()
                            );
                        }
                        Some(solver::ScriptKind::NullData { data }) => {
                            eprintln!(
                                "  🔎 \"transparentcoins\"[{i}] is a null data output with {} PushDatas.",
                                data.len()
                            );
                        }
                        Some(solver::ScriptKind::PubKey { .. }) => {
                            eprintln!("  🔎 \"transparentcoins\"[{i}] is a P2PK (not P2PKH) coin.");
                        }
                        // TODO: Check arbitrary scripts.
                        None => {
                            eprintln!(
                                "  🔎 \"transparentcoins\"[{i}] has a script we can't check yet."
                            );
                        }
                    }
                }
            } else {
                if missing_transparent_coins {
                    eprintln!(
                        "  🔎 To check transparent inputs, add \"transparentcoins\" array to context."
                    );
                }
                if missing_transparent_coins {
                    eprintln!("     The following transparent inputs are required:");
                }
                for (index, txin) in bundle.vin().iter().enumerate() {
                    eprintln!(
                        "   - prevout: txid {}, index {}",
                        TxId::from_bytes(*txin.prevout().hash()),
                        txin.prevout().n()
                    );
                    if is_v7
                        && let Some(coin) = transparent_coins
                            .as_ref()
                            .and_then(|coins| coins.get(index))
                    {
                        eprintln!(
                            "     - Previous output: {}",
                            serde_json::to_string(&ZTxOut::from(coin.clone())).unwrap()
                        );
                    }
                }
            }
        }
        if !bundle.vout().is_empty() {
            eprintln!(" - {} transparent output(s)", bundle.vout().len());
            for txout in bundle.vout() {
                eprintln!(
                    "     - {}",
                    serde_json::to_string(&ZTxOut::from(txout.clone())).unwrap()
                );
            }
        }
    }

    if let Some(bundle) = tx.sprout_bundle() {
        eprintln!(" - {} Sprout JoinSplit(s)", bundle.joinsplits.len());

        // TODO: Verify Sprout proofs once we can access the Sprout bundle parts.

        match ed25519_zebra::VerificationKey::try_from(bundle.joinsplit_pubkey) {
            Err(e) => eprintln!("  ⚠️  joinsplitPubkey is invalid: {e}"),
            Ok(vk) => {
                if let Some(sighash) = &common_sighash {
                    if let Err(e) = vk.verify(
                        &ed25519_zebra::Signature::from(bundle.joinsplit_sig),
                        sighash.as_ref(),
                    ) {
                        eprintln!("  ⚠️  joinsplitSig is invalid: {e}");
                    }
                } else if missing_transparent_coins {
                    eprintln!(
                        "  🔎 To check Sprout JoinSplit(s), add \"transparentcoins\" array to context"
                    );
                }
            }
        }
    }

    if let Some(bundle) = tx.sapling_bundle() {
        assert!(!(bundle.shielded_spends().is_empty() && bundle.shielded_outputs().is_empty()));

        // TODO: Separate into checking proofs, signatures, and other structural details.
        let mut ctx = SaplingVerificationContext::new();

        if !bundle.shielded_spends().is_empty() {
            eprintln!(" - {} Sapling Spend(s)", bundle.shielded_spends().len());
            if let Some(sighash) = &common_sighash {
                for (i, spend) in bundle.shielded_spends().iter().enumerate() {
                    if !ctx.check_spend(
                        spend.cv(),
                        *spend.anchor(),
                        &spend.nullifier().0,
                        *spend.rk(),
                        sighash.as_ref(),
                        *spend.spend_auth_sig(),
                        groth16::Proof::read(&spend.zkproof()[..]).unwrap(),
                        &GROTH16_PARAMS.spend_vk,
                    ) {
                        eprintln!("  ⚠️  Spend {i} is invalid");
                    }
                }
            } else if missing_transparent_coins {
                eprintln!(
                    "  🔎 To check Sapling Spend(s), add \"transparentcoins\" array to context"
                );
            }
        }

        if !bundle.shielded_outputs().is_empty() {
            eprintln!(" - {} Sapling Output(s)", bundle.shielded_outputs().len());
            for (i, output) in bundle.shielded_outputs().iter().enumerate() {
                if is_coinbase {
                    if let Some((params, addr_net)) = context
                        .as_ref()
                        .and_then(|ctx| ctx.network().zip(ctx.addr_network()))
                    {
                        if let Some((note, addr, memo)) = try_output_recovery_with_ovk(
                            &SaplingDomain::new(sapling_serialization::zip212_enforcement(
                                &params,
                                height.unwrap(),
                            )),
                            &sapling::keys::OutgoingViewingKey([0; 32]),
                            output,
                            output.cv(),
                            output.out_ciphertext(),
                        ) {
                            if note.value().inner() == 0 {
                                eprintln!("   - Output {i} (dummy output):");
                            } else {
                                let zaddr = ZcashAddress::from_sapling(addr_net, addr.to_bytes());

                                eprintln!("   - Output {i}:");
                                eprintln!("     - {zaddr}");
                                eprintln!("     - {}", render_value(note.value().inner()));
                            }
                            let memo = MemoBytes::from_bytes(&memo).expect("correct length");
                            eprintln!("     - {}", render_memo(memo));
                        } else {
                            eprintln!("  ⚠️  Output {i} is not recoverable with the all-zeros OVK");
                        }
                    } else {
                        eprintln!(
                            "  🔎 To check Sapling coinbase rules, add \"network\" to context (either \"main\" or \"test\")"
                        );
                    }
                }

                if !ctx.check_output(
                    output.cv(),
                    *output.cmu(),
                    jubjub::ExtendedPoint::from_bytes(&output.ephemeral_key().0).unwrap(),
                    groth16::Proof::read(&output.zkproof()[..]).unwrap(),
                    &GROTH16_PARAMS.output_vk,
                ) {
                    eprintln!("  ⚠️  Output {i} is invalid");
                }
            }
        }

        if let Some(sighash) = &common_sighash {
            if !ctx.final_check(
                *bundle.value_balance(),
                sighash.as_ref(),
                bundle.authorization().binding_sig,
            ) {
                eprintln!("⚠️  Sapling bindingSig is invalid");
            }
        } else if missing_transparent_coins {
            eprintln!("🔎 To check Sapling bindingSig, add \"transparentcoins\" array to context");
        }
    }

    if let Some(bundle) = tx.orchard_bundle() {
        eprintln!(" - {} Orchard Action(s)", bundle.actions().len());

        // Orchard nullifiers must not be duplicated within a transaction.
        let mut nullifiers = HashMap::<[u8; 32], Vec<usize>>::default();
        for (i, action) in bundle.actions().iter().enumerate() {
            nullifiers
                .entry(action.nullifier().to_bytes())
                .or_insert_with(Vec::new)
                .push(i);
        }
        for (_, indices) in nullifiers {
            if indices.len() > 1 {
                eprintln!("⚠️  Nullifier is duplicated between actions {indices:?}");
            }
        }

        if is_coinbase {
            // All coinbase outputs must be decryptable with the all-zeroes OVK.
            for (i, action) in bundle.actions().iter().enumerate() {
                let ovk = orchard::keys::OutgoingViewingKey::from([0u8; 32]);
                if let Some((note, addr, memo)) = try_output_recovery_with_ovk(
                    &OrchardDomain::for_action(action),
                    &ovk,
                    action,
                    action.cv_net(),
                    &action.encrypted_note().out_ciphertext,
                ) {
                    if note.value().inner() == 0 {
                        eprintln!("   - Output {i} (dummy output):");
                    } else {
                        eprintln!("   - Output {i}:");

                        if let Some(net) = context.as_ref().and_then(|ctx| ctx.addr_network()) {
                            assert_eq!(note.recipient(), addr);
                            // Construct a single-receiver UA.
                            let zaddr = ZcashAddress::from_unified(
                                net,
                                unified::Address::try_from_items(
                                    unified::Revision::R0,
                                    vec![unified::Uitem::Data(unified::Receiver::Orchard(
                                        addr.to_raw_address_bytes(),
                                    ))],
                                )
                                .unwrap(),
                            );
                            eprintln!("     - {zaddr}");
                        } else {
                            eprintln!(
                                "    🔎 To show recipient address, add \"network\" to context (either \"main\" or \"test\")"
                            );
                        }

                        eprintln!("     - {}", render_value(note.value().inner()));
                    }
                    eprintln!(
                        "     - {}",
                        render_memo(MemoBytes::from_bytes(&memo).unwrap())
                    );
                } else {
                    eprintln!("  ⚠️  Output {i} is not recoverable with the all-zeros OVK");
                }
            }
        }

        if let Some(sighash) = &common_sighash {
            for (i, action) in bundle.actions().iter().enumerate() {
                if let Err(e) = action.rk().verify(sighash.as_ref(), action.authorization()) {
                    eprintln!("  ⚠️  Action {i} spendAuthSig is invalid: {e}");
                }
            }
        } else if missing_transparent_coins {
            eprintln!(
                "🔎 To check Orchard Action signatures, add \"transparentcoins\" array to context"
            );
        }

        // The circuit version (and thus the verifying key) is fixed by the
        // bundle's own version, which the parser derives from the tx era.
        let orchard_vk =
            orchard::circuit::VerifyingKey::build(bundle.bundle_version().circuit_version());
        if let Err(e) = bundle.verify_proof(&orchard_vk) {
            eprintln!("⚠️  Orchard proof is invalid: {e:?}");
        }
    }
}

fn signature_branch(
    tx: &Transaction,
    context: Option<&Context>,
    mined_height: Option<BlockHeight>,
) -> Option<BranchId> {
    match tx.version() {
        TxVersion::Sprout(_) => None,
        TxVersion::V3 | TxVersion::V4 => context
            .and_then(Context::branch_id)
            .or_else(|| {
                let height = mined_height?;
                let network = context.and_then(Context::network)?;
                Some(BranchId::for_height(&network, height))
            })
            .filter(|branch| tx.version().valid_in_branch(*branch)),
        TxVersion::V5 | TxVersion::V6 | TxVersion::V7 => Some(tx.consensus_branch_id()),
    }
}

pub(super) type PreviousTransactions = HashMap<TxId, Transaction>;

pub(super) fn read_previous_transactions(paths: &[PathBuf]) -> PreviousTransactions {
    let mut previous = PreviousTransactions::new();
    for path in paths {
        match fs::read(path) {
            Ok(bytes) => {
                // The txid of a pre-V5 transaction is independent of the branch used to read it.
                if let Some(tx) = super::complete(&bytes, |r| Transaction::read(r, BranchId::Nu5)) {
                    previous.insert(tx.txid(), tx);
                } else {
                    eprintln!("⚠️  Invalid binary transaction in {}", path.display());
                }
            }
            Err(error) => eprintln!("⚠️  Could not read {}: {error}", path.display()),
        }
    }
    previous
}

pub(super) fn missing_previous_transactions(
    tx: &Transaction,
    context: Option<&Context>,
    previous: &PreviousTransactions,
) -> Vec<TxId> {
    let Some(bundle) = tx.transparent_bundle().filter(|_| !is_coinbase(tx)) else {
        return vec![];
    };
    // Explicit legacy coins take precedence over files and lookup. PQ coins must still
    // be resolved independently.
    let legacy = bundle
        .vin()
        .iter()
        .filter(|_| !context.is_some_and(Context::has_transparent_coins));
    legacy
        .map(transparent::TxIn::prevout)
        .chain(
            bundle
                .pq_inputs()
                .iter()
                .map(transparent::pq::Input::prevout),
        )
        .map(|outpoint| TxId::from_bytes(*outpoint.hash()))
        .filter(|txid| !previous.contains_key(txid))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn previous_bundle<'a>(
    previous: &'a PreviousTransactions,
    outpoint: &transparent::OutPoint,
) -> anyhow::Result<&'a transparent::Bundle<transparent::Authorized, Zatoshis>> {
    let txid = TxId::from_bytes(*outpoint.hash());
    previous
        .get(&txid)
        .with_context(|| {
            format!("missing previous transaction {txid}; use --lookup or --previous-transaction")
        })?
        .transparent_bundle()
        .with_context(|| format!("previous transaction {txid} has no transparent outputs"))
}

fn legacy_coins(
    tx: &Transaction,
    previous: &PreviousTransactions,
) -> anyhow::Result<Vec<transparent::TxOut<Zatoshis>>> {
    tx.transparent_bundle()
        .into_iter()
        .flat_map(|bundle| bundle.vin())
        .map(|input| {
            let outpoint = input.prevout();
            previous_bundle(previous, outpoint)?
                .vout()
                .get(outpoint.n() as usize)
                .cloned()
                .with_context(|| format!("{outpoint:?} is not a legacy transparent output"))
        })
        .collect()
}

fn verify_pq_spends(
    tx: &Transaction,
    bundle: &transparent::Bundle<transparent::Authorized, Zatoshis>,
    transparent_coins: Option<&[transparent::TxOut<Zatoshis>]>,
    previous: &PreviousTransactions,
) -> anyhow::Result<()> {
    let legacy = transparent_coins.unwrap_or_default();
    anyhow::ensure!(
        legacy.len() == bundle.vin().len(),
        "missing or incorrect number of legacy previous outputs: have {}, need {}",
        legacy.len(),
        bundle.vin().len()
    );
    let legacy = bundle
        .vin()
        .iter()
        .zip(legacy)
        .map(|(input, coin)| (input.prevout().clone(), coin.clone()))
        .collect();
    let pq = bundle
        .pq_inputs()
        .iter()
        .map(|input| {
            let outpoint = input.prevout();
            let previous = previous_bundle(previous, outpoint)?;
            let coin = (outpoint.n() as usize)
                .checked_sub(previous.vout().len())
                .and_then(|index| previous.pq_outputs().get(index))
                .with_context(|| format!("{outpoint:?} is not a PQ transparent output"))?;
            Ok((outpoint.clone(), coin.clone()))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let signing_context = TransparentSigningContext::new(legacy, pq);
    let sighashes = V7SighashData::from_transaction(tx, &(), &signing_context)
        .context("could not compute the V7 signature data")?;
    for (index, (input, (_, coin))) in bundle
        .pq_inputs()
        .iter()
        .zip(signing_context.spent_pq_outputs())
        .enumerate()
    {
        match sighashes.signature_hash(&V7SignatureContext::Pq { index }) {
            Ok(digest) => {
                let checker =
                    BonsaiSignatureChecker::new(*digest.as_ref(), tx.lock_time(), input.sequence());
                match coin.verify_spend(input.script_sig(), &checker) {
                    Ok(()) => eprintln!("    - PQ spend {index} verified"),
                    Err(error) => eprintln!("    ⚠️  PQ spend {index} is invalid: {error}"),
                }
            }
            Err(error) => eprintln!("    ⚠️  Could not compute PQ spend {index} sighash: {error}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_signing_branch_requires_explicit_context_or_a_mined_height() {
        let mut raw = hex::decode("0400008085202f89").unwrap();
        raw.extend([0; 21]);
        let v4 = Transaction::read(raw.as_slice(), BranchId::Nu5).unwrap();
        let main: Context = r#"{"network":"main"}"#.parse().unwrap();
        let height = Some(3_500_712.into());
        assert_eq!(
            signature_branch(&v4, Some(&main), height),
            Some(BranchId::Nu6_3)
        );
        assert_eq!(signature_branch(&v4, Some(&main), None), None);
        assert_eq!(signature_branch(&v4, None, height), None);
        let explicit: Context = format!(
            r#"{{"network":"main","branchid":"{:08x}"}}"#,
            u32::from(BranchId::Canopy)
        )
        .parse()
        .unwrap();
        assert_eq!(
            signature_branch(&v4, Some(&explicit), height),
            Some(BranchId::Canopy)
        );
        let incompatible: Context = r#"{"network":"main","branchid":"42e13092"}"#.parse().unwrap();
        assert_eq!(signature_branch(&v4, Some(&incompatible), height), None);
    }
}
