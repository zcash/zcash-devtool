use std::collections::BTreeMap;
use std::fmt::Debug;

use zcash_address::ZcashAddress;
use zcash_client_backend::{
    encoding::AddressCodec,
    fees::TransactionBalance,
    proposal::{Proposal, ShieldedInputs, Step, StepOutput, StepOutputIndex},
    wallet::{Note, ReceivedNote, WalletTransparentOutput},
};
use zcash_keys::address::Address;
use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, NetworkType, Parameters},
    memo::{Memo, MemoBytes},
};
use zip321::TransactionRequest;

use crate::ui::format_zec;

/// Renders a [`Proposal`] to stdout in a structured, human-readable form.
pub(crate) fn print_proposal<P: Parameters, FeeRuleT: Debug, NoteRef>(
    label: &str,
    proposal: &Proposal<FeeRuleT, NoteRef>,
    params: &P,
) {
    println!("{label}:");
    println!(
        "  Min target height: {}",
        u32::from(proposal.min_target_height()),
    );
    println!("  Fee rule: {:?}", proposal.fee_rule());
    if let Some(version) = proposal.proposed_version() {
        println!("  Transaction version: {version:?}");
    }
    let steps = proposal.steps();
    println!("  Steps ({}):", steps.len());
    let net = params.network_type();
    for (i, step) in steps.iter().enumerate() {
        print_step(i, step, params, net);
    }
}

fn print_step<P: Parameters, NoteRef>(
    index: usize,
    step: &Step<NoteRef>,
    params: &P,
    net: NetworkType,
) {
    println!("    Step {index}:");
    println!("      Shielding: {}", step.is_shielding());
    print_payments(step.transaction_request(), step.payment_pools(), net);
    print_transparent_inputs(step.transparent_inputs(), params, net);
    print_shielded_inputs(step.shielded_inputs(), step.anchor_height(), net);
    print_prior_step_inputs(step.prior_step_inputs());
    print_balance(step.balance(), net);
}

fn print_payments(
    request: &TransactionRequest,
    payment_pools: &BTreeMap<usize, PoolType>,
    net: NetworkType,
) {
    let payments = request.payments();
    println!("      Payments ({}):", payments.len());
    for (idx, payment) in payments {
        let pool = match payment_pools.get(idx) {
            Some(PoolType::Transparent) if pays_pq_p2sh(payment.recipient_address(), net) => {
                "Transparent (PQ P2SH)".to_owned()
            }
            Some(p) => p.to_string(),
            None => "?".to_owned(),
        };
        println!("        [{idx}] -> {}", payment.recipient_address());
        println!(
            "            Amount: {}",
            payment
                .amount()
                .map(|v| format_zec(v, net))
                .unwrap_or_else(|| "<unspecified>".to_owned()),
        );
        println!("            Pool: {pool}");
        if let Some(memo) = payment.memo() {
            print_memo(12, memo);
        }
        if let Some(label) = payment.label() {
            println!("            Label: {label}");
        }
        if let Some(message) = payment.message() {
            println!("            Message: {message}");
        }
        for (k, v) in payment.other_params() {
            println!("            {k}: {v}");
        }
    }
}

/// A Unified Address has one transparent receiver, so a transparent payment to one
/// that holds a PQ P2SH receiver pays that receiver.
fn pays_pq_p2sh(address: &ZcashAddress, net: NetworkType) -> bool {
    matches!(
        address.clone().convert_if_network::<Address>(net),
        Ok(Address::Unified(ua)) if ua.has_pq_p2sh()
    )
}

fn print_transparent_inputs<P: Parameters, A>(
    inputs: &[WalletTransparentOutput<A>],
    params: &P,
    net: NetworkType,
) {
    if inputs.is_empty() {
        return;
    }
    println!("      Transparent inputs ({}):", inputs.len());
    for input in inputs {
        let outpoint = input.outpoint();
        println!(
            "        - {}:{}  {}  -> {}",
            zcash_protocol::TxId::from_bytes(*outpoint.hash()),
            outpoint.n(),
            format_zec(input.value(), net),
            transparent_receiver_string(&input.recipient(), params),
        );
    }
}

fn print_shielded_inputs<NoteRef>(
    inputs: Option<&ShieldedInputs<NoteRef>>,
    anchor_height: Option<BlockHeight>,
    net: NetworkType,
) {
    let Some(inputs) = inputs else {
        return;
    };
    let notes = inputs.notes();
    // A step that spends shielded notes always binds a concrete anchor; fall back
    // gracefully rather than panicking should that invariant ever not hold.
    let anchor_height = anchor_height
        .map(|h| u32::from(h).to_string())
        .unwrap_or_else(|| "<unset>".to_owned());
    println!(
        "      Shielded inputs ({}) at anchor height {anchor_height}:",
        notes.len(),
    );
    for received in notes.iter() {
        print_received_note(received, net);
    }
}

fn print_received_note<NoteRef>(received: &ReceivedNote<NoteRef, Note>, net: NetworkType) {
    let pool = match received.note() {
        Note::Sapling(_) => "Sapling",
        Note::Orchard { pool, .. } => match pool {
            orchard::ValuePool::Orchard => "Orchard",
            orchard::ValuePool::Ironwood => "Ironwood",
        },
    };
    println!(
        "        - {pool} {}:{}  {}",
        received.txid(),
        received.output_index(),
        format_zec(received.note().value(), net),
    );
}

fn print_prior_step_inputs(refs: &[StepOutput]) {
    if refs.is_empty() {
        return;
    }
    println!("      Prior step inputs ({}):", refs.len());
    for r in refs {
        let kind = match r.output_index() {
            StepOutputIndex::Payment(j) => format!("Payment {j}"),
            StepOutputIndex::Change(j) => format!("Change {j}"),
        };
        println!("        - Step {} {kind}", r.step_index());
    }
}

fn print_balance(balance: &TransactionBalance, net: NetworkType) {
    let changes = balance.proposed_change();
    println!("      Change outputs ({}):", changes.len());
    for change in changes {
        let mut line = format!(
            "        - {} {}",
            change.output_pool(),
            format_zec(change.value(), net),
        );
        if change.is_ephemeral() {
            line.push_str(" [ephemeral]");
        }
        println!("{line}");
        if let Some(memo) = change.memo() {
            print_memo(12, memo);
        }
    }
    println!("      Fee: {}", format_zec(balance.fee_required(), net));
}

fn print_memo(indent: usize, memo: &MemoBytes) {
    let pad = " ".repeat(indent);
    match Memo::try_from(memo) {
        Ok(Memo::Empty) => {}
        Ok(Memo::Text(text)) => println!("{pad}Memo (text): {}", &*text),
        Ok(Memo::Arbitrary(bytes)) => {
            println!("{pad}Memo (arbitrary): {}", hex::encode(&bytes[..]))
        }
        Ok(Memo::Future(bytes)) => {
            println!("{pad}Memo (future): {}", hex::encode(bytes.as_slice()))
        }
        Err(_) => println!("{pad}Memo (raw): {}", hex::encode(memo.as_slice())),
    }
}

/// Returns the encoding of a transparent receiver of the wallet: the transparent address of
/// a legacy receiver, or the post-quantum-only Unified Address of a post-quantum receiver.
fn transparent_receiver_string<P: Parameters>(
    receiver: &zcash_keys::address::TransparentReceiver,
    params: &P,
) -> String {
    match (receiver.legacy(), receiver.pq_p2sh()) {
        (Some(address), _) => address.encode(params),
        (None, Some(pq)) => {
            zcash_keys::address::UnifiedAddress::from_pq_p2sh_receiver(None, *pq, None, None)
                .encode(params)
        }
        (None, None) => "(unknown transparent receiver)".to_owned(),
    }
}
