"""Run the `wallet send-manual` round trip against a fresh NU8 regtest chain."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from bonsai_regtest import NU8_BRANCH, NU8_HEIGHT, rpc, start_services, wait_until_ready


BOB_PAYMENT = 100_000
PQ_PAYMENT = 200_000
BOB_SECOND_PAYMENT = 50_000
ZIP233_AMOUNT = 1_000


def parse_unspent(listing):
    """Returns each `list-unspent` line as its input reference and its value in zatoshis."""
    unspent = {}
    for line in listing.splitlines():
        reference, amount, _ticker = line.split()
        whole, fraction = amount.split(".")
        unspent[reference] = int(whole) * 100_000_000 + int(fraction)
    return unspent


def run_round_trip(args, directory, services):
    rpc_port, server, lightwalletd, wallet_config = start_services(args, directory, services)

    def devtool(*command, timeout=30, check=True):
        return subprocess.run(
            [args.devtool, *command],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=check,
        )

    def wallet(*command, name="alice", **options):
        return devtool("wallet", "-w", directory / name, *command, **options)

    identity = directory / "alice-identity"
    bob_identity = directory / "bob-identity"
    wallet(
        "init", "--name", "Alice", "-i", identity, "-n", "regtest", "--birthday", "2",
        "--activation-heights", wallet_config, "-s", server,
    )
    wallet(
        "init", "--name", "Bob", "-i", bob_identity, "-n", "regtest", "--birthday", "2",
        "--activation-heights", wallet_config, "-s", server, name="bob",
    )
    assert json.loads(wallet("get-info", "-s", server).stdout)["chain_name"] == "regtest"
    wallet("sync", "-s", server)
    wallet("sync", "-s", server, name="bob")

    # Bob's external P2PKH address at index 0, which the wallet watches from `init`. A
    # generated Unified Address would take its transparent index from the next valid Sapling
    # diversifier index, which can fall outside the range that the wallet may reserve.
    bob_derivation = wallet(
        "derive-path", "-i", bob_identity, "transparent", "m/44'/1'/0'/0/0", name="bob",
    )
    bob_address = next(
        line.split(": ", 1)[1] for line in bob_derivation.stdout.splitlines()
        if line.startswith(" - P2PKH address: ")
    )
    pq_details = dict(
        line.split(": ", 1)
        for line in wallet("bonsai", "address", "-i", identity, "--details").stdout.splitlines()
    )
    pq_address = pq_details["Unified Address"]
    # `wallet init` stores the PQ receiver of ZIP 333 key index 0, so sync finds coins paid to it.
    stored = wallet("list-addresses", "--receiver", "pq").stdout
    assert stored.splitlines() == [f"Receiver(pq): {pq_address}"], stored
    pq_scheme = int(pq_details["Receiver"][:2], 16)
    pq_commitment = pq_details["Receiver"][2:]

    def p2pkh_address(index):
        derivation = wallet("derive-path", "-i", identity, "transparent", f"m/44'/1'/0'/0/{index}")
        return next(
            line.split(": ", 1)[1] for line in derivation.stdout.splitlines()
            if line.startswith(" - P2PKH address: ")
        )

    def mine_coin(recipient):
        block, = rpc(rpc_port, "generatetoaddress", 1, recipient)
        txid = rpc(rpc_port, "getblock", block)["tx"][0]
        tx = rpc(rpc_port, "getrawtransaction", txid, 1)
        coin, = [
            item for item in tx["vout"] if recipient in item["scriptPubKey"]["addresses"]
        ]
        return tx, coin

    def sync(name="alice"):
        # lightwalletd can report the node's tip before it serves the tip's compact block, so
        # the wallet syncs until it has scanned the node's tip.
        tip_height = rpc(rpc_port, "getblockcount")

        def synced():
            wallet("sync", "-s", server, name=name, timeout=120)
            return balance(name)["chain_tip_height"] == tip_height

        wait_until_ready(lightwalletd, synced)

    def mine_transaction(label, txid, version):
        block, = rpc(rpc_port, "generate", 1)
        assert txid in rpc(rpc_port, "getblock", block)["tx"], (label, txid, block)
        tx = rpc(rpc_port, "getrawtransaction", txid, 1)
        assert tx["confirmations"] >= 1
        assert tx["version"] == version, (label, tx["version"])
        print(f"{label} mined at height {tx['height']} in {block}: {txid}", flush=True)
        return tx

    def unspent():
        return parse_unspent(wallet("list-unspent").stdout)

    def balance(name="alice"):
        return json.loads(
            wallet("balance", "--json", "--min-confirmations", "1", name=name).stdout
        )

    def send_manual(*options):
        sent = wallet("send-manual", "-i", identity, *options, "-s", server, timeout=300)
        return sent.stdout.strip().splitlines()[-1]

    # 1. Two coinbase coins at external P2PKH indices 0 and 1, matured by 100 blocks.
    coins = [mine_coin(p2pkh_address(index)) for index in (0, 1)]
    rpc(rpc_port, "generate", 100)
    tip = rpc(rpc_port, "getblockchaininfo")
    assert tip["blocks"] >= NU8_HEIGHT
    assert tip["consensus"]["chaintip"] == NU8_BRANCH
    sync()
    coin_inputs = [f"transparent:{tx['txid']}:{coin['n']}" for tx, coin in coins]
    listed = unspent()
    for (_, coin), reference in zip(coins, coin_inputs):
        assert listed.get(reference) == coin["valueZat"], (reference, listed)
    coin_total = sum(coin["valueZat"] for _, coin in coins)

    # 2. Coinbase to Ironwood: both coins, no outputs, all change to Ironwood.
    shield_txid = send_manual(
        "--input", coin_inputs[0], "--input", coin_inputs[1], "--change-pool", "ironwood",
    )
    # Without a PQ part, the transaction has the builder's default version at NU8.
    shield = mine_transaction("coinbase to Ironwood", shield_txid, 6)
    assert [(i["txid"], i["vout"]) for i in shield["vin"]] == [
        (tx["txid"], coin["n"]) for tx, coin in coins
    ]
    assert shield["vout"] == [] and shield.get("pqvout", []) == []
    assert len(shield["ironwood"]["actions"]) == 2
    shield_change = -shield["ironwood"]["valueBalanceZat"]
    # ZIP 317 Revision 3 at NU8, with the Revision 2 marginal fee of 1000 zatoshis (from NU7 on
    # regtest). Two v6 P2PKH inputs of 150 bytes each are 300 legacy bytes:
    # ceiling((5 * 300 + 0) / (5 * 160)) = ceiling(1500 / 800) = 2 input actions. No transparent
    # outputs. The Ironwood change output alone is padded to 2 actions.
    # (max(2, 0) + 2) * 1000 = 4000.
    assert coin_total - shield_change == 4_000, coin_total - shield_change
    sync()

    # 3. The one-confirmation Ironwood note pays Bob's P2PKH receiver and Alice's PQ receiver.
    listed = unspent()
    note_input, = [reference for reference in listed if reference.startswith("ironwood:")]
    assert note_input.startswith(f"ironwood:{shield_txid}:"), note_input
    assert listed[note_input] == shield_change, (listed[note_input], shield_change)
    assert not any(reference in listed for reference in coin_inputs), listed
    pay_txid = send_manual(
        "--input", note_input,
        "--output", f"{bob_address}:{BOB_PAYMENT}",
        "--output", f"{pq_address}:{PQ_PAYMENT}",
        "--change-pool", "ironwood",
    )
    # The PQ output requires version 7.
    pay = mine_transaction("Ironwood to mixed outputs", pay_txid, 7)
    assert pay["vin"] == [] and pay.get("pqvin", []) == []
    bob_output, = pay["vout"]
    assert bob_output["valueZat"] == BOB_PAYMENT
    assert bob_address in bob_output["scriptPubKey"]["addresses"]
    pq_output, = pay["pqvout"]
    assert (pq_output["valueZat"], pq_output["scheme"], pq_output["commitment"]) == (
        PQ_PAYMENT, pq_scheme, pq_commitment,
    )
    # One Ironwood spend and the Ironwood change share one action, padded to 2.
    assert len(pay["ironwood"]["actions"]) == 2
    # No transparent inputs. The P2PKH output (34 bytes) and the PQ output (42 bytes) are 76
    # transparent output bytes: ceiling(76 / 34) = 3 actions. The Ironwood spend and change
    # are 2 actions. (max(0, 3) + 2) * 1000 = 5000.
    pay_fee = pay["ironwood"]["valueBalanceZat"] - BOB_PAYMENT - PQ_PAYMENT
    assert pay_fee == 5_000, pay_fee
    sync()
    sync("bob")

    # 4. Balances at one confirmation.
    alice = balance()
    assert alice["ironwood_spendable"] == shield_change - BOB_PAYMENT - PQ_PAYMENT - pay_fee, alice
    assert alice["pq_spendable"] == PQ_PAYMENT, alice
    pq_listed = [
        reference for reference in unspent() if reference.startswith(f"transparent:{pay_txid}:")
    ]
    assert pq_listed == [f"transparent:{pay_txid}:{pq_output['n']}"], pq_listed
    bob = balance("bob")
    assert bob["transparent_spendable"] == BOB_PAYMENT, bob
    print(f"Alice: {alice}\nBob: {bob}", flush=True)

    # 5. A dry run that builds a transaction leaves the wallet file and its unspent list
    # unchanged. A dry run refuses the spent note.
    listed = unspent()
    change_input, = [reference for reference in listed if reference.startswith("ironwood:")]
    assert change_input.startswith(f"ironwood:{pay_txid}:"), change_input
    change_value = listed[change_input]
    assert change_value == alice["ironwood_spendable"], (change_value, alice)
    wallet_file = directory / "alice" / "data.sqlite"
    before = (hashlib.sha256(wallet_file.read_bytes()).hexdigest(), listed)
    dry_run = wallet(
        "send-manual", "--dry-run", "--input", change_input,
        "--output", f"{bob_address}:{BOB_PAYMENT}",
    )
    assert f"Input  {change_input} ({change_value} zat," in dry_run.stdout, dry_run.stdout
    after = (hashlib.sha256(wallet_file.read_bytes()).hexdigest(), unspent())
    assert after == before, (before, after)
    refused = wallet("send-manual", "--dry-run", "--input", note_input, check=False)
    assert refused.returncode != 0, refused.stdout
    assert f"the wallet records input {note_input} but cannot spend it" in refused.stderr, (
        refused.stderr
    )

    # 6. The PQ coin and the Ironwood change note pay Bob and remove ZIP233_AMOUNT from
    # circulation, with Ironwood change.
    pq_input = f"transparent:{pay_txid}:{pq_output['n']}"
    burn_txid = send_manual(
        "--input", pq_input,
        "--input", change_input,
        "--output", f"{bob_address}:{BOB_SECOND_PAYMENT}",
        "--change-pool", "ironwood",
        "--zip233-amount", str(ZIP233_AMOUNT),
    )
    # The PQ input and the nonzero ZIP 233 amount require version 7.
    burn = mine_transaction("PQ and Ironwood to Bob with a ZIP 233 amount", burn_txid, 7)
    assert burn["vin"] == [], burn["vin"]
    pq_spent, = burn["pqvin"]
    assert (pq_spent["txid"], pq_spent["vout"]) == (pay_txid, pq_output["n"]), pq_spent
    bob_second, = burn["vout"]
    assert bob_second["valueZat"] == BOB_SECOND_PAYMENT
    assert bob_address in bob_second["scriptPubKey"]["addresses"]
    assert burn.get("pqvout", []) == []
    # One Ironwood spend and the Ironwood change share one action, padded to 2.
    assert len(burn["ironwood"]["actions"]) == 2
    burn_change = change_value - burn["ironwood"]["valueBalanceZat"]
    # zebrad reports the ZIP 233 amount as the value pool delta of bundle type 6, and the fee
    # as the delta of bundle type 5. Each delta is negative, as the value leaves the
    # transaction.
    deltas = {delta["bundleType"]: delta["valueZat"] for delta in burn["valuePoolDeltas"]}
    assert deltas[6] == -ZIP233_AMOUNT, burn["valuePoolDeltas"]
    burn_fee = PQ_PAYMENT + change_value - BOB_SECOND_PAYMENT - ZIP233_AMOUNT - burn_change
    assert deltas[5] == -burn_fee, (burn["valuePoolDeltas"], burn_fee)
    # ZIP 317 Revision 3 at NU8. The PQ input is a single-key input of 7903 bytes and the
    # transaction has no legacy input, so the input actions are
    # ceiling((5 * 0 + 7903) / (5 * 160)) = ceiling(7903 / 800) = 10. The P2PKH output is 34
    # bytes: ceiling(34 / 34) = 1 action. The Ironwood spend and change are 2 actions.
    # (max(10, 1) + 2) * 1000 = 12000.
    assert burn_fee == 12_000, burn_fee
    sync()
    sync("bob")
    listed = unspent()
    assert pq_input not in listed and change_input not in listed, listed
    burn_change_input, = [reference for reference in listed if reference.startswith("ironwood:")]
    assert burn_change_input.startswith(f"ironwood:{burn_txid}:"), burn_change_input
    assert listed[burn_change_input] == burn_change, (listed, burn_change)
    alice = balance()
    assert alice["ironwood_spendable"] == burn_change, alice
    assert alice["pq_spendable"] == 0, alice
    bob = balance("bob")
    assert bob["transparent_spendable"] == BOB_PAYMENT + BOB_SECOND_PAYMENT, bob
    print(f"Alice: {alice}\nBob: {bob}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for binary in ("devtool", "zebrad", "lightwalletd"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    args = parser.parse_args()
    for binary in ("devtool", "zebrad", "lightwalletd"):
        setattr(args, binary, getattr(args, binary).resolve(strict=True))

    with tempfile.TemporaryDirectory(prefix="devtool-send-manual-regtest-") as temporary:
        directory = Path(temporary)
        try:
            with ExitStack() as services:
                run_round_trip(args, directory, services)
        except Exception as failure:
            if isinstance(failure, subprocess.CalledProcessError):
                print(failure.cmd, failure.stdout, failure.stderr)
            for name in ("zebrad", "lightwalletd", "lightwalletd-stdout"):
                log = directory / f"{name}.log"
                if log.exists():
                    print(f"=== {name} ===\n" + "\n".join(log.read_text().splitlines()[-20:]))
            raise


if __name__ == "__main__":
    main()
