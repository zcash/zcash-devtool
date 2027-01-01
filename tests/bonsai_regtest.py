"""Run the Bonsai CLI round trip against a fresh NU8 regtest chain."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.request import Request, urlopen


NU8_HEIGHT = 4
NU8_BRANCH = "42e13092"
MINER_ADDRESS = "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs"
ACTIVATIONS = [
    ("Overwinter", "overwinter", 1),
    ("Sapling", "sapling", 1),
    ("Blossom", "blossom", 1),
    ("Heartwood", "heartwood", 1),
    ("Canopy", "canopy", 1),
    ("NU5", "nu5", 2),
    ("NU6", "nu6", 2),
    ("NU6.1", "nu6_1", 2),
    ("NU6.2", "nu6_2", 2),
    ("NU6.3", "nu6_3", 2),
    ("NU7", "nu7", 2),
    ("NU8", "nu8", NU8_HEIGHT),
]


def rpc(port, method, *params):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode()
    request = Request(
        f"http://127.0.0.1:{port}", body, {"Content-Type": "application/json"}
    )
    with urlopen(request, timeout=60) as response:
        reply = json.load(response)
    if reply.get("error"):
        raise RuntimeError(f"{method}: {reply['error']}")
    return reply["result"]


def local_ports(count):
    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(count)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]


@contextmanager
def daemon(command, log, *, env=None):
    with log.open("w") as output:
        process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def wait_until_ready(process, probe):
    for _ in range(120):
        if process.poll() is not None:
            raise RuntimeError(f"Server exited with status {process.returncode}")
        if probe():
            return
        time.sleep(0.25)
    raise RuntimeError("Server did not become ready")


def indexed(ops_port, height):
    try:
        with urlopen(f"http://127.0.0.1:{ops_port}/readyz", timeout=2) as response:
            status = json.load(response)
        return status["status"] == "ready" and status["current_height"] >= height
    except (URLError, OSError):
        return False


def start_chain(args, directory, services, initial_blocks, nu8_height=NU8_HEIGHT):
    activations = [
        (node, wallet, nu8_height if wallet == "nu8" else height)
        for node, wallet, height in ACTIVATIONS
    ]
    p2p_port, rpc_port, grpc_port, ops_port, control_port, query_port = local_ports(6)
    server = f"127.0.0.1:{grpc_port}"
    node_config = directory / "zebrad.toml"
    node_activations = "\n".join(f'"{node}" = {height}' for node, _, height in activations)
    node_config.write_text(f"""
[network]
network = "Regtest"
listen_addr = "127.0.0.1:{p2p_port}"
initial_testnet_peers = []

[network.testnet_parameters.activation_heights]
{node_activations}

[consensus]
checkpoint_sync = false

[mining]
miner_address = "{MINER_ADDRESS}"

[rpc]
listen_addr = "127.0.0.1:{rpc_port}"
enable_cookie_auth = false

[state]
ephemeral = true
""")
    wallet_config = directory / "activation-heights.toml"
    wallet_config.write_text(
        "".join(f"{wallet} = {height}\n" for _, wallet, height in activations)
    )
    node = services.enter_context(
        daemon([args.zebrad, "-c", node_config, "start"], directory / "zebrad.log")
    )

    def node_ready():
        try:
            return rpc(rpc_port, "getblockcount") >= 0
        except (URLError, RuntimeError):
            return False

    wait_until_ready(node, node_ready)
    rpc(rpc_port, "generate", initial_blocks)
    # Zebra starts with an empty chain. Give Zinder a fresh index on every run.
    data = services.enter_context(tempfile.TemporaryDirectory(dir=directory))
    control = f"127.0.0.1:{control_port}"
    env = {k: v for k, v in os.environ.items() if not k.startswith("ZINDER_")}
    env.update(
        ZINDER_NETWORK__NAME="zcash-regtest",
        ZINDER_NODE__JSON_RPC_ADDR=f"http://127.0.0.1:{rpc_port}",
        ZINDER_NODE__AUTH__METHOD="none",
        ZINDER_QUERY__LISTEN_ADDR=f"127.0.0.1:{query_port}",
        ZINDER_COMPAT__LISTEN_ADDR=server,
        ZINDER_OPS__LISTEN_ADDR=f"127.0.0.1:{ops_port}",
        ZINDER_INGEST_CONTROL__LISTEN_ADDR=control,
        ZINDER_INGEST_CONTROL__ADDR=f"http://{control}",
    )
    zinder = services.enter_context(
        daemon(
            [args.zinder, "serve", "--preset", "wallet", "--data-dir", data],
            directory / "zinder.log", env=env,
        )
    )
    wait_until_ready(zinder, lambda: indexed(ops_port, initial_blocks))
    return node, zinder, rpc_port, server, ops_port, wallet_config


def run_round_trip(args, directory, services):
    _, zinder, rpc_port, server, _, wallet_config = start_chain(args, directory, services, 2)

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
        "init", "--name", "Bob", "-i", bob_identity, "-n", "regtest",
        "--activation-heights", wallet_config, "-s", server, name="bob",
    )
    assert json.loads(wallet("get-info", "-s", server).stdout)["chain_name"] == "regtest"
    wallet("sync", "-s", server)
    mixed = wallet("generate-address", "--pool", "sapling", "--pool", "transparent")
    mixed_ua = next(
        line.split(": ", 1)[1] for line in mixed.stdout.splitlines()
        if line.startswith("     Address: ")
    )
    legacy_recipient = next(
        line.split("(", 1)[1].removesuffix(")") for line in mixed.stderr.splitlines()
        if line.startswith("   - Transparent P2PKH (")
    )

    def p2pkh_address(scope, index):
        derivation = wallet(
            "derive-path", "-i", identity, "transparent", f"m/44'/1'/0'/{scope}/{index}",
        )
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

    address = p2pkh_address(0, 0)
    first_address = p2pkh_address(0, 1)
    second_address = p2pkh_address(1, 0)
    source, source_coin = mine_coin(address)
    first_source, first_coin = mine_coin(first_address)
    second_source, second_coin = mine_coin(second_address)
    source_file = directory / "source.bin"
    source_file.write_bytes(bytes.fromhex(source["hex"]))
    rpc(rpc_port, "generate", 100)
    tip = rpc(rpc_port, "getblockchaininfo")
    assert tip["blocks"] >= NU8_HEIGHT
    assert tip["consensus"]["chaintip"] == NU8_BRANCH

    def wait_for_tip(tip_height):
        wait_until_ready(
            zinder,
            lambda: json.loads(wallet("get-info", "-s", server).stdout)["chain_tip_height"]
            == tip_height,
        )

    def mine_transaction(label, txid, expected_bytes=None):
        block, = rpc(rpc_port, "generate", 1)
        assert txid in rpc(rpc_port, "getblock", block)["tx"], (label, txid, block)
        tx = rpc(rpc_port, "getrawtransaction", txid, 1)
        assert tx["confirmations"] >= 1
        wait_for_tip(tx["height"])
        assert tx["version"] == 7
        if expected_bytes is not None:
            assert bytes.fromhex(tx["hex"]) == expected_bytes
        print(f"{label} mined at height {tx['height']} in {block}: {txid}", flush=True)
        return tx

    def broadcast_transaction(label, output, tip_height):
        wait_for_tip(tip_height)
        txid = wallet("bonsai", "broadcast", "--transaction", output, "-s", server).stdout.strip()
        return mine_transaction(label, txid, output.read_bytes())

    def build_and_mine_sweep(command, previous, index, *options):
        output = directory / f"sweep-{command}.bin"
        tip_height = rpc(rpc_port, "getblockcount")
        wallet(
            "bonsai", command, "-i", identity,
            "--previous-transaction", previous, "--output-index", str(index),
            "--target-height", str(tip_height + 1), "--output", output, *options,
        )
        return output, broadcast_transaction(f"sweep {command}", output, tip_height)

    fund_file, fund = build_and_mine_sweep("fund", source_file, source_coin["n"])
    coin, = fund["pqvout"]
    assert (fund["vin"][0]["txid"], fund["vin"][0]["vout"]) == (source["txid"], source_coin["n"])
    assert coin["parameterSet"] == "bonsai"
    assert source_coin["valueZat"] - coin["valueZat"] == 2_000

    _, spend = build_and_mine_sweep("spend", fund_file, coin["n"], "--address", address)
    spent, = spend["pqvin"]
    assert (spent["txid"], spent["vout"]) == (fund["txid"], coin["n"])
    returned, = spend["vout"]
    assert address in returned["scriptPubKey"]["addresses"]
    # ZIP 317 Revision 3: a single-key Bonsai input counts as 10 logical actions.
    assert coin["valueZat"] - returned["valueZat"] == 10_000
    print(f"Returned {returned['valueZat']} zatoshis to the original wallet receiver.")

    bob_key = ("-i", bob_identity, "--key-index", "7")
    bob_ua = wallet("bonsai", "address", *bob_key, name="bob").stdout.strip()
    bob_details = dict(
        line.split(": ", 1)
        for line in wallet("bonsai", "address", *bob_key, "--details", name="bob").stdout.splitlines()
    )
    assert bob_details["Unified Address"] == bob_ua
    assert bob_details["Single-key body"] == "28" + bob_details["Public key"] + "ba"
    assert len(bytes.fromhex(bob_details["Receiver"])) == 33
    bob_scheme = int(bob_details["Receiver"][:2], 16)
    bob_commitment = bob_details["Receiver"][2:]

    tip_height = rpc(rpc_port, "getblockcount")
    fund_args = (
        "bonsai", "fund", "-i", identity, "--address", bob_ua,
        "--target-height", str(tip_height + 1),
    )

    def coin_spec(tx, output):
        return f"{tx['txid']}:{output['n']}:{output['valueZat']}"

    first_input = f"{coin_spec(first_source, first_coin)}:external:1"
    second_input = f"{coin_spec(second_source, second_coin)}:internal:0"
    duplicate = wallet(
        *fund_args, "--value", "200000", "--input", first_input, "--input", first_input, check=False,
    )
    assert duplicate.returncode != 0 and "Duplicate input" in duplicate.stderr
    fund_inputs = ("--input", first_input, "--input", second_input)
    dust_change_payment = first_coin["valueZat"] + second_coin["valueZat"] - 3_001
    dust_change = wallet(*fund_args, *fund_inputs, "--value", str(dust_change_payment), check=False)
    assert dust_change.returncode != 0 and "output of 1 zatoshis is dust (minimum 54)" in dust_change.stderr
    dust_payment = wallet(*fund_args, *fund_inputs, "--value", "56", check=False)
    assert dust_payment.returncode != 0 and "output of 56 zatoshis is dust (minimum 57)" in dust_payment.stderr
    raw_fund = wallet(*fund_args, *fund_inputs, "--value", "200000").stdout.strip()
    explicit_fund_file = directory / "exact-fund.bin"
    explicit_fund_file.write_bytes(bytes.fromhex(raw_fund))
    fund = broadcast_transaction("exact fund", explicit_fund_file, tip_height)
    assert [(i["txid"], i["vout"]) for i in fund["vin"]] == [
        (first_source["txid"], first_coin["n"]), (second_source["txid"], second_coin["n"]),
    ]
    change, = fund["vout"]
    paid, = fund["pqvout"]
    assert (paid["n"], paid["valueZat"], paid["scheme"], paid["commitment"]) == (
        1, 200_000, bob_scheme, bob_commitment,
    )
    assert first_address in change["scriptPubKey"]["addresses"]
    assert first_coin["valueZat"] + second_coin["valueZat"] - change["valueZat"] - paid["valueZat"] == 3_000
    fund_inspect = devtool("inspect", fund["hex"]).stderr
    assert f"ID: {fund['txid']}" in fund_inspect
    assert "Version: V7" in fund_inspect and "Explicit fee: 3000 zatoshis" in fund_inspect
    assert "0 post-quantum transparent input(s)" in fund_inspect
    assert "output 1: 200000 zatoshis" in fund_inspect and bob_commitment in fund_inspect

    def inspect_lookup(data, *options):
        return devtool("inspect", "--lookup", "--server", server, data, *options).stderr

    # A 32-byte script has the same length as a txid. It remains a script after
    # a lookup miss.
    script = inspect_lookup("1f" + "ab" * 31)
    assert "Non-standard transparent script" in script, script

    # Raw transactions use the server's reported network. The txid form uses that
    # same server for both the transaction and its previous outputs.
    for data in (fund["hex"], fund["txid"]):
        looked_up = inspect_lookup(data)
        assert f"ID: {fund['txid']}" in looked_up and "Explicit fee: 3000 zatoshis" in looked_up, looked_up
        assert "output 1: 200000 zatoshis" in looked_up
        resolved = [
            json.loads(line.split("Previous output: ", 1)[1])
            for line in looked_up.splitlines()
            if "Previous output: " in line
        ]
        assert resolved == [
            {"value": coin["valueZat"], "script_pubkey": coin["scriptPubKey"]["hex"]}
            for coin in (first_coin, second_coin)
        ]

    explicit_coins = {"transparentcoins": [
        {"value": 1, "script_pubkey": first_coin["scriptPubKey"]["hex"]},
        {"value": 2, "script_pubkey": second_coin["scriptPubKey"]["hex"]},
    ]}
    explicit = inspect_lookup(fund["hex"], json.dumps(explicit_coins))
    assert 'Previous output: {"value":1,' in explicit
    assert 'Previous output: {"value":2,' in explicit

    tip_height = rpc(rpc_port, "getblockcount")
    spend_args = (
        "bonsai", "spend", *bob_key, "--input", coin_spec(fund, paid), "--value", "50000",
        "--address", mixed_ua, "--target-height", str(tip_height + 1),
    )
    denied = wallet(*spend_args, name="bob", check=False)
    assert denied.returncode != 0 and "--allow-transparent-fallback" in denied.stderr
    wait_for_tip(tip_height)
    txid = wallet(
        *spend_args, "--allow-transparent-fallback", "--broadcast", "-s", server, name="bob",
    ).stdout.strip()
    spend = mine_transaction("exact spend", txid)
    spent, = spend["pqvin"]
    received, = spend["vout"]
    pq_change, = spend["pqvout"]
    assert (spent["txid"], spent["vout"]) == (fund["txid"], 1)
    assert received["valueZat"] == 50_000 and legacy_recipient in received["scriptPubKey"]["addresses"]
    assert (pq_change["n"], pq_change["scheme"], pq_change["commitment"]) == (
        1, bob_scheme, bob_commitment,
    )
    # ZIP 317 Revision 3: a single-key Bonsai input counts as 10 logical actions.
    fee = paid["valueZat"] - received["valueZat"] - pq_change["valueZat"]
    assert fee == 10_000, fee

    def inspect_spend(raw, *previous):
        options = [item for path in previous for item in ("--previous-transaction", path)]
        return devtool("inspect", raw, *options).stderr

    checked = inspect_spend(spend["hex"], explicit_fund_file)
    assert f"ID: {spend['txid']}" in checked and "Version: V7" in checked
    assert "Explicit fee: 10000 zatoshis" in checked
    assert f"prevout: txid {fund['txid']}, index 1" in checked
    assert "output 1: 140000 zatoshis" in checked
    assert "PQ spend 0 verified" in checked
    assert "missing previous transaction" in inspect_spend(spend["hex"])

    for data in (spend["hex"], spend["txid"]):
        looked_up = inspect_lookup(data, "--network", "regtest")
        assert f"ID: {spend['txid']}" in looked_up and "Explicit fee: 10000 zatoshis" in looked_up, looked_up
        assert f"prevout: txid {fund['txid']}, index 1" in looked_up
        assert "output 1: 140000 zatoshis" in looked_up
        assert "PQ spend 0 verified" in looked_up

    different_network = inspect_lookup(spend["hex"], "--network", "test")
    assert "lightwalletd reports network regtest, expected test" in different_network
    assert f"ID: {spend['txid']}" in different_network
    assert "missing previous transaction" in different_network
    assert "PQ spend 0 verified" not in different_network
    from_file = inspect_lookup(
        spend["hex"], "--network", "test", "--previous-transaction", explicit_fund_file,
    )
    assert "PQ spend 0 verified" in from_file
    assert "Could not look up transparent previous outputs" not in from_file

    # Changing a byte within the signature push leaves the outpoint and script body intact.
    unlock = spent["scriptSig"]["hex"]
    bad_unlock = unlock[:32] + f"{int(unlock[32:34], 16) ^ 1:02x}" + unlock[34:]
    assert spend["hex"].count(unlock) == 1
    invalid = inspect_spend(spend["hex"].replace(unlock, bad_unlock), explicit_fund_file)
    assert "PQ spend 0 is invalid" in invalid

    # An Orchard receiver is paid through Ironwood on NU8.
    alice_ua = next(
        line.split(": ", 1)[1]
        for line in wallet("list-addresses", "--receiver", "orchard").stdout.splitlines()
        if line.startswith("Receiver(orchard): ")
    )
    spend_file = directory / "exact-spend.bin"
    spend_file.write_bytes(bytes.fromhex(spend["hex"]))
    tip_height = rpc(rpc_port, "getblockcount")
    ironwood_file = directory / "ironwood.bin"
    wallet(
        "bonsai", "spend", *bob_key, "--input", coin_spec(spend, pq_change), "--value", "20000",
        "--address", alice_ua, "--target-height", str(tip_height + 1), "--output", ironwood_file,
        name="bob", timeout=300,
    )
    ironwood = broadcast_transaction("Ironwood spend", ironwood_file, tip_height)
    ironwood_input, = ironwood["pqvin"]
    ironwood_change, = ironwood["pqvout"]
    assert (ironwood_input["txid"], ironwood_input["vout"]) == (spend["txid"], 1)
    assert ironwood["ironwood"]["valueBalanceZat"] == -20_000
    # ZIP 317 Revision 3: 10 logical actions for the Bonsai input and 2 for Ironwood.
    fee = pq_change["valueZat"] - 20_000 - ironwood_change["valueZat"]
    assert fee == 12_000, fee
    assert ironwood_change["commitment"] == bob_commitment
    assert "PQ spend 0 verified" in inspect_spend(ironwood["hex"], spend_file)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for binary in ("devtool", "zebrad", "zinder"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    args = parser.parse_args()
    for binary in ("devtool", "zebrad", "zinder"):
        setattr(args, binary, getattr(args, binary).resolve(strict=True))

    with tempfile.TemporaryDirectory(prefix="devtool-bonsai-regtest-") as temporary:
        directory = Path(temporary)
        try:
            with ExitStack() as services:
                run_round_trip(args, directory, services)
        except Exception as failure:
            if isinstance(failure, subprocess.CalledProcessError):
                print(failure.stdout, failure.stderr)
            for name in ("zebrad", "zinder"):
                log = directory / f"{name}.log"
                if log.exists():
                    print(f"=== {name} ===\n" + "\n".join(log.read_text().splitlines()[-20:]))
            raise


if __name__ == "__main__":
    main()
