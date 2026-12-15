"""Run the Bonsai CLI round trip against a fresh NU8 regtest chain."""

import argparse
from contextlib import ExitStack, contextmanager
import json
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
def daemon(command, log):
    with log.open("w") as output:
        process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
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


def run_round_trip(args, directory, services):
    p2p_port, rpc_port, grpc_port, http_port = local_ports(4)
    server = f"127.0.0.1:{grpc_port}"
    node_config = directory / "zebrad.toml"
    node_activations = "\n".join(f'"{node}" = {height}' for node, _, height in ACTIVATIONS)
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
        "".join(f"{wallet} = {height}\n" for _, wallet, height in ACTIVATIONS)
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
    rpc(rpc_port, "generate", 1)
    lightwalletd = services.enter_context(
        daemon(
            [
                args.lightwalletd,
                "--rpchost", "127.0.0.1",
                "--rpcport", str(rpc_port),
                "--rpcuser", "regtest",
                "--rpcpassword", "regtest",
                "--grpc-bind-addr", server,
                "--http-bind-addr", f"127.0.0.1:{http_port}",
                "--no-tls-very-insecure",
                "--data-dir", directory / "lightwalletd",
                "--log-file", directory / "lightwalletd.log",
            ],
            directory / "lightwalletd-stdout.log",
        )
    )

    identity = directory / "identity"

    def wallet(*command):
        return subprocess.run(
            [args.devtool, "wallet", "-w", directory / "wallet", *command],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=True,
        )

    def lightwalletd_ready():
        try:
            with socket.create_connection(("127.0.0.1", grpc_port), timeout=0.25):
                return True
        except OSError:
            return False

    wait_until_ready(lightwalletd, lightwalletd_ready)
    wallet(
        "init", "--name", "Bonsai regtest", "-i", identity, "-n", "regtest",
        "--activation-heights", wallet_config, "-s", server,
    )
    assert json.loads(wallet("get-info", "-s", server).stdout)["chain_name"] == "regtest"
    derivation = wallet("derive-path", "-i", identity, "transparent", "m/44'/1'/0'/0/0")
    address = next(
        line.split(": ", 1)[1] for line in derivation.stdout.splitlines()
        if line.startswith(" - P2PKH address: ")
    )
    source_block, = rpc(rpc_port, "generatetoaddress", 1, address)
    source_txid = rpc(rpc_port, "getblock", source_block)["tx"][0]
    source = rpc(rpc_port, "getrawtransaction", source_txid, 1)
    source_coin, = [
        item for item in source["vout"] if address in item["scriptPubKey"]["addresses"]
    ]
    source_file = directory / "source.bin"
    source_file.write_bytes(bytes.fromhex(source["hex"]))
    rpc(rpc_port, "generate", 100)
    tip = rpc(rpc_port, "getblockchaininfo")
    assert tip["blocks"] >= NU8_HEIGHT
    assert tip["consensus"]["chaintip"] == NU8_BRANCH

    def build_and_mine(command, previous, index, *options):
        output = directory / f"{command}.bin"
        tip_height = rpc(rpc_port, "getblockcount")
        height = tip_height + 1
        wallet(
            "bonsai", command, "-i", identity,
            "--previous-transaction", previous, "--output-index", str(index),
            "--target-height", str(height), "--output", output, *options,
        )
        # GetLightdInfo is cached by lightwalletd, including its branch ID.
        wait_until_ready(
            lightwalletd,
            lambda: json.loads(wallet("get-info", "-s", server).stdout)["chain_tip_height"]
            == tip_height,
        )
        txid = wallet("bonsai", "broadcast", "--transaction", output, "-s", server).stdout.strip()
        block, = rpc(rpc_port, "generate", 1)
        assert txid in rpc(rpc_port, "getblock", block)["tx"], (command, txid, block)
        tx = rpc(rpc_port, "getrawtransaction", txid, 1)
        assert tx["confirmations"] >= 1
        assert tx["version"] == 7
        assert bytes.fromhex(tx["hex"]) == output.read_bytes()
        print(f"{command} mined at height {height} in {block}: {txid}", flush=True)
        return output, tx

    fund_file, fund = build_and_mine("fund", source_file, source_coin["n"])
    coin, = fund["pqvout"]
    assert (fund["vin"][0]["txid"], fund["vin"][0]["vout"]) == (source_txid, source_coin["n"])
    assert coin["parameterSet"] == "bonsai"
    assert source_coin["valueZat"] - coin["valueZat"] == 2_000

    _, spend = build_and_mine("spend", fund_file, coin["n"], "--address", address)
    spent, = spend["pqvin"]
    assert (spent["txid"], spent["vout"]) == (fund["txid"], coin["n"])
    returned, = spend["vout"]
    assert address in returned["scriptPubKey"]["addresses"]
    # ZIP 317 Revision 3: a single-key Bonsai input counts as 10 logical actions.
    assert coin["valueZat"] - returned["valueZat"] == 10_000
    print(f"Returned {returned['valueZat']} zatoshis to the original wallet receiver.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for binary in ("devtool", "zebrad", "lightwalletd"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    args = parser.parse_args()
    for binary in ("devtool", "zebrad", "lightwalletd"):
        setattr(args, binary, getattr(args, binary).resolve(strict=True))

    with tempfile.TemporaryDirectory(prefix="devtool-bonsai-regtest-") as temporary:
        directory = Path(temporary)
        try:
            with ExitStack() as services:
                run_round_trip(args, directory, services)
        except Exception as failure:
            if isinstance(failure, subprocess.CalledProcessError):
                print(failure.stdout, failure.stderr)
            for name in ("zebrad", "lightwalletd", "lightwalletd-stdout"):
                log = directory / f"{name}.log"
                if log.exists():
                    print(f"=== {name} ===\n" + "\n".join(log.read_text().splitlines()[-20:]))
            raise


if __name__ == "__main__":
    main()
