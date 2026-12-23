"""Run a local NU8 regtest chain for manual tests of the Bonsai commands.

The chain stands for the network in the threshold wallet tutorial
(doc/threshold-wallet-tutorial.md). It has four commands:

- `start` runs Zebra and lightwalletd on a fresh chain until it is stopped with Ctrl-C.
  It removes the log and the block cache of lightwalletd that an earlier `start` left in
  the directory, because they describe the earlier chain.
  It mines a block each time a transaction waits in the mempool, and then prints "Block N
  confirms", so a transaction that a wallet submits is confirmed without another command.
  It mines no other block: the chain height stays the same while users prepare and sign a
  transaction, so that transaction does not expire.
- `coin` gives one coin to a legacy transparent address: the reward of a new block, and
  100 blocks on top so that the coin can be spent.
- `mine` adds blocks, to give confirmations to a transaction.
  `coin` and `mine` return when lightwalletd has read the new blocks, so a wallet that
  syncs after them sees these blocks.
- `server` prints the address of the lightwallet server, for the `-s` option of devtool.

`coin`, `mine` and `server` talk to the chain that `start` runs with the same `--dir`.
"""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import socket
import time
from urllib.error import URLError

from bonsai_regtest import (
    ACTIVATIONS,
    MINER_ADDRESS,
    daemon,
    local_ports,
    rpc,
    wait_until_ready,
)

# The file in the chain directory that tells `coin` and `mine` where the node listens.
CHAIN_FILE = "chain.json"
# The number of blocks after which the reward of a block can be spent.
COINBASE_MATURITY = 100
# How often `start` looks for a waiting transaction, in seconds.
MEMPOOL_POLL_SECONDS = 1
# The log file of lightwalletd in the chain directory.
SERVER_LOG = "lightwalletd.log"
# The data directory of lightwalletd, which holds its block cache, in the chain directory.
SERVER_DATA = "lightwalletd"
# How long `coin` and `mine` wait for lightwalletd to read the new blocks, in seconds.
SERVER_WAIT_SECONDS = 60


def start(args):
    directory = args.dir.resolve()
    directory.mkdir(parents=True, exist_ok=True)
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
    heights = directory / "activation-heights.toml"
    heights.write_text("".join(f"{wallet} = {height}\n" for _, wallet, height in ACTIVATIONS))
    # Each `start` begins a new chain, because Zebra keeps no state. The log and the block
    # cache of an earlier lightwalletd describe the earlier chain: `wait_for_server` would
    # find its heights in the log, and lightwalletd would serve its cached blocks.
    (directory / SERVER_LOG).unlink(missing_ok=True)
    if (directory / SERVER_DATA).exists():
        shutil.rmtree(directory / SERVER_DATA)

    with ExitStack() as services:
        node = services.enter_context(
            daemon([args.zebrad, "-c", node_config, "start"], directory / "zebrad.log")
        )

        def node_ready():
            try:
                return rpc(rpc_port, "getblockcount") >= 0
            except (URLError, RuntimeError, OSError):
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
                    "--data-dir", directory / SERVER_DATA,
                    "--log-file", directory / SERVER_LOG,
                ],
                directory / "lightwalletd-stdout.log",
            )
        )

        def lightwalletd_ready():
            try:
                with socket.create_connection(("127.0.0.1", grpc_port), timeout=0.25):
                    return True
            except OSError:
                return False

        wait_until_ready(lightwalletd, lightwalletd_ready)
        (directory / CHAIN_FILE).write_text(json.dumps({"rpc_port": rpc_port, "server": server}))
        print(f"The local chain runs. Stop it with Ctrl-C.\nServer: {server}\n"
              f"Activation heights: {heights}", flush=True)
        try:
            while True:
                for process in (node, lightwalletd):
                    if process.poll() is not None:
                        raise RuntimeError(f"A server exited with status {process.returncode}")
                waiting = rpc(rpc_port, "getrawmempool")
                if waiting:
                    rpc(rpc_port, "generate", 1)
                    # The line is printed when a wallet that syncs will see the block.
                    height = wait_for_server(directory, rpc_port)
                    print(f"Block {height} confirms: {', '.join(waiting)}", flush=True)
                time.sleep(MEMPOOL_POLL_SECONDS)
        except KeyboardInterrupt:
            print("Stopping the local chain.", flush=True)
        finally:
            (directory / CHAIN_FILE).unlink(missing_ok=True)


def chain_of(directory):
    """The ports that `start` wrote for the chain in `directory`."""
    chain_file = directory.resolve() / CHAIN_FILE
    if not chain_file.exists():
        raise SystemExit(f"No local chain runs with --dir {directory}. Run `start` first.")
    return json.loads(chain_file.read_text())


def rpc_port_of(directory):
    return chain_of(directory)["rpc_port"]


def wait_for_server(directory, port):
    """Waits until lightwalletd has read every block of the node.

    lightwalletd reads new blocks from the node a moment after the node has them. A wallet
    that syncs in that moment does not see them. lightwalletd writes "Waiting for block: N"
    to its log when it has read every block below height N.
    """
    height = rpc(port, "getblockcount")
    log = directory.resolve() / SERVER_LOG
    wanted = f"Waiting for block: {height + 1}"
    for _ in range(SERVER_WAIT_SECONDS * 4):
        if log.exists() and wanted in log.read_text():
            return height
        time.sleep(0.25)
    raise SystemExit(f"lightwalletd did not read block {height} in {SERVER_WAIT_SECONDS} seconds.")


def server(args):
    print(chain_of(args.dir)["server"])


def coin(args):
    port = rpc_port_of(args.dir)
    block, = rpc(port, "generatetoaddress", 1, args.address)
    transaction = rpc(port, "getrawtransaction", rpc(port, "getblock", block)["tx"][0], 1)
    value = sum(
        output["valueZat"] for output in transaction["vout"]
        if args.address in output["scriptPubKey"].get("addresses", [])
    )
    rpc(port, "generate", COINBASE_MATURITY)
    height = wait_for_server(args.dir, port)
    print(f"{args.address} has a coin of {value} zatoshis. The chain height is {height}.")


def mine(args):
    port = rpc_port_of(args.dir)
    rpc(port, "generate", args.blocks)
    print(f"The chain height is {wait_for_server(args.dir, port)}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    starting = commands.add_parser("start", help="Run Zebra and lightwalletd until Ctrl-C.")
    for binary in ("zebrad", "lightwalletd"):
        starting.add_argument(f"--{binary}", type=Path, required=True)
    starting.set_defaults(run=start)

    coining = commands.add_parser("coin", help="Give a coin to a legacy transparent address.")
    coining.add_argument("--address", required=True)
    coining.set_defaults(run=coin)

    mining = commands.add_parser("mine", help="Add blocks to the chain.")
    mining.add_argument("blocks", type=int)
    mining.set_defaults(run=mine)

    serving = commands.add_parser("server", help="Print the address of the lightwallet server.")
    serving.set_defaults(run=server)

    for command in (starting, coining, mining, serving):
        command.add_argument(
            "--dir", type=Path, required=True,
            help="The directory of the chain: its logs, its settings and the file that "
                 "`coin` and `mine` read to find the node.",
        )
    args = parser.parse_args()
    if args.command == "start":
        for binary in ("zebrad", "lightwalletd"):
            setattr(args, binary, getattr(args, binary).resolve(strict=True))
    args.run(args)


if __name__ == "__main__":
    main()
