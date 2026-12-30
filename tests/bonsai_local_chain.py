"""Run a local NU8 regtest chain for manual tests of the Bonsai commands.

The chain stands for the network in the threshold wallet tutorial
(doc/threshold-wallet-tutorial.md). It has four commands:

- `start` runs Zebra and Zinder on a fresh chain until it is stopped with Ctrl-C.
  It mines a block each time a transaction waits in the mempool, and then prints "Block N
  confirms", so a transaction that a wallet submits is confirmed without another command.
  It mines no other block: the chain height stays the same while users prepare and sign a
  transaction, so that transaction does not expire.
- `coin` gives one coin to a legacy transparent address: the reward of a new block, and
  100 blocks on top so that the coin can be spent.
- `mine` adds blocks, to give confirmations to a transaction.
  `coin` and `mine` return when Zinder has read the new blocks, so a wallet that
  syncs after them sees these blocks.
- `server` prints the address of the lightwallet server, for the `-s` option of devtool.

`coin`, `mine` and `server` talk to the chain that `start` runs with the same `--dir`.
"""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import time

from bonsai_regtest import indexed, rpc, start_chain

# The file in the chain directory that tells `coin` and `mine` where the node listens.
CHAIN_FILE = "chain.json"
# The number of blocks after which the reward of a block can be spent.
COINBASE_MATURITY = 100
# How often `start` looks for a waiting transaction, in seconds.
MEMPOOL_POLL_SECONDS = 1
# How long `coin` and `mine` wait for Zinder to read the new blocks, in seconds.
SERVER_WAIT_SECONDS = 60


def start(args):
    directory = args.dir.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    with ExitStack() as services:
        node, zinder, rpc_port, server, ops_port, heights = start_chain(
            args, directory, services, 1
        )
        chain = {"rpc_port": rpc_port, "server": server, "ops_port": ops_port}
        (directory / CHAIN_FILE).write_text(json.dumps(chain))
        print(f"The local chain runs. Stop it with Ctrl-C.\nServer: {server}\n"
              f"Activation heights: {heights}", flush=True)
        try:
            while True:
                for process in (node, zinder):
                    if process.poll() is not None:
                        raise RuntimeError(f"A server exited with status {process.returncode}")
                waiting = rpc(rpc_port, "getrawmempool")
                if waiting:
                    rpc(rpc_port, "generate", 1)
                    # The line is printed when a wallet that syncs will see the block.
                    height = wait_for_server(chain)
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


def wait_for_server(chain):
    height = rpc(chain["rpc_port"], "getblockcount")
    deadline = time.monotonic() + SERVER_WAIT_SECONDS
    while time.monotonic() < deadline:
        if indexed(chain["ops_port"], height):
            return height
        time.sleep(0.25)
    raise SystemExit(f"Zinder did not read block {height} in {SERVER_WAIT_SECONDS} seconds.")


def server(args):
    print(chain_of(args.dir)["server"])


def coin(args):
    chain = chain_of(args.dir)
    port = chain["rpc_port"]
    block, = rpc(port, "generatetoaddress", 1, args.address)
    transaction = rpc(port, "getrawtransaction", rpc(port, "getblock", block)["tx"][0], 1)
    value = sum(
        output["valueZat"] for output in transaction["vout"]
        if args.address in output["scriptPubKey"].get("addresses", [])
    )
    rpc(port, "generate", COINBASE_MATURITY)
    height = wait_for_server(chain)
    print(f"{args.address} has a coin of {value} zatoshis. The chain height is {height}.")


def mine(args):
    chain = chain_of(args.dir)
    port = chain["rpc_port"]
    rpc(port, "generate", args.blocks)
    print(f"The chain height is {wait_for_server(chain)}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    starting = commands.add_parser("start", help="Run Zebra and Zinder until Ctrl-C.")
    for binary in ("zebrad", "zinder"):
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
        for binary in ("zebrad", "zinder"):
            setattr(args, binary, getattr(args, binary).resolve(strict=True))
    args.run(args)


if __name__ == "__main__":
    main()
