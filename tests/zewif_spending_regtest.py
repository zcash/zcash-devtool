"""Spend from the accounts of a zcashd wallet, imported from a ZeWIF file, on a regtest chain."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile

from bonsai_regtest import MINER_ADDRESS, rpc, start_chain, wait_until_ready


WALLET_DAT = Path(__file__).parent / "fixtures" / "zcashd" / "plaintext-regtest-wallet.dat"
SAPLING, LEGACY = "zcashd legacy sapling 0", "Legacy"
SAPLING_FUNDS = 10_000_000
PAYMENT = 100_000
PQ_PAYMENT = 200_000
# From NU8, no transaction may add value to the Sapling pool (ZIP 219). The chain activates NU8
# after a coinbase coin matures and funds the Sapling account.
NU8_HEIGHT = 110


def run_round_trip(args, directory, services):
    _, zinder, rpc_port, server, _, heights = start_chain(
        args, directory, services, 2, nu8_height=NU8_HEIGHT,
    )

    def devtool(*command, timeout=60, check=True):
        return subprocess.run(
            [args.devtool, *command],
            input="", capture_output=True, text=True, timeout=timeout, check=check,
        )

    def wallet(name, *command, **options):
        return devtool("wallet", "-w", directory / name, *command, **options)

    def balance(name, account):
        output = wallet(name, "balance", account, "--json", "--min-confirmations", "1").stdout
        return json.loads(output)

    def sync(name):
        # Wait for the wallet to scan the tip of the node.
        tip_height = rpc(rpc_port, "getblockcount")
        account = next(iter(accounts(name).values()))

        def synced():
            wallet(name, "sync", "-s", server, timeout=120)
            return balance(name, account)["chain_tip_height"] == tip_height

        wait_until_ready(zinder, synced)

    def mine(txid):
        block, = rpc(rpc_port, "generate", 1)
        assert txid in rpc(rpc_port, "getblock", block)["tx"], (txid, block)
        return rpc(rpc_port, "getrawtransaction", txid, 1)

    def accounts(name):
        """Returns the UUID of each account by its name."""
        uuids = {}
        for line in wallet(name, "list-accounts").stdout.splitlines():
            if line.startswith("Account "):
                uuid = line.split()[1]
            elif line.strip().startswith("Name: "):
                uuids[line.split(": ", 1)[1]] = uuid
        return uuids

    def transparent_address(name, path):
        """Returns the address at a path of the default seed of a wallet."""
        output = wallet(name, "derive-path", "-i", identity, "transparent", path).stdout
        return next(
            line.split(": ", 1)[1] for line in output.splitlines()
            if line.startswith(" - P2PKH address: ")
        )

    def pq_address(name, account):
        """Returns the first post-quantum address of an account."""
        uuid = accounts(name)[account]
        output = wallet(name, "list-addresses", uuid, "--receiver", "pq").stdout
        return output.splitlines()[0].split(": ", 1)[1]

    def totals(name):
        """Returns the funds of each account by its name."""
        return {
            account: balance(name, uuid)["total"] for account, uuid in accounts(name).items()
        }

    def send(name, account):
        """Sends a payment from an account, and returns the mined transaction."""
        uuid = accounts(name)[account]
        before = balance(name, uuid)["total"]
        sent = wallet(
            name, "send", uuid, "-i", identity, "--address", MINER_ADDRESS,
            "--value", str(PAYMENT), "--min-confirmations", "1", "-s", server, timeout=300,
        )
        tx = mine(sent.stdout.split()[-1])
        assert PAYMENT in [out["valueZat"] for out in tx["vout"]], tx
        sync(name)
        fee = before - PAYMENT - balance(name, uuid)["total"]
        assert 0 < fee <= 100_000, (before, fee)
        print(f"{name}: '{account}' paid in {tx['txid']}, fee {fee}", flush=True)
        return tx

    def default_address(name, account):
        """Returns the default address of an account."""
        addresses = wallet(name, "list-addresses", accounts(name)[account]).stdout
        return next(
            line.split(": ", 1)[1] for line in addresses.splitlines()
            if "Default Address: " in line
        )

    def send_max(name, account, *options, check=True):
        return wallet(
            name, "send-max", accounts(name)[account], "-i", identity, *options, "-s", server,
            timeout=300, check=check,
        )

    identity = directory / "identity"

    # 1. Export the zcashd wallet, and make a new wallet with its keys.
    zewif = directory / "wallet.zewif"
    wallet(
        "alice", "init", "--name", "Alice", "-i", identity, "-n", "regtest", "--birthday", "2",
        "--activation-heights", heights, "-s", server,
    )
    devtool(
        "zcashd-to-zewif", "-i", identity, "--export-height", "2",
        "--activation-heights", heights, WALLET_DAT, zewif,
    )
    created = wallet(
        "zcashd", "init-zewif", "-i", identity, "--activation-heights", heights, "-s", server,
        zewif,
    )
    assert "can spend from 2 imported account(s)" in created.stdout, created.stdout
    assert accounts("zcashd").keys() == {SAPLING, LEGACY}
    keys_file = directory / "zcashd" / "keys.toml"
    assert "secret-extended-key" not in keys_file.read_text()

    # 2. A second import of the same file changes nothing.
    before = keys_file.read_bytes()
    repeated = wallet("zcashd", "import-zewif", "-i", identity, "-s", server, zewif, check=False)
    assert repeated.returncode != 0 and "already has" in repeated.stderr, repeated
    assert keys_file.read_bytes() == before

    # 3. Coinbase coins pay Alice, and an address of the account that contains the older
    #    transparent addresses of the zcashd wallet. Alice pays the Sapling account.
    alice_address = transparent_address("alice", "m/44'/1'/0'/0/0")
    legacy_address = transparent_address("zcashd", "m/44'/1'/2147483647'/0/0")
    block, = rpc(rpc_port, "generatetoaddress", 1, alice_address)
    rpc(rpc_port, "generatetoaddress", 1, legacy_address)
    rpc(rpc_port, "generate", 100)
    sync("alice")
    coinbase = rpc(rpc_port, "getblock", block)["tx"][0]
    coin = next(
        line.split()[0] for line in wallet("alice", "list-unspent").stdout.splitlines()
        if coinbase in line
    )
    sapling_address = default_address("zcashd", SAPLING)
    funding = wallet(
        "alice", "send-manual", "-i", identity, "--input", coin,
        "--output", f"sapling@{sapling_address}:{SAPLING_FUNDS}",
        "--change-pool", "ironwood", "-s", server, timeout=300,
    )
    mine(funding.stdout.split()[-1])

    # 4. The stored Sapling key and the stored seed both spend.
    sync("zcashd")
    assert totals("zcashd")[SAPLING] == SAPLING_FUNDS
    assert len(send("zcashd", SAPLING)["vShieldedSpend"]) >= 1
    rpc(rpc_port, "generate", NU8_HEIGHT - rpc(rpc_port, "getblockcount"))
    sync("zcashd")
    shielded = wallet(
        "zcashd", "shield", accounts("zcashd")[LEGACY], "-i", identity, "-s", server, timeout=300,
    )
    mine(shielded.stdout.split()[-1])
    sync("zcashd")
    send("zcashd", LEGACY)

    # 5. A reset restores both accounts. The next sync finds the same funds, and both keys spend.
    funds = totals("zcashd")
    wallet("zcashd", "reset", "-i", identity, "-s", server)
    sync("zcashd")
    assert totals("zcashd") == funds
    send("zcashd", SAPLING)
    send("zcashd", LEGACY)

    # 6. Alice's wallet has another seed. It adds the accounts of the zcashd wallet, and keeps
    #    them after a reset.
    added = wallet("alice", "import-zewif", "-i", identity, "-s", server, zewif)
    assert "can spend from 2 imported account(s)" in added.stdout, added.stdout
    sync("alice")
    funds = totals("alice")
    assert funds.keys() == {"Alice", SAPLING, LEGACY}
    assert {name: funds[name] for name in (SAPLING, LEGACY)} == totals("zcashd")
    wallet("alice", "reset", "-i", identity, "-s", server)
    sync("alice")
    assert totals("alice") == funds
    for account in ("Alice", SAPLING, LEGACY):
        send("alice", account)

    # 7. One transaction spends post-quantum coins of two accounts that have different seeds.
    def inputs(account, prefix):
        listing = wallet("alice", "list-unspent", accounts("alice")[account]).stdout
        return [
            line.split()[0] for line in listing.splitlines() if line.startswith(prefix)
        ]

    def send_manual(*options):
        sent = wallet(
            "alice", "send-manual", "-i", identity, *options, "--change-pool", "ironwood",
            "-s", server, timeout=300,
        )
        tx = mine(sent.stdout.split()[-1])
        sync("alice")
        return tx

    payments = [
        option for account in ("Alice", LEGACY)
        for option in ("--output", f"{pq_address('alice', account)}:{PQ_PAYMENT}")
    ]
    funding = send_manual("--input", inputs("Alice", "ironwood:")[0], *payments)
    received = {
        account: inputs(account, f"transparent:{funding['txid']}:")
        for account in ("Alice", LEGACY)
    }
    assert [len(coins) for coins in received.values()] == [1, 1], received
    coins = [coin for coins in received.values() for coin in coins]
    spend = send_manual(
        "--input", coins[0], "--input", coins[1], "--output", f"{MINER_ADDRESS}:{PAYMENT}",
        "--change-account", accounts("alice")["Alice"],
    )
    spent = [f"transparent:{coin['txid']}:{coin['vout']}" for coin in spend["pqvin"]]
    assert spent == coins, (spent, coins)
    print(f"alice: coins of two seeds paid in {spend['txid']}", flush=True)

    # 8. `send-max` empties both accounts of the zcashd wallet: the Sapling notes go to a
    #    transparent address, and the Ironwood notes go to Alice. By default, the command
    #    refuses an account whose change has one confirmation.
    sync("zcashd")
    send("zcashd", LEGACY)
    alice_unified = default_address("alice", "Alice")
    early = send_max("zcashd", LEGACY, "--address", alice_unified, check=False)
    assert early.returncode != 0 and "Proposed transfer" not in early.stdout, early
    print(f"send-max refused: {early.stderr.strip().splitlines()[-1]}", flush=True)
    for account, address in ((SAPLING, MINER_ADDRESS), (LEGACY, alice_unified)):
        uuid = accounts("zcashd")[account]
        before = balance("zcashd", uuid)["total"]
        assert before > 0, account
        alice_before = totals("alice")["Alice"]
        sent = send_max("zcashd", account, "--address", address, "--min-confirmations", "1")
        tx = mine(sent.stdout.split()[-1])
        sync("zcashd")
        sync("alice")
        assert balance("zcashd", uuid)["total"] == 0, balance("zcashd", uuid)
        received = sum(out["valueZat"] for out in tx["vout"])
        received += totals("alice")["Alice"] - alice_before
        assert 0 < before - received <= 100_000, (before, received)
        print(f"zcashd: '{account}' sent all of {before} in {tx['txid']}", flush=True)
    print("ZeWIF import with spending keys passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for binary in ("devtool", "zebrad", "zinder"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    args = parser.parse_args()
    for binary in ("devtool", "zebrad", "zinder"):
        setattr(args, binary, getattr(args, binary).resolve(strict=True))

    with tempfile.TemporaryDirectory(prefix="devtool-zewif-regtest-") as temporary:
        directory = Path(temporary)
        try:
            with ExitStack() as services:
                run_round_trip(args, directory, services)
        except Exception as failure:
            if isinstance(failure, subprocess.CalledProcessError):
                print(failure.cmd, failure.stdout, failure.stderr)
            for name in ("zebrad", "zinder"):
                log = directory / f"{name}.log"
                if log.exists():
                    print(f"=== {name} ===\n" + "\n".join(log.read_text().splitlines()[-20:]))
            raise


if __name__ == "__main__":
    main()
