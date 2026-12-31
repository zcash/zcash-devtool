"""Spend with an imported Sapling key, in a wallet without a seed, on a regtest chain."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile

from bonsai_regtest import rpc, start_chain, wait_until_ready


FIRST_FUNDS = 10_000_000
SECOND_FUNDS = 5_000_000
PAYMENT = 100_000
# From NU8, no transaction may add value to the Sapling pool (ZIP 219). The chain activates NU8
# after a coinbase coin matures and funds the keys, so that the keys spend before and after NU8.
NU8_HEIGHT = 110


def run_round_trip(args, directory, services):
    _, zinder, rpc_port, server, _, heights = start_chain(
        args, directory, services, 2, nu8_height=NU8_HEIGHT,
    )

    def wallet(name, *command, secret=None, timeout=60, check=True):
        return subprocess.run(
            [args.devtool, "wallet", "-w", directory / name, *command],
            input=secret or "", capture_output=True, text=True, timeout=timeout, check=check,
        )

    def refused(name, *command, **options):
        result = wallet(name, *command, check=False, **options)
        assert result.returncode != 0, result.stdout
        return result.stdout + result.stderr

    def balance(name, *account):
        output = wallet(name, "balance", *account, "--json", "--min-confirmations", "1").stdout
        return json.loads(output)

    def sync(name, *account):
        # Wait for the wallet to scan the tip of the node.
        tip_height = rpc(rpc_port, "getblockcount")

        def synced():
            wallet(name, "sync", "-s", server, timeout=120)
            return balance(name, *account)["chain_tip_height"] == tip_height

        wait_until_ready(zinder, synced)

    def mine(txid):
        block, = rpc(rpc_port, "generate", 1)
        assert txid in rpc(rpc_port, "getblock", block)["tx"], (txid, block)
        return rpc(rpc_port, "getrawtransaction", txid, 1)

    def imported_account(result):
        """Returns the account and the Sapling address that an import prints."""
        lines = result.stdout.splitlines()
        account = next(line.split(" ", 1)[1] for line in lines if line.startswith("Account "))
        address = next(
            line.split(": ", 1)[1] for line in lines
            if line.startswith("Default Sapling address: ")
        )
        return account, address

    def accounts(name):
        """Returns the UUID of each account by its name."""
        uuids = {}
        for line in wallet(name, "list-accounts").stdout.splitlines():
            if line.startswith("Account "):
                uuid = line.split()[1]
            elif line.strip().startswith("Name: "):
                uuids[line.split(": ", 1)[1]] = uuid
        return uuids

    def keys_file():
        return (directory / "carol" / "keys.toml").read_text()

    alice, carol = directory / "alice-identity", directory / "carol-identity"

    # 1. Alice's seed gives two Sapling keys, of accounts that Alice's wallet does not hold.
    wallet(
        "alice", "init", "--name", "Alice", "-i", alice, "-n", "regtest", "--birthday", "2",
        "--activation-heights", heights, "-s", server,
    )
    exported = wallet(
        "alice", "display-mnemonic", "-i", alice, "--enable",
        "--expose-sapling-extsk", "5", "--expose-sapling-extsk", "6",
    )
    first_key, second_key = [line.split(" ")[1] for line in exported.stdout.splitlines()]

    # 2. Carol makes a wallet from the first key alone, and adds the second key.
    message = refused(
        "carol", "init-sapling-extsk", "--name", "paper", "-i", carol, "-s", server,
        secret="wine gesture someone\n",
    )
    assert "gesture" not in message and "secret-extended-key-main1" in message, message
    assert not (directory / "carol").exists()
    first_account, first_address = imported_account(wallet(
        "carol", "init-sapling-extsk", "--name", "paper", "-i", carol,
        "--activation-heights", heights, "-s", server, secret=first_key + "\n",
    ))
    second = ("import-sapling-extsk", "--name", "zcashd", "-i", carol, "-s", server)
    second_account, second_address = imported_account(
        wallet("carol", *second, secret=second_key + "\n")
    )
    assert "already holds" in refused("carol", *second, secret=second_key + "\n")
    assert "above the chain tip" in refused(
        "carol", *second, "--birthday", "1000000",
        secret=wallet(
            "alice", "display-mnemonic", "-i", alice, "--enable", "--expose-sapling-extsk", "7",
        ).stdout.split(" ")[1],
    )
    assert "secret-extended-key" not in keys_file()
    assert keys_file().count("[[sapling_extsk]]") == 2

    # 3. A mature coinbase coin of Alice pays both keys.
    derivation = wallet("alice", "derive-path", "-i", alice, "transparent", "m/44'/1'/0'/0/0")
    coin_address = next(
        line.split(": ", 1)[1] for line in derivation.stdout.splitlines()
        if line.startswith(" - P2PKH address: ")
    )
    block, = rpc(rpc_port, "generatetoaddress", 1, coin_address)
    rpc(rpc_port, "generate", 100)
    sync("alice")
    coinbase = rpc(rpc_port, "getblock", block)["tx"][0]
    coin = next(
        line.split()[0] for line in wallet("alice", "list-unspent").stdout.splitlines()
        if coinbase in line
    )
    funding = wallet(
        "alice", "send-manual", "-i", alice, "--input", coin,
        "--output", f"sapling@{first_address}:{FIRST_FUNDS}",
        "--output", f"sapling@{second_address}:{SECOND_FUNDS}",
        "--change-pool", "ironwood", "-s", server, timeout=300,
    )
    mine(funding.stdout.split()[-1])

    # 4. The first sync starts at Sapling activation, and finds the funds of both keys.
    sync("carol", first_account)
    assert balance("carol", first_account)["sapling_spendable"] == FIRST_FUNDS
    assert balance("carol", second_account)["sapling_spendable"] == SECOND_FUNDS

    def send(account):
        """Sends a payment from an account. Returns the fee, once the transaction is mined."""
        before = balance("carol", account)["total"]
        sent = wallet(
            "carol", "send", account, "-i", carol, "--address", coin_address,
            "--value", str(PAYMENT), "--min-confirmations", "1", "-s", server, timeout=300,
        )
        tx = mine(sent.stdout.split()[-1])
        assert len(tx["vShieldedSpend"]) >= 1, tx
        assert [out["valueZat"] for out in tx["vout"]] == [PAYMENT], tx
        sync("carol", account)
        after = balance("carol", account)
        # The change is a Sapling note, which the account can spend.
        assert after["total"] == after["sapling_spendable"], after
        fee = before - PAYMENT - after["total"]
        assert 0 < fee <= 100_000, (before, after)
        print(f"Sapling key spent in {tx['txid']}, fee {fee}", flush=True)

    # 5. The key signs a payment before NU8, although the wallet has no seed.
    assert rpc(rpc_port, "getblockcount") < NU8_HEIGHT - 1
    send(first_account)
    funds = {
        name: balance("carol", uuid)["total"] for name, uuid in accounts("carol").items()
    }
    assert funds.keys() == {"paper", "zcashd"}, funds

    # 6. A reset with the wrong identity changes nothing. A reset with the right one restores
    #    both accounts, and the next sync finds the same funds. The key spends after NU8 too.
    before = accounts("carol")
    refused("carol", "reset", "-i", alice, "-s", server)
    assert accounts("carol") == before
    assert balance("carol", first_account)["total"] == funds["paper"]
    rpc(rpc_port, "generate", NU8_HEIGHT - rpc(rpc_port, "getblockcount"))
    wallet("carol", "reset", "-i", carol, "-s", server)
    restored = accounts("carol")
    assert restored.keys() == funds.keys()
    sync("carol", restored["paper"])
    for name, uuid in restored.items():
        assert balance("carol", uuid)["total"] == funds[name], name
    send(restored["paper"])

    # 7. `send-manual` signs with the other key.
    note = wallet("carol", "list-unspent", restored["zcashd"]).stdout.split()[0]
    manual = wallet(
        "carol", "send-manual", "-i", carol, "--input", note,
        "--output", f"{coin_address}:{PAYMENT}", "-s", server, timeout=300,
    )
    assert len(mine(manual.stdout.split()[-1])["vShieldedSpend"]) >= 1

    # 8. A deleted account leaves its key, and the key can be imported again.
    deleted = wallet("carol", "delete-account", restored["zcashd"])
    assert "keeps the encrypted Sapling spending key" in deleted.stdout, deleted.stdout
    assert keys_file().count("[[sapling_extsk]]") == 2
    wallet("carol", *second, secret=second_key + "\n")
    assert keys_file().count("[[sapling_extsk]]") == 2
    assert "secret-extended-key" not in keys_file()
    print("Sapling key import passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for binary in ("devtool", "zebrad", "zinder"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    args = parser.parse_args()
    for binary in ("devtool", "zebrad", "zinder"):
        setattr(args, binary, getattr(args, binary).resolve(strict=True))

    with tempfile.TemporaryDirectory(prefix="devtool-sapling-extsk-regtest-") as temporary:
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
