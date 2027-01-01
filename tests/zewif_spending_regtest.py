"""Spend from the accounts of a zcashd wallet, imported from a ZeWIF file, on a regtest chain."""

import argparse
from contextlib import ExitStack
import hashlib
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
STANDALONE_FUNDS = 1_000_000
# From NU8, no transaction may add value to the Sapling pool (ZIP 219). The chain activates NU8
# after a coinbase coin matures and funds the Sapling account.
NU8_HEIGHT = 110


# No seed derives the transparent address of this key. zcashd before v4.7.0 generated every
# transparent key in this way.
STANDALONE_KEY = bytes([0x42] * 32)


def public_key(secret):
    """Returns the compressed secp256k1 public key of a spending key."""
    p = 2**256 - 2**32 - 977
    g = (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    )

    def add(a, b):
        if a is None or b is None:
            return a or b
        if a[0] == b[0] and a[1] != b[1]:
            return None
        if a == b:
            slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, p)
        else:
            slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, p)
        x = (slope * slope - a[0] - b[0]) % p
        return x, (slope * (a[0] - x) - a[1]) % p

    result = None
    for bit in f"{int.from_bytes(secret):b}":
        result = add(result, result)
        if bit == "1":
            result = add(result, g)
    return bytes([2 + result[1] % 2]) + result[0].to_bytes(32)


def double_sha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def address_of(pubkey):
    """Returns the regtest P2PKH address of a public key."""
    payload = b"\x1d\x25" + hashlib.new("ripemd160", hashlib.sha256(pubkey).digest()).digest()
    value = int.from_bytes(payload + double_sha256(payload)[:4])
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    encoded = ""
    while value:
        value, digit = divmod(value, 58)
        encoded = alphabet[digit] + encoded
    return encoded


def add_standalone_key(wallet_dat, secret, target):
    """Writes a copy of a zcashd wallet that also has a spending key without a derivation path.

    The function needs the programs `db_dump` and `db_load` of Berkeley DB.
    """
    dump = subprocess.run(
        ["db_dump", wallet_dat], capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    pubkey = public_key(secret)

    def value_of(name):
        """Returns the value of the first record with a name."""
        prefix = f" {len(name):02x}{name.encode().hex()}"
        return bytes.fromhex(dump[next(
            index for index, line in enumerate(dump) if line.startswith(prefix)
        ) + 1])

    # The DER encoding of a key is the same for every key, except for the spending key at offset
    # 8 and the public key at the end. A checksum of both keys follows it.
    record = value_of("key")
    der = record[1:-32]
    der = der[:8] + secret + der[40:-33] + pubkey
    key = record[:1] + der + double_sha256(pubkey + der)
    # Version 1 of the metadata has the creation time and no derivation path.
    metadata = (1).to_bytes(4, "little") + value_of("keymeta")[4:12]
    records = [
        f" {line.hex()}"
        for name, value in (("key", key), ("keymeta", metadata))
        for line in (bytes([len(name)]) + name.encode() + b"\x21" + pubkey, value)
    ]
    end = dump.index("DATA=END")
    dump[end:end] = records
    subprocess.run(
        ["db_load", target], input="\n".join(dump) + "\n", text=True, check=True,
    )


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
    wallet_dat = directory / "wallet.dat"
    add_standalone_key(WALLET_DAT, STANDALONE_KEY, wallet_dat)
    standalone_address = address_of(public_key(STANDALONE_KEY))
    wallet(
        "alice", "init", "--name", "Alice", "-i", identity, "-n", "regtest", "--birthday", "2",
        "--activation-heights", heights, "-s", server,
    )
    devtool(
        "zcashd-to-zewif", "-i", identity, "--export-height", "2",
        "--activation-heights", heights, wallet_dat, zewif,
    )
    created = wallet(
        "zcashd", "init-zewif", "-i", identity, "--activation-heights", heights, "-s", server,
        zewif,
    )
    assert "can spend from 2 imported account(s)" in created.stdout, created.stdout
    assert "1 new standalone transparent spending key(s)" in created.stdout, created.stdout
    assert "WARNING: this wallet did not store" not in created.stdout, created.stdout
    assert accounts("zcashd").keys() == {SAPLING, LEGACY}
    keys_file = directory / "zcashd" / "keys.toml"
    assert "secret-extended-key" not in keys_file.read_text()

    # 2. A second import of the same file changes nothing.
    before = keys_file.read_bytes()
    repeated = wallet("zcashd", "import-zewif", "-i", identity, "-s", server, zewif)
    assert "already had 2 account(s)" in repeated.stdout, repeated.stdout
    assert keys_file.read_bytes() == before
    assert accounts("zcashd").keys() == {SAPLING, LEGACY}

    # 3. Coinbase coins pay Alice, and two addresses of the account that contains the older
    #    transparent addresses of the zcashd wallet. The seed derives one of the two. Alice pays the
    #    Sapling account.
    alice_address = transparent_address("alice", "m/44'/1'/0'/0/0")
    legacy_address = transparent_address("zcashd", "m/44'/1'/2147483647'/0/0")
    block, = rpc(rpc_port, "generatetoaddress", 1, alice_address)
    rpc(rpc_port, "generatetoaddress", 1, legacy_address)
    rpc(rpc_port, "generatetoaddress", 1, standalone_address)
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

    def shield():
        return wallet(
            "zcashd", "shield", accounts("zcashd")[LEGACY], "-i", identity, "-s", server,
            timeout=300,
        )

    def without_key():
        return balance("zcashd", accounts("zcashd")[LEGACY])["transparent_without_key"]

    # Earlier versions did not store the key of the standalone address. Without the key, the wallet
    # shields only the coin at the address that the seed derives.
    complete = keys_file.read_text()
    assert complete.count("[[transparent_key]]") == 1
    assert without_key() == 0
    keys_file.write_text(complete[:complete.index("[[transparent_key]]")])
    coin_value = without_key()
    assert coin_value > 0
    shielded = shield()
    assert standalone_address in shielded.stderr, shielded.stderr
    assert len(mine(shielded.stdout.split()[-1])["vin"]) == 1
    sync("zcashd")
    send("zcashd", LEGACY)
    assert without_key() == coin_value

    # A second import adds the key, and the wallet then shields the other coin.
    repeated = wallet("zcashd", "import-zewif", "-i", identity, "-s", server, zewif)
    assert "0 new seed(s), 0 new Sapling spending key(s) and 1 new standalone" in repeated.stdout
    assert without_key() == 0
    shielded = shield()
    assert standalone_address not in shielded.stderr, shielded.stderr
    tx = mine(shielded.stdout.split()[-1])
    assert len(tx["vin"]) == 1, tx
    sync("zcashd")
    assert balance("zcashd", accounts("zcashd")[LEGACY])["transparent_spendable"] == 0
    print(f"zcashd: shielded {coin_value} at a standalone address in {tx['txid']}", flush=True)
    send("zcashd", LEGACY)

    # 5. A reset restores both accounts. The next sync finds the same funds, and both keys spend.
    funds = totals("zcashd")
    wallet("zcashd", "reset", "-i", identity, "-s", server)
    sync("zcashd")
    assert totals("zcashd") == funds
    send("zcashd", SAPLING)
    send("zcashd", LEGACY)

    # 6. Alice's wallet has another seed. It adds the accounts of the zcashd wallet as view-only. A
    #    second import adds their keys, and the wallet keeps the accounts after a reset.
    wallet("alice", "import-zewif", "--view-only", "-s", server, zewif)
    watched = accounts("alice")
    added = wallet("alice", "import-zewif", "-i", identity, "-s", server, zewif)
    assert accounts("alice") == watched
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

    # 8. Both wallets have the key of the standalone address. One pays from a coin at the address
    #    with `send-manual`, and the other with `send`.
    funding = send_manual(
        "--input", inputs("Alice", "ironwood:")[0],
        "--output", f"{standalone_address}:{STANDALONE_FUNDS}",
        "--output", f"{standalone_address}:{STANDALONE_FUNDS}",
    )
    sync("zcashd")
    coins = inputs(LEGACY, f"transparent:{funding['txid']}:")
    assert len(coins) == 2, coins
    spend = send_manual(
        "--input", coins[0], "--output", f"{MINER_ADDRESS}:{PAYMENT}",
        "--change-account", accounts("alice")[LEGACY],
    )
    assert [f"transparent:{coin['txid']}:{coin['vout']}" for coin in spend["vin"]] == coins[:1]
    # `sync` asks the server for unspent coins only. The wallet learns from `enhance` that the other
    # wallet spent a coin.
    sync("zcashd")
    wallet("zcashd", "enhance", "-s", server)
    sent = wallet(
        "zcashd", "send", accounts("zcashd")[LEGACY], "-i", identity, "--address", MINER_ADDRESS,
        "--value", str(PAYMENT), "--min-confirmations", "1", "--from-pool", "none",
        "--spend-transparent", "legacy",
        "-s", server, timeout=300,
    )
    spend = mine(sent.stdout.split()[-1])
    assert [f"transparent:{coin['txid']}:{coin['vout']}" for coin in spend["vin"]] == coins[1:]
    print("coins at a standalone address paid with `send-manual` and `send`", flush=True)
    sync("alice")

    # 9. `send-max` empties both accounts of the zcashd wallet: the Sapling notes go to a
    #    transparent address, and the Ironwood notes go to Alice. By default, the command
    #    refuses an account whose change has one confirmation.
    sync("zcashd")
    send("zcashd", LEGACY)
    alice_unified = default_address("alice", "Alice")
    early = send_max("zcashd", LEGACY, "--address", alice_unified, check=False)
    assert early.returncode != 0 and "--only-spendable" in early.stderr, early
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
