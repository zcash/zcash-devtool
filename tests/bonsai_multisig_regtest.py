"""Run a 2-of-3 post-quantum threshold wallet against a fresh NU8 regtest chain.

Three wallets set up the threshold wallet, each confirming the batch digests of the other
two, one of them pays to its first address, and two of the three sign a payment out of it. The test also checks that one signature is not
sufficient.

The test also checks that `wallet sync` and `wallet balance` of each cosigner show the
coins of the threshold wallet: after the payments, and after the spend.

With `--device-emulator`, Alice uses a hardware signer. Her wallet holds no seed: it gets
her keys from the device code with a key request, and the device code signs for her.
"""

import argparse
import hashlib
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import tempfile
from urllib.error import URLError

from bonsai_regtest import (
    ACTIVATIONS,
    MINER_ADDRESS,
    NU8_BRANCH,
    NU8_HEIGHT,
    daemon,
    local_ports,
    rpc,
    wait_until_ready,
)

COSIGNERS = ("Alice", "Bob", "Carol")
REQUIRED = 2
# The cosigner that uses a hardware signer when the test runs with a device emulator.
HARDWARE_COSIGNER = "Alice"
# The wallet that stands for the hardware signer: only its seed and its viewing key are
# used, to run the device code and to make the wallet of the cosigner.
DEVICE_WALLET = "AliceDevice"
# The seconds that one wallet command can take. A debug build signs slowly.
COMMAND_TIMEOUT = 300
# How a command starts the line that it prints when it makes the wallet account of a
# threshold wallet.
REGISTERED = "Registered the threshold wallet Treasury (2 of 3 signatures) as wallet account "


def run(args, directory, services):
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

    def devtool(*command, check=True):
        return subprocess.run(
            [args.devtool, *command],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=COMMAND_TIMEOUT, check=check,
        )

    def wallet(name, *command, check=True):
        return devtool("wallet", "-w", directory / name, *command, check=check)

    def multisig(name, *command, check=True):
        return wallet(name, "bonsai", "multisig", *command, check=check)

    def identity(name):
        return directory / f"{name}.identity"

    def lightwalletd_ready():
        try:
            with socket.create_connection(("127.0.0.1", grpc_port), timeout=0.25):
                return True
        except OSError:
            return False

    wait_until_ready(lightwalletd, lightwalletd_ready)
    hardware = HARDWARE_COSIGNER if args.device_emulator else None
    # The wallet that pays to the threshold wallet and submits the transactions. It needs
    # a seed, so it is not the wallet of the hardware cosigner.
    payer = "Bob" if hardware else "Alice"
    for name in (DEVICE_WALLET if name == hardware else name for name in COSIGNERS):
        wallet(
            name, "init", "--name", name, "-i", identity(name), "-n", "regtest",
            "--activation-heights", wallet_config, "-s", server,
        )

    def run_device(request, answer):
        # The device code gets the PCZT that the wallet would show as QR codes, and the
        # seed of the hardware signer. It prints what the device shows, and writes the
        # PCZT that the wallet would scan.
        device = subprocess.run(
            [args.device_emulator, device_seed.hex(), request, answer],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=COMMAND_TIMEOUT,
        )
        assert device.returncode == 0, device.stderr
        print(device.stdout, flush=True)
        return device.stdout

    if hardware:
        mnemonic = wallet(
            DEVICE_WALLET, "display-mnemonic", "-i", identity(DEVICE_WALLET), "--enable",
        ).stdout.strip()
        assert len(mnemonic.split()) == 24, "the wallet did not print its recovery phrase"
        device_seed = hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), b"mnemonic", 2048)
        # The ZIP 32 seed fingerprint.
        fingerprint = hashlib.blake2b(
            bytes([len(device_seed)]) + device_seed, digest_size=32,
            person=b"Zcash_HD_Seed_FP",
        ).hexdigest()
        viewing_key = next(
            line.split(": ", 1)[1]
            for line in wallet(DEVICE_WALLET, "list-accounts").stdout.splitlines()
            if line.strip().startswith("UFVK: ")
        )
        # The wallet of the hardware cosigner holds the viewing key and no seed.
        wallet(
            hardware, "init-fvk", "--name", hardware, "--fvk", viewing_key,
            "--seed-fingerprint", fingerprint, "--hd-account-index", "0",
            "--activation-heights", wallet_config, "-s", server,
        )

    def batch_digest(issued):
        return next(
            line.split(": ", 1)[1] for line in issued.stderr.splitlines()
            if line.startswith("Batch digest: ")
        )

    # Set up the threshold wallet. Each cosigner keeps the digest of its batch, to read it
    # out to the others.
    digests = {}
    for name in COSIGNERS:
        if name != hardware:
            digests[name] = batch_digest(multisig(
                name, "key-batch", "-i", identity(name), "--name", name, "--count", "2",
                "--out", directory / f"{name}.batch",
            ))
            continue
        request = directory / f"{name}.key-request.pczt"
        answer = directory / f"{name}.key-answer.pczt"
        multisig(name, "hardware-key-request", "--name", name, "--count", "2", "--out", request)
        # The request holds no key yet.
        early = multisig(name, "hardware-key-batch", request, check=False)
        assert early.returncode != 0 and "holds no answer" in early.stderr, early.stderr
        shown = run_device(request, answer)
        assert "Export 2 post-quantum public key(s): threshold wallet (ZIP 48)" in shown, shown
        assert "account 0, key index 0 to 1" in shown, shown
        digests[name] = batch_digest(multisig(
            name, "hardware-key-batch", answer, "--out", directory / f"{name}.batch",
        ))

    def own_keys(name):
        return ("--hardware",) if name == hardware else ("-i", identity(name))
    policy = directory / "treasury.policy"
    devtool(
        "wallet", "bonsai", "multisig", "create", "--name", "Treasury",
        "--required", str(REQUIRED),
        *[directory / f"{name}.batch" for name in COSIGNERS], "--out", policy,
    )
    policy_ids = set()
    for name in COSIGNERS:
        shown = multisig(name, "check", *own_keys(name), policy).stdout
        assert f"Signatures required: {REQUIRED} of {len(COSIGNERS)}" in shown
        # `check` shows the digest of each cosigner's batch, which the others confirm.
        for cosigner, digest in digests.items():
            assert any(
                line.startswith(f"  - {cosigner} (") and line.endswith(f"batch digest {digest}")
                for line in shown.splitlines()
            ), shown
        policy_ids.add(
            next(line.split(": ", 1)[1] for line in shown.splitlines()
                 if line.startswith("Policy ID: "))
        )
    policy_id, = policy_ids
    # `check` records nothing: a wallet shows no address of a policy that it has not
    # accepted.
    early = multisig(
        "Alice", "address", policy, "--index", "0", "--policy-backed-up", check=False,
    )
    assert early.returncode != 0, early.stdout

    def confirmations(name):
        return [
            argument for other in COSIGNERS if other != name
            for argument in ("--confirmed", other)
        ]

    threshold = f"{REQUIRED}-of-{len(COSIGNERS)}"
    # `accept` refuses while the digest of another cosigner is not confirmed, and it
    # refuses a threshold other than the agreed one.
    unconfirmed = multisig(
        "Alice", "accept", *own_keys("Alice"), policy, "--policy-id", policy_id,
        "--threshold", threshold, "--confirmed", "Bob", check=False,
    )
    assert unconfirmed.returncode != 0 and "Carol" in unconfirmed.stderr, unconfirmed.stderr
    other_threshold = multisig(
        "Alice", "accept", *own_keys("Alice"), policy, "--policy-id", policy_id,
        "--threshold", f"1-of-{len(COSIGNERS)}", *confirmations("Alice"), check=False,
    )
    assert other_threshold.returncode != 0, other_threshold.stdout
    assert "the cosigners agreed on 1-of-3" in other_threshold.stderr, other_threshold.stderr
    for name in COSIGNERS:
        # `accept` contacts no server. The first `wallet sync` of the cosigner makes the
        # wallet account of the threshold wallet.
        accepted = multisig(
            name, "accept", *own_keys(name), policy, "--policy-id", policy_id,
            "--threshold", threshold, *confirmations(name),
        )
        assert "The next `wallet sync` makes the wallet account" in accepted.stderr, accepted.stderr
    addresses = {
        multisig(
            name, "address", policy, "--index", "0", "--policy-backed-up",
        ).stdout.strip().splitlines()[-1]
        for name in COSIGNERS
    }
    threshold_address, = addresses
    assert threshold_address.startswith("turegtest1"), threshold_address
    print(f"Threshold address at index 0: {threshold_address}", flush=True)

    # Give the payer a legacy coin.
    derivation = wallet(payer, "derive-path", "-i", identity(payer), "transparent", "m/44'/1'/0'/0/0")
    address = next(
        line.split(": ", 1)[1] for line in derivation.stdout.splitlines()
        if line.startswith(" - P2PKH address: ")
    )
    rpc(rpc_port, "generatetoaddress", 1, address)
    rpc(rpc_port, "generate", 100)
    tip = rpc(rpc_port, "getblockchaininfo")
    assert tip["blocks"] >= NU8_HEIGHT
    assert tip["consensus"]["chaintip"] == NU8_BRANCH

    def server_at_tip():
        tip_height = rpc(rpc_port, "getblockcount")
        # GetLightdInfo is cached by lightwalletd, including its branch ID.
        wait_until_ready(
            lightwalletd,
            lambda: json.loads(wallet(payer, "get-info", "-s", server).stdout)["chain_tip_height"]
            == tip_height,
        )
        return tip_height

    def mine(label, shown, transaction):
        """Mines the transaction that a command with `--broadcast` wrote and submitted."""
        tip_height = rpc(rpc_port, "getblockcount")
        txid = next(
            line.split(": ", 1)[1] for line in shown.stdout.splitlines()
            if line.startswith("Transaction ID: ")
        )
        assert "The server accepted the transaction." in shown.stderr, shown.stderr
        block, = rpc(rpc_port, "generate", 1)
        assert txid in rpc(rpc_port, "getblock", block)["tx"], (label, txid, block)
        tx = rpc(rpc_port, "getrawtransaction", txid, 1)
        assert tx["confirmations"] >= 1
        assert tx["version"] == 7
        assert bytes.fromhex(tx["hex"]) == transaction.read_bytes()
        print(f"{label} mined at height {tip_height + 1}: {txid}", flush=True)
        return tx

    def sync(name):
        """Syncs the wallet until it has scanned the tip of the node."""
        tip_height = server_at_tip()

        def scanned_tip():
            done = wallet(name, "sync", "-s", server)
            # The block cache of lightwalletd can be behind the node for a moment.
            return f"Latest block height is {tip_height}" in done.stdout + done.stderr

        wait_until_ready(lightwalletd, scanned_tip)

    def threshold_balance(name, enhance=False):
        """Syncs the wallet, and returns what `wallet balance` shows for the threshold wallet.

        The result is the value in zatoshis. The function also checks that the wallet has
        one account for the threshold wallet, that `wallet sync` makes it only once, and
        that the wallet counts none of its coins as spendable by this wallet alone.

        `wallet sync` asks the server for the unspent coins, so it finds a new coin. With
        `enhance`, the function also runs `wallet enhance`, which fetches the transactions
        of each address. The wallet learns from them that a coin is spent.
        """
        sync(name)
        if enhance:
            wallet(name, "enhance", "-s", server)
        # Every accepted policy has its wallet account now, so one more sync makes none.
        assert REGISTERED not in wallet(name, "sync", "-s", server).stderr
        # Without an account, `balance` shows the account of this wallet and each
        # threshold wallet.
        own = json.loads(wallet(name, "balance", "--json").stdout)
        shown, = own["threshold_wallets"]
        assert shown["name"] == "Treasury", shown
        assert (shown["required"], shown["cosigners"]) == (REQUIRED, len(COSIGNERS)), shown
        assert own["pq_spendable"] == 0, own
        # With the account of the threshold wallet, `balance` shows that account.
        account = json.loads(wallet(name, "balance", shown["account"], "--json").stdout)
        assert account["total"] == shown["value"], (account, shown)
        assert account["pq_spendable"] == 0, account
        assert account["threshold_wallets"] == [shown], account
        line, = (
            line for line in wallet(name, "balance").stdout.splitlines()
            if line.startswith("Threshold wallet ")
        )
        zec, zatoshis = divmod(shown["value"], 100_000_000)
        assert line.startswith(f"Threshold wallet Treasury (account {shown['account']}): "), line
        assert f"{zec}.{zatoshis:08} REG" in line, line
        assert line.endswith(f"(needs {REQUIRED} of {len(COSIGNERS)} signatures)"), line
        return shown["value"]

    def pay(value):
        """The payer pays `value` zatoshis to the threshold address with the normal `send`."""
        sync(payer)
        sent = wallet(
            payer, "send", "-i", identity(payer), "--address", threshold_address,
            "--value", str(value), "-s", server,
        )
        txid = sent.stdout.strip().splitlines()[-1]
        block, = rpc(rpc_port, "generate", 1)
        assert txid in rpc(rpc_port, "getblock", block)["tx"], (txid, block)
        tx = rpc(rpc_port, "getrawtransaction", txid, 1)
        assert tx["version"] == 7
        coin, = tx["pqvout"]
        assert coin["parameterSet"] == "bonsai" and coin["valueZat"] == value, coin
        print(f"payment of {value} zatoshis mined: {txid}", flush=True)
        return (txid, coin["n"])

    # No command of the threshold wallet pays to it. The payer shields its coin, then pays to
    # the threshold address twice with `wallet send`, as to any address.
    # The first sync of the payer after `accept` makes the wallet account of the threshold
    # wallet. The account of the payer stays the account that `shield` and `send` use.
    assert REGISTERED in wallet(payer, "sync", "-s", server).stderr
    sync(payer)
    wallet(payer, "shield", "-i", identity(payer), "-s", server)
    # A shielded note is spendable after 10 confirmations.
    rpc(rpc_port, "generate", 10)
    payments = (60_000_000, 40_000_000)
    coins = set()
    for value in payments:
        coins.add(pay(value))
        # The change of a payment is spendable after 3 confirmations.
        rpc(rpc_port, "generate", 3)

    # `wallet sync` finds the coins of the threshold wallet for each cosigner, and
    # `wallet balance` shows them: the payer, whose wallet account exists since before
    # the payments, and the two cosigners whose first sync is after the payments.
    for name in COSIGNERS:
        funded = threshold_balance(name)
        assert funded == sum(payments), (name, funded)
    print(
        f"wallet balance of each cosigner shows {sum(payments)} zatoshis in the threshold wallet.",
        flush=True,
    )

    # Bob proposes a payment out of the threshold wallet. A proposal needs no key: the
    # wallet asks the server for the coins of the address, and spends both.
    proposal = directory / "spend.pczt"
    server_at_tip()
    proposed = multisig(
        "Bob", "propose", policy, "--index", "0", "--address", address,
        "--out", proposal, "-s", server,
    )
    assert f"Spends 2 coin(s) with {sum(payments)} zatoshis" in proposed.stdout, proposed.stdout

    # An address with no coin gives no proposal.
    empty = multisig(
        "Bob", "propose", policy, "--index", "1", "--address", address,
        "--out", directory / "empty.pczt", "-s", server, check=False,
    )
    assert empty.returncode != 0 and "no unspent coin" in empty.stderr, empty.stderr

    def sign_on_device(name):
        # The device code signs in place of the wallet.
        signed = directory / f"spend.{name}.pczt"
        shown = run_device(proposal, signed)
        # The device shows the threshold wallet, the recipient and the fee.
        assert f"From: {REQUIRED}-of-{len(COSIGNERS)} threshold wallet" in shown, shown
        assert f"To: {address} " in shown, shown
        assert "[Mine]" in shown and "Fee: " in shown, shown
        return signed

    def sign(name):
        if name == hardware:
            return sign_on_device(name)
        signed = directory / f"spend.{name}.pczt"
        # Without a terminal and without --yes, `sign` shows the payments, refuses and
        # writes nothing.
        unconfirmed = multisig(
            name, "sign", "-i", identity(name), policy, proposal, "--out", signed, check=False,
        )
        assert unconfirmed.returncode != 0, unconfirmed.stdout
        assert "not a terminal" in unconfirmed.stderr, unconfirmed.stderr
        assert not signed.exists()
        shown = multisig(
            name, "sign", "-i", identity(name), policy, proposal, "--out", signed, "--yes",
        )
        # ZIP 48: the signer shows each payment and the fee before it signs.
        assert f"zatoshis to {address}" in shown.stdout, shown.stdout
        assert "pays a fee of" in shown.stdout, shown.stdout
        return signed

    signed_by_alice = sign("Alice")
    signed_by_carol = sign("Carol")

    # One signature of a 2-of-3 does not make a transaction.
    refused = multisig(
        "Alice", "finalize", signed_by_alice, "--output", directory / "refused.bin", check=False,
    )
    assert refused.returncode != 0, refused.stdout
    assert not (directory / "refused.bin").exists()

    # Without --broadcast, finalize only writes the file. It accepts one file that holds
    # enough signatures, such as the output of `pczt combine`.
    combined = directory / "spend.combined.pczt"
    devtool("pczt", "combine", "-i", signed_by_alice, "-i", signed_by_carol, "-o", combined)
    unsent_file = directory / "unsent.bin"
    unsent = multisig("Alice", "finalize", combined, "--output", unsent_file)
    assert "The server accepted" not in unsent.stderr, unsent.stderr
    assert unsent_file.exists()

    # finalize merges the two signed copies, makes the transaction and submits it.
    spend_file = directory / "spend.bin"
    server_at_tip()
    spend = mine("spend", multisig(
        "Alice", "finalize", signed_by_alice, signed_by_carol, "--output", spend_file,
        "--broadcast", "-s", server,
    ), spend_file)
    spent = spend["pqvin"]
    assert {(coin["txid"], coin["vout"]) for coin in spent} == coins
    returned, = spend["vout"]
    assert address in returned["scriptPubKey"]["addresses"]
    fee = sum(payments) - returned["valueZat"]
    print(
        f"Two of three cosigners spent {len(spent)} coins with {sum(payments)} zatoshis "
        f"from the threshold wallet. Fee: {fee} zatoshis.",
        flush=True,
    )
    # ZIP 317 Revision 3: a 2-of-3 threshold input counts as 20 logical actions.
    assert fee == 40_000, fee

    # The spend took every coin of the threshold wallet. `wallet sync` alone does not
    # show that a coin is spent, so each cosigner still sees the coins. After
    # `wallet enhance`, each cosigner sees none.
    for name in COSIGNERS:
        stale = threshold_balance(name)
        assert stale == sum(payments), (name, stale)
        remaining = threshold_balance(name, enhance=True)
        assert remaining == 0, (name, remaining)
    print("wallet balance of each cosigner shows no coin after the spend.", flush=True)

    # A wallet that already scanned the chain and holds notes accepts a second policy.
    # Its next `wallet sync` makes the wallet account of that policy, and the wallet
    # keeps the balance of its own account and of the first threshold wallet.
    members = (payer, COSIGNERS[-1])
    reserve = directory / "reserve.policy"
    for name in members:
        multisig(
            name, "key-batch", "-i", identity(name), "--name", name, "--count", "1",
            "--out", directory / f"{name}.reserve.batch",
        )
    devtool(
        "wallet", "bonsai", "multisig", "create", "--name", "Reserve",
        "--required", str(len(members)),
        *[directory / f"{name}.reserve.batch" for name in members], "--out", reserve,
    )
    reserve_id = next(
        line.split(": ", 1)[1]
        for line in multisig(payer, "check", "-i", identity(payer), reserve).stdout.splitlines()
        if line.startswith("Policy ID: ")
    )
    before = json.loads(wallet(payer, "balance", "--json").stdout)
    assert before["total"] > 0, before
    for name in members:
        other, = (member for member in members if member != name)
        multisig(
            name, "accept", "-i", identity(name), reserve, "--policy-id", reserve_id,
            "--threshold", f"{len(members)}-of-{len(members)}", "--confirmed", other,
        )
    second = wallet(payer, "sync", "-s", server)
    assert (
        f"Registered the threshold wallet Reserve ({len(members)} of {len(members)} signatures) "
        "as wallet account " in second.stderr
    ), second.stderr
    sync(payer)
    wallet(payer, "enhance", "-s", server)
    after = json.loads(wallet(payer, "balance", "--json").stdout)
    assert {
        (shown["name"], shown["required"], shown["cosigners"], shown["value"])
        for shown in after.pop("threshold_wallets")
    } == {
        ("Treasury", REQUIRED, len(COSIGNERS), 0),
        ("Reserve", len(members), len(members), 0),
    }, after
    del before["threshold_wallets"]
    assert after == before, (before, after)
    print(
        f"{payer} accepted a second policy, and the wallet of {payer} kept its balance.",
        flush=True,
    )

    if hardware:
        # The hardware cosigner lost the wallet database. A new wallet without a seed holds
        # no key of the hardware signer, so it cannot check the policy.
        restored = f"{hardware}Restored"
        wallet(
            restored, "init-fvk", "--name", hardware, "--fvk", viewing_key,
            "--seed-fingerprint", fingerprint, "--hd-account-index", "0",
            "--activation-heights", wallet_config, "-s", server,
        )
        lost = multisig(restored, "check", "--hardware", policy, check=False)
        assert lost.returncode != 0, lost.stdout
        assert "hardware-key-request --policy" in lost.stderr, lost.stderr
        # The wallet asks the hardware signer for the keys of the account that the policy
        # holds, and issues no new account.
        request = directory / f"{restored}.key-request.pczt"
        answer = directory / f"{restored}.key-answer.pczt"
        asked = multisig(restored, "hardware-key-request", "--policy", policy, "--out", request)
        assert "No new multisig account is issued" in asked.stderr, asked.stderr
        shown = run_device(request, answer)
        assert "account 0, key index 0 to 1" in shown, shown
        again = multisig(
            restored, "hardware-key-batch", answer, "--out", directory / f"{restored}.batch",
        )
        # The device returned the keys of the first setup, so the batch is the same.
        assert batch_digest(again) == digests[hardware], again.stderr
        multisig(restored, "check", "--hardware", policy)
        multisig(
            restored, "accept", "--hardware", policy, "--policy-id", policy_id,
            "--threshold", threshold, *confirmations(hardware),
        )
        recovered = multisig(
            restored, "address", policy, "--index", "0", "--policy-backed-up",
        ).stdout.strip().splitlines()[-1]
        assert recovered == threshold_address, recovered
        print(
            f"{hardware} lost the wallet database and got the threshold wallet back from "
            "the hardware signer and the policy.",
            flush=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for binary in ("devtool", "zebrad", "lightwalletd"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    parser.add_argument(
        "--device-emulator", type=Path,
        help="The `pq_device` example of the Keystone firmware. With it, the wallet of "
             "Alice holds no seed: the device code gives her keys and signs for her.",
    )
    args = parser.parse_args()
    for binary in ("devtool", "zebrad", "lightwalletd"):
        setattr(args, binary, getattr(args, binary).resolve(strict=True))

    with tempfile.TemporaryDirectory(prefix="devtool-bonsai-multisig-") as temporary:
        directory = Path(temporary)
        try:
            with ExitStack() as services:
                run(args, directory, services)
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
