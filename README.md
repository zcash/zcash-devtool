# zcash-devtool

This repository contains a CLI app for working with Zcash transactions and the
Zcash blockchain, including stateless Zcash wallet functionality based upon the
`zcash_client_backend` and `zcash_client_sqlite` crates. It is built by
developers, for developers for use in prototyping Zcash functionality, and
should not be considered production-ready. The command-line API that this tool
exposes can and will change at any time and without warning.

## Security Warnings

**DO NOT USE THIS IN PRODUCTION!!!**

This app has not been written with security in mind. It does however have affordances
such as encryption of the mnemonic seed phrases that should make it viable for small
scale experimentation, at your own risk.

## Development with Nix

The flake supports x86-64 and ARM64 on Linux and macOS. With Nix flakes enabled:

```sh
nix develop                   # Rust toolchain from rust-toolchain.toml
nix develop .#beta            # Rust beta
nix develop .#nightly         # Rust nightly
nix build                     # Release binary at ./result/bin/zcash-devtool
nix run . -- --help            # Run the CLI
nix flake check               # Build with default features and test with regtest_support
```

The test check runs the Cargo suite. To run the Python regtest scripts in
`tests/` separately, provide the `zebrad` and `zinder` binaries.

## Usage

No binary artifacts are provided for this crate; it is generally used via
`cargo run` as follows:

To obtain the help docs:
```
cargo run --release -- --help
```
To obtain the help for a specific command (in this case, `init`)
```
cargo run --release -- --help init
```

To create a new empty testnet wallet:
```
cargo run --release -- wallet -w <wallet_dir> init --name "<account_name>" -i <identity_file> -n test
cargo run --release -- wallet -w <wallet_dir> sync
```

Note: The `-i` (identity) parameter specifies an age identity file for encrypting the mnemonic phrase. The file will be generated if it doesn't exist.

See the help docs for `init` for additional information, including for how to
initialize a mainnet wallet. Initializing a mainnet wallet will require
specifying a mainnet lightwallet server, e.g.
```
cargo run --release -- wallet -w <wallet_dir> init --name "<account_name>" -i <identity_file> -n main -s zecrocks
cargo run --release -- wallet -w <wallet_dir> sync -s zecrocks
```

To restore an existing wallet from a mnemonic seed phrase, use `restore-mnemonic`:
```
cargo run --release -- wallet -w <wallet_dir> restore-mnemonic --name "<account_name>" -i <identity_file> -n test
cargo run --release -- wallet -w <wallet_dir> sync
```
You will be prompted to enter the mnemonic phrase to restore. As with `init`,
the `-i` (identity) parameter specifies an age identity file used to encrypt the
mnemonic phrase, and the file will be generated if it doesn't exist. Unless you
pass `--birthday`, the wallet's birthday defaults to the network's Sapling
activation height so that the entire history in which it could have received
funds is scanned.

Whenever you update the `zcash_client_sqlite` dependency, in order to run
necessary migrations:
```
cargo run --release -- wallet -w <wallet_dir> upgrade
```
Until you do this, every other command that opens the wallet database stops with an error that
names `wallet upgrade`, and leaves the database unchanged.

If you want to run with debug or trace logging:
```
RUST_LOG=debug cargo run --release -- wallet -w <wallet_dir> <command>
```

### Spend from a Sapling spending key without a seed

Some zcashd wallets exported their Sapling keys with `z_exportkey`, and some paper wallets print
such a key. The key starts with `secret-extended-key-main1`. To make a wallet from the key alone:

```
zcash-devtool wallet -w <wallet_dir> init-sapling-extsk --name <name> -i <identity_file> -s zecrocks
zcash-devtool wallet -w <wallet_dir> sync -s zecrocks
```

The command prompts for the key, encrypts it to the age identity and stores it in the wallet
config. It creates the identity file if the file does not exist. Keep the identity file: without
it, the wallet cannot spend. The wallet has no mnemonic, so also keep your copy of the key.

If you know that the key received no funds before some height, give that height with
`--birthday`. Without this option, the first sync scans every block since Sapling activation,
which takes a long time on Mainnet.

Each key is one account. If you hold several keys, import the others into the same wallet before
you sync. `import-sapling-extsk` also adds a key to a wallet that has a mnemonic:

```
zcash-devtool wallet -w <wallet_dir> import-sapling-extsk --name <name> -i <identity_file> -s zecrocks
```

`wallet send`, `wallet send-max`, `wallet pay`, `wallet fan-out` and `wallet send-manual` then
spend from the account. The `pczt` commands cannot sign with an imported key.

`wallet reset` restores every account for which the wallet holds a seed or an imported key, with its
name and birthday. It refuses to delete an account for which the wallet holds no key, unless you pass
`--drop-view-only`.

### Import a zcashd wallet

`zcashd-to-zewif` converts a zcashd `wallet.dat` file to a ZeWIF file, and encrypts the spending keys
in it to an age identity. `init-zewif` makes a new wallet from that file:

```
zcash-devtool zcashd-to-zewif -i <identity_file> -s zecrocks <wallet.dat> <wallet.zewif>
zcash-devtool wallet -w <wallet_dir> init-zewif -i <identity_file> -s zecrocks <wallet.zewif>
zcash-devtool wallet -w <wallet_dir> sync -s zecrocks
```

`import-zewif` has the same options, and adds the accounts to an existing wallet. Its identity file
must decrypt the keys of that wallet and the keys of the ZeWIF file. If these have different
identities, put both identities in one file; the command encrypts the new keys to the identity of
the wallet. With `--view-only` in place of `-i`, both commands import the accounts without their
spending keys.

You can run `import-zewif` again with the same file, or with a newer export of the same zcashd
wallet. The command adds the accounts, the spending keys and the transparent addresses that the
wallet lacks, and keeps the rest. For example, it adds the keys that an older version of this tool
left out. If you imported an account with `--view-only` before, an import with `-i` makes the wallet
able to spend from it. The command refuses an account if the wallet has only a part of its viewing
keys.

Without `--offline`, both commands send the transaction IDs of the wallet and the birthdays of its
accounts to the server.

The wallet stores the seeds, the Sapling spending keys and the spending keys of the standalone
transparent addresses of the ZeWIF file. A transparent address is standalone if no seed derives it.
zcashd before v4.7.0 generated all its transparent addresses in this way, and `importprivkey` adds
such addresses. `wallet shield` moves the funds of these addresses to the shielded pool of the
account:

```
zcash-devtool wallet -w <wallet_dir> shield <account_id> -i <identity_file> -s zecrocks
```

The wallet does not store Sprout keys, or the keys of transparent addresses with an uncompressed
public key. The commands print a warning with the number of keys that they left out. In that case,
keep the ZeWIF file and its identity file: they may be the only copy of these keys. `wallet balance`
shows the transparent funds whose keys the wallet does not hold on a line of their own, and
`wallet shield` leaves them out.

The mnemonic phrase of a wallet does not restore the keys of standalone addresses. Keep a copy of
`keys.toml` and of its identity file.

### Bonsai on NU8 Testnet and regtest

Use `wallet bonsai` with a seed-derived wallet and the age identity used when creating or restoring it. NU8 activates at block 4,726,000 on public Testnet. For a new regtest wallet, set `nu8` in the file passed to `wallet init --activation-heights`. For an existing wallet, update `nu8` in the `[activation_heights]` table of its `keys.toml`. The node and wallet must use the same activation height. Network upgrades activate in order, so every upgrade before `nu8` also needs a height, and that height is no greater than the height of `nu8`. The wallet refuses a file or a table that gives an upgrade a height while an earlier upgrade is absent or is `"never"`.

#### Pay and spend an exact amount

```sh
bob_ua=$(zcash-devtool wallet -w "$bob" bonsai address -i "$bob_identity" --key-index 0)
zcash-devtool wallet -w "$bob" bonsai address -i "$bob_identity" --key-index 0 --details
zcash-devtool wallet -w "$alice" bonsai fund -i "$alice_identity" \
  --input "$txid1:$vout1:$value1:external:0" --input "$txid2:$vout2:$value2:external:1" \
  --address "$bob_ua" --value 100000 --target-height "$next_height" --broadcast -s "$server"
# After confirmation, get the new height and the PQ outpoint from your node.
zcash-devtool wallet -w "$bob" bonsai spend -i "$bob_identity" --key-index 0 \
  --input "$fund_txid:$pq_vout:100000" --address "$alice_address" \
  --value 20000 --target-height "$next_height" --output bonsai-spend.bin
```

`address` prints a PQ-only Unified Address. `--details` also prints the public key, single-key body and receiver bytes as hex. ZIP 333 supports the external scope; use the same key index and `--key-mode` (`regular` by default, or `high-volume`) to derive and spend.

`fund` selects the PQ receiver even if the Unified Address also holds an Orchard receiver. Its inputs use the selected wallet account and a BIP 44 `external` or `internal` child index for each coin. A positive remainder after the ZIP 317 fee returns to the first input's P2PKH address. `spend` returns positive change to the same PQ receiver. All values and amounts are in zatoshis. Use your node's transaction-wide output index: legacy outputs come first, followed by PQ outputs. The provided values and derivations must match the actual coins. Use non-coinbase inputs on public Testnet: spending coinbase directly to either kind of transparent output is restricted there.

If the payment or change would be dust under Zebra's default relay policy, choose a different payment amount or different inputs. The minimum is 54 zatoshis for legacy P2PKH or P2SH and 57 for PQ outputs. The commands keep the exact payment and the ZIP 317 fee. If a Unified Address expires before the normal transaction expiry, request a new address.

`spend` accepts legacy P2PKH and P2SH recipients and supported Unified Addresses. An Orchard receiver is paid through Ironwood at NU8. NU8 forbids a net Sapling deposit. If a Unified Address has Sapling and legacy transparent receivers but no Orchard receiver, `--allow-transparent-fallback` explicitly permits paying its legacy transparent receiver.

[ZIP 320](https://zips.z.cash/zip-0320) permits a direct payment to a TEX address from legacy P2PKH or P2SH coins. `bonsai spend` rejects TEX because Bonsai spends use a different input type. The two-transaction route in `wallet send` is for shielded funds; `wallet send` does not submit that multi-transaction proposal.

By default `fund` and `spend` print signed hex to stdout. `--output` writes a binary file for later submission. `--broadcast -s "$server"` submits directly and prints the transaction ID after the server accepts the payment.

#### Sweep a coin from a previous transaction file

```sh
zcash-devtool wallet -w "$wallet" bonsai address -i "$identity" --key-index 0
zcash-devtool wallet -w "$wallet" bonsai fund -i "$identity" --key-index 0 \
  --previous-transaction "$funding_tx" --output-index 0 --transparent-index 0 \
  --target-height "$next_height" --output bonsai-fund.bin
zcash-devtool wallet -w "$wallet" bonsai broadcast --transaction bonsai-fund.bin -s "$server"
# After the funding output is confirmed, refresh next_height and spend it.
zcash-devtool wallet -w "$wallet" bonsai spend -i "$identity" --key-index 0 \
  --previous-transaction bonsai-fund.bin --output-index 0 --address "$transparent_address" \
  --target-height "$next_height" --output bonsai-spend.bin
zcash-devtool wallet -w "$wallet" bonsai broadcast --transaction bonsai-spend.bin -s "$server"
```

`--previous-transaction` takes raw binary transaction bytes. `--transparent-index` is the BIP 44 external address index, independent of the transaction output index. A sweep pays the entire selected output minus the ZIP 317 fee.

Bonsai funding exports a raw transaction outside the wallet database, so ordinary sends can still select the source coin. Wait for the funding transaction to be mined, then run `wallet sync` before making another payment from the same wallet.

The same seed, network, account, ZIP 333 key index and key mode derive the same receiver. Reusing a receiver publicly links its payments. This manual tool derives the requested index without tracking address issuance or enforcing the [ZIP 333 wallet issuance window](https://zips.z.cash/zip-0333#window). The ZIP's initial restrictions recommend that wallets issue only external index 0. Record the indices and account key mode you use, and track distinct signing digests per key across copies and restores, including alternatives signed for the same outpoint. Regular and high-volume Bonsai keys must stay within their lifetime limits of 2^21 and 2^28 signatures, respectively.

Select Bonsai outputs by outpoint. Automatic discovery, balance reporting, and ordinary note selection depend on upstream Bonsai wallet support. This workflow requires an NU8 server for `broadcast`, and the key derivation is available only on Testnet and regtest.

To pay a Bonsai-only Unified Address from shielded funds after NU8 activation, pass it to `wallet propose` or `wallet send` with `--address`, or include it in a ZIP 321 URI for `wallet pay --payment-uri`. The wallet selects transaction version 7 automatically. A post-quantum (PQ) payment is transparent and cannot carry a memo. If a Unified Address also has a usable shielded receiver, the wallet prefers it.

#### Inspect a V7 transaction and verify its PQ spends

```sh
zcash-devtool inspect "$spend_hex" --previous-transaction bonsai-fund.bin
zcash-devtool inspect --lookup --server "$server" "$spend_txid"
```

`inspect` displays the PQ outpoints and outputs. PQ spend verification uses the transactions that created every transparent input, including legacy inputs in a mixed transaction. With `--lookup`, it fetches missing previous transactions from lightwalletd. A transaction ID uses the same server for the transaction and its previous outputs. For raw bytes, hosted lookup tries Mainnet, then Testnet, keeping all fetched previous transactions on one network. Use `--server HOST:PORT` to select a server, including a local regtest server, and optionally `--network` to require a specific network. A failed lookup leaves the transaction available for inspection.

For offline verification, pass binary files with `--previous-transaction` in any order. `inspect` matches them by transaction ID and output index. Files take precedence over lookup; legacy coins supplied in the `transparentcoins` JSON context take precedence for legacy inputs. `inspect` reports verified or invalid PQ spends, or identifies missing data.

To obtain a previous transaction file for a transaction you did not create yourself, run `getrawtransaction <txid>` on your own node and decode its hex with `xxd -r -p`. Without a node, a public API can provide the raw transaction; for example, on Testnet:

```sh
curl -s "https://api.testnet.zecblock.com/v1/transactions/$prev_txid/raw" \
  | jq -r .data.hex | xxd -r -p > prev.bin
zcash-devtool inspect "$spend_hex" --previous-transaction prev.bin
```

Downloading from a public API tells the API operator which transaction you asked for; `inspect` itself stays offline.

V3 and V4 transactions do not encode their consensus branch ID. For signature checks, `--lookup` uses the height where the transaction itself was mined. For offline inspection, supply `"branchid"` as an eight-digit hexadecimal string in the JSON context when you know the branch. If the branch is unknown, `inspect` skips those checks.

#### Run the NU8 regtest round trip

Use Zebra at [`55fd7f75`](https://github.com/ZcashFoundation/zebra/commit/55fd7f753), the commit that releases v8.0.0, or a later version, and [Zinder v0.43.0](https://github.com/ZcashFoundation/zinder/releases/tag/v0.43.0). The test starts both services on loopback with a fresh chain and two wallets. It uses Zebra's default regtest relaxation to fund directly from mature coinbase outputs; public Testnet does not have this relaxation. The test covers binary-file sweeps, exact-amount funding from two P2PKH coins, and exact-amount Bonsai spends to transparent and Ironwood destinations. It checks the mined transactions, their outpoints, values, fees and change, and exercises `inspect` with both local lookup and offline verification. The wallet pays the fee of ZIP 317 Revision 3, which counts one logical action for each 800 bytes of a post-quantum input. Zebra v8.0.0-rc.0 does not count the bytes this way, and it refuses these transactions.

```sh
cargo build --locked --features regtest_support
python3 tests/bonsai_regtest.py --devtool target/debug/zcash-devtool \
  --zebrad /path/to/zebrad --zinder /path/to/zinder
```

`tests/send_manual_regtest.py` tests `wallet send-manual` with the same toolchain and the same arguments as `tests/bonsai_regtest.py`. The script shields two coinbase coins to one Ironwood note. After one confirmation, the script spends that note to a P2PKH receiver and a post-quantum receiver. The script then spends the post-quantum coin and the Ironwood change note in one version 7 transaction, which removes 1000 zatoshis from circulation under ZIP 233.

`tests/sapling_extsk_regtest.py` tests a wallet without a seed, with the same toolchain and the same arguments as `tests/bonsai_regtest.py`. The script creates the wallet from one Sapling spending key and imports a second key. The script then spends from both accounts, resets the wallet, and deletes and imports an account again. The script activates NU8 at height 110, because [ZIP 219](https://zips.z.cash/zip-0219) permits no transaction that adds value to the Sapling pool from NU8 on.

`tests/zewif_spending_regtest.py` tests the import of a zcashd wallet with its spending keys, with the same toolchain and the same arguments. It also needs `db_dump` from Berkeley DB in `PATH`. The script exports a zcashd wallet file, makes a wallet from it, spends from its accounts, and resets the wallet. It then imports the same accounts into a wallet that has another seed. There, one `send-manual` transaction spends post-quantum coins of both seeds. Last, `send-max` empties both accounts of the first wallet.

### Post-quantum threshold wallets on NU8 Testnet and regtest

`wallet bonsai multisig` sets up a k-of-n threshold wallet of Bonsai keys, as the draft Revision 1 of ZIP 48 specifies it, and shows its `tu` addresses.

The commands also pay to an address of the threshold wallet and spend from it: one cosigner proposes a payment as a PCZT, each cosigner signs a copy, and k signed copies make the transaction. The spend commands do not select coins from the wallet database: `propose` asks the lightwallet server for the unspent coins of one address of the threshold wallet and spends all of them, as described below.

The [threshold wallet tutorial](doc/threshold-wallet-tutorial.md) runs the whole flow on a local chain, step by step, with every file that the cosigners send to each other.

Terms: a *cosigner* is one of the n parties. The *coordinator* is the cosigner who collects the key batches and makes the policy. A *multisig account* is the account number in the key path below; it is not the devtool wallet account. A *policy account* is the devtool wallet account that stores one accepted policy and watches the addresses of that policy. It holds no spending key.

Each cosigner uses a new multisig account for each threshold wallet. The wallet database records the multisig accounts, so no multisig account serves two threshold wallets. This holds only while the wallet database is kept. A restore from the seed alone loses the record, and `key-batch` then issues multisig account 0 again. `wallet reset` also deletes the wallet database, so it refuses to run while the wallet records a multisig account, unless you pass `--erase-multisig-records`. The key at index `i` of a multisig account is at `m_pq / 48' / coin_type' / account' / 133273' / 0' / (i', [01, 00])`, where 01 is the Bonsai scheme and 00 is the regular key mode. The address at index `i` requires k signatures from the cosigners' keys at `i`. The script type 133273 and the derivation are provisional.

The setup runs once for each threshold wallet:

| Step | Who | Command | Result |
| --- | --- | --- | --- |
| 1 | Each cosigner | `key-batch` | A new multisig account, a key batch file for the coordinator, and the batch digest on the screen |
| 2 | Coordinator | `create` | The policy file, for every cosigner |
| 3 | Each cosigner | `check` | A check of this wallet's keys in the policy, and the batch digest of each cosigner and the policy ID on the screen. Nothing is recorded. |
| 4 | Each cosigner | `accept --policy-id --threshold --confirmed` | The policy is recorded in this wallet, after a check of the agreed threshold, after the user confirmed the batch digest of every other cosigner, and after the cosigners compared the ID |
| 5 | Each cosigner | `address` | The address at an index of the accepted policy |

A payment out of the threshold wallet needs three commands:

| Step | Who | Command | Result |
| --- | --- | --- | --- |
| 7 | Any cosigner | `propose` | A PCZT that spends the coins of one address, for the cosigners |
| 8 | k cosigners | `sign` | A copy of the PCZT with the signature of that cosigner |
| 9 | Anyone | `finalize --broadcast` | The transaction, made from the k signed copies and submitted |

Step 6 is a payment to the threshold wallet. It is no command of the threshold wallet: any wallet pays to the address, for example with `wallet send`.

The example sets up a 2-of-3 threshold wallet of Alice, Bob and Carol. Alice is the coordinator.

```sh
# 1. Each cosigner issues a key batch and sends it to the coordinator. Here each batch has
#    3 keys, so the threshold wallet has 3 addresses. This version cannot add keys later,
#    and the cosigner with the fewest keys sets the number of addresses. The command
#    prints the batch digest, which the cosigner reads out to the others in step 4.
zcash-devtool wallet -w "$wallet" bonsai multisig key-batch -i "$identity" --name Alice --count 3 --out alice.batch
# 2. The coordinator makes the policy from all key batches and sends it to every cosigner.
zcash-devtool wallet bonsai multisig create --name Treasury --required 2 \
  alice.batch bob.batch carol.batch --out treasury.policy
# 3. Each cosigner (the coordinator too) runs check. It checks the cosigner's own keys and
#    prints the policy, the batch digest of each cosigner and the policy ID. It records
#    nothing. Read the number of signatures and the cosigners that it prints.
zcash-devtool wallet -w "$wallet" bonsai multisig check -i "$identity" treasury.policy
# 4. The cosigners meet over a channel that authenticates each of them, for example a
#    call. Each cosigner reads out the batch digest that its key-batch printed, and the
#    others compare it with the digest that check printed for that cosigner. They also
#    compare the policy ID. Each cosigner then runs accept with that ID, the threshold
#    that the cosigners agreed on, and one --confirmed for each other cosigner. accept
#    refuses a policy with another threshold or another number of cosigners. It checks
#    the keys again and records the policy in its wallet. Here Alice runs it.
zcash-devtool wallet -w "$wallet" bonsai multisig accept -i "$identity" treasury.policy \
  --policy-id "$policy_id" --threshold 2-of-3 --confirmed Bob --confirmed Carol
# 5. Each cosigner stores a backup copy of the policy file. Then, in its own wallet, it
#    shows the address at an index of the accepted policy.
zcash-devtool wallet -w "$wallet" bonsai multisig address treasury.policy \
  --index 0 --policy-backed-up
# List the accepted policies and the addresses that this wallet showed.
zcash-devtool wallet -w "$wallet" bonsai multisig list
```

The messages are files or text blocks (`--format text`, the default). A key batch must travel over a channel that authenticates the cosigner as its sender, as ZIP 48 requires. A plain email or a chat message does not authenticate the sender. A key batch holds the cosigner's seed fingerprint and account, as ZIP 48 requires.

ZIP 48 also requires each wallet to establish the authenticity of every other cosigner's batch, including a batch that arrives inside the policy from the coordinator. A coordinator could otherwise replace the keys of one cosigner with its own, and the other cosigners would accept the policy. So `key-batch` prints a batch digest: a short hash of the batch, such as `a6e1-4d0b-384a-3ee2-ab6b-7003-7f6d-acea`. `check` prints the digest of each cosigner's batch as the policy holds it. Each cosigner reads its digest out to the others over a channel that authenticates that cosigner, for example in person or on a call where the others know its voice. `accept` requires `--confirmed <name>` once for each other cosigner, and refuses a name of no cosigner. Each `--confirmed` states that you heard that cosigner read out its digest over such a channel, and that the digest equals the one that `check` printed for that cosigner. If someone replaced a key batch, the digest of that cosigner differs, and the `check` of that cosigner also fails. Cosigner names must be distinct within a policy. Every cosigner must keep the policy with the seed backup: the seed alone does not recover any address.

The byte encoding of a key batch and of a policy, the batch digest and the policy ID are provisional. ZIP 48 does not specify them yet ([zcash/zips#1578](https://github.com/zcash/zips/issues/1578)), so the `ZPQM` message format, the batch digest and the policy ID are devtool's own, and other wallets cannot read them. They will change when ZIP 48 specifies an encoding and librustzcash has the policy and key batch types ([zcash/librustzcash#3657](https://github.com/zcash/librustzcash/issues/3657)). The batch digest is the BLAKE2b hash of the encoded key batch, with a 16-byte output and the personalization `ZcashPQMultisigB`, written as eight groups of four hexadecimal digits.

`wallet sync` and `wallet balance` show the coins of the threshold wallet. They read the wallet database of librustzcash, which finds coins only at the addresses of its accounts, so each accepted policy needs a policy account there. `wallet sync` makes the policy account of each accepted policy that has none, before it scans, and prints one line that starts with "Registered the threshold wallet". This also happens in a wallet that accepted its policy with an older devtool. If `wallet sync` cannot register a policy, it prints one line that starts with "Warning: cannot register", and it scans the other accounts anyway. `accept` contacts no server, so it makes no policy account.

A command that takes an optional account UUID uses the wallet's own account when you give none, and it passes over the policy accounts. `wallet delete-account` is the exception: it requires the UUID whenever the wallet has more than one account.

The birthday of a new policy account is the birthday of the wallet, because the threshold wallet can hold coins that are older than the day on which this wallet accepted the policy. `wallet sync` asks the lightwallet server for the state of the chain at that height, as `wallet init` does. librustzcash then scans the blocks from that height again, for all accounts, so the first `wallet sync` after a new policy account takes as long as the first sync of the wallet.

`wallet balance` then prints one line for each account, with its total balance. The line of a threshold wallet also shows the number of signatures, for example:

```
<UUID>:   0.50000000 TAZ  Alice
<UUID>:   1.00000000 TAZ  Treasury  (threshold wallet, needs 2 of 3 signatures)
```

`wallet balance <UUID>` shows one account in detail. The wallet never counts the value of a threshold wallet as spendable, because this wallet alone cannot spend it: "Post-quantum Spendable" and the other "Spendable" lines of its account are zero. `wallet balance --json` gives the total of each account in the object `accounts`, by UUID. `wallet list-addresses <UUID>` with the same UUID lists the address at each key index of the policy. `wallet sync` asks the server for unspent coins, so it finds a new coin of the threshold wallet, but it does not learn that a coin was spent. Run `wallet enhance`, or `wallet sync --enhance`, after a payment out of the threshold wallet: the wallet then fetches the transactions of each address and removes the spent coins from the balance.

A command that takes an optional account UUID, such as `wallet send`, still uses the account of this wallet when you give no UUID. A policy account is never the default account, so a wallet that holds only policy accounts requires the UUID.

To pay to the threshold wallet and to spend from it:

```sh
# 6. Anyone pays to the address at index 0 with a normal payment. From a devtool wallet,
#    that is `wallet send`: librustzcash pays to a post-quantum address like to any address.
zcash-devtool wallet -w "$wallet" send -i "$identity" --address "$threshold_address" \
  --value 100000000 -s "$server"
# 7. A cosigner proposes a payment of the coins of that address to a legacy address or a
#    Unified Address. A payment to the Orchard receiver of a Unified Address enters
#    Ironwood, and `propose` creates the proof of the Ironwood part. `propose`
#    needs no key. The command asks the server for the unspent coins of the address and
#    spends all of them. With --value, it pays that many zatoshis and returns the change
#    to the same address; without it, it pays all coins minus the fee. The PCZT names the
#    key of each cosigner for each input, by seed fingerprint and path.
zcash-devtool wallet -w "$wallet" bonsai multisig propose treasury.policy --index 0 \
  --address "$recipient" --value 30000000 --out spend.pczt -s "$server"
# 8. Each signing cosigner signs its own copy. The command signs only coins of this policy
#    for which the PCZT names this wallet's key. It shows each payment and the fee first,
#    and asks whether to sign. Without a yes, it writes nothing.
zcash-devtool wallet -w "$wallet" bonsai multisig sign -i "$identity" treasury.policy spend.pczt \
  --out spend.alice.pczt
# 9. Anyone gives k signed copies to finalize. The command merges them, makes the
#    transaction, writes it to spend.bin and, with --broadcast, submits it to the server.
zcash-devtool wallet -w "$wallet" bonsai multisig finalize spend.alice.pczt spend.carol.pczt \
  --output spend.bin --broadcast -s "$server"
```

Without `--broadcast`, `finalize` only writes the transaction file. Read the file, then submit it with `zcash-devtool wallet -w "$wallet" bonsai broadcast --transaction spend.bin -s "$server"`. `finalize` also accepts one file that already holds enough signatures, for example the output of `pczt combine`.

`propose` does not take the coins from the wallet: the wallet crates of librustzcash watch the coins of a threshold wallet in a policy account, but they do not yet select them for a payment. It asks the lightwallet server for the unspent coins of the address. The server gives the outpoint and the value of each coin, and the wallet computes the commitment from the policy. A signature commits to the value of the coin that it spends, so a value that the server states wrongly gives a transaction that the network refuses.

`propose` gives each input a key origin for the key of each cosigner: the seed fingerprint of the cosigner and the path of the key. `sign` signs an input only if all of these hold: the input has a key origin for this wallet's key of the policy, the coin is the address of the policy at the key index of that origin, and the wallet's seed derives that key. `sign` then shows each output and the fee. An output is change only if it pays to the address of a coin of this policy that the transaction spends. `sign` shows every other output as a payment, with its address and amount. An output to another address of the policy is also a payment. This is devtool's own conservative choice: ZIP 48 also lets a signer present an output to any address of the policy as change. `sign` then asks whether to sign, and the default answer is no. It signs and writes the signed file only after the answer `y` or `yes`. When its standard input is not a terminal, it refuses instead of waiting for an answer. `--yes` skips the question, for a script that checks the payments itself. `sign` refuses a PCZT with a Sapling or Orchard part, because it cannot show that part. For an Ironwood part, `sign` checks each action before it shows the payments. Each action must spend a note of zero value. The value commitment of the action must match the stated values, and the note commitment of the output must match the stated recipient and value. `sign` shows each Ironwood output of non-zero value as a payment. It shows the address that the proposer recorded on the output, but only if that address is a Unified Address whose Orchard receiver is the recipient of the output. Otherwise `sign` refuses the PCZT.

`propose` pays a Unified Address as `bonsai spend` does: to its Orchard receiver, through Ironwood. A Bonsai input cannot pay a Sapling receiver. If a Unified Address has Sapling and legacy transparent receivers but no Orchard receiver, `--allow-transparent-fallback` permits a payment to its legacy transparent receiver.

The regtest test runs this whole flow with three wallets and a 2-of-3 policy, and checks that one signature is not sufficient. It also checks that `wallet sync` and `wallet balance` of each cosigner show the coins of the threshold wallet. It passes `--yes` to `sign`, because it runs without a terminal. It needs the same Zebra and Zinder builds as the single-key test:

```sh
cargo build --locked --features regtest_support
python3 tests/bonsai_multisig_regtest.py --devtool target/debug/zcash-devtool \
  --zebrad /path/to/zebrad --zinder /path/to/zinder
```

#### A cosigner with a hardware signer

A *hardware signer* is a separate device that holds the seed of a cosigner, for example a Keystone. The devtool wallet of that cosigner holds no seed: make it with `wallet init-fvk`, with the seed fingerprint of the device (`--seed-fingerprint`) and `--hd-account-index`. On regtest, also give `--activation-heights`, as for `wallet init`. The device needs firmware that supports Bonsai keys and the key request of the `pczt` crate.

The hardware signer and the wallet exchange PCZTs as QR codes. `pczt to-qr` and `pczt from-qr` need a build with the `pczt-qr` feature. The [threshold wallet tutorial](doc/threshold-wallet-tutorial.md#a-member-with-a-hardware-signer) has these steps in full, with what the device shows.

Three steps change for this cosigner. The other steps are the same.

```sh
# 1. In place of key-batch: the wallet issues the multisig account and asks the hardware
#    signer for the keys. The hardware signer shows the request and returns its public keys.
zcash-devtool wallet -w "$wallet" bonsai multisig hardware-key-request --name Alice --count 3 \
  --out alice.key-request.pczt
zcash-devtool pczt to-qr alice.key-request.pczt
zcash-devtool pczt from-qr --output alice.key-answer.pczt
#    hardware-key-batch prints the batch digest, as key-batch does.
zcash-devtool wallet -w "$wallet" bonsai multisig hardware-key-batch alice.key-answer.pczt \
  --out alice.batch
# 3 and 4. check and accept take --hardware in place of the age identity. They compare the
#    policy with the keys that hardware-key-batch recorded. The other options of accept
#    are the same.
zcash-devtool wallet -w "$wallet" bonsai multisig check --hardware treasury.policy
zcash-devtool wallet -w "$wallet" bonsai multisig accept --hardware treasury.policy \
  --policy-id "$policy_id" --threshold 2-of-3 --confirmed Bob --confirmed Carol
# 8. In place of sign: the hardware signer shows the payment and the fee, and signs.
zcash-devtool pczt to-qr spend.pczt
zcash-devtool pczt from-qr --output spend.alice.pczt
```

Nothing in the answer of step 1 proves which party wrote the keys. Scan the answer straight from the screen of the hardware signer, and do not take it from another party. The wallet accepts only the answer to a request that it made, and it records the keys. If a later answer for the same multisig account holds another key, `hardware-key-batch` refuses it.

The wallet of this cosigner holds no seed, so it cannot pay with `wallet send`. Any other wallet can pay to the address.

If the wallet of this cosigner loses its database, it also loses the keys that the hardware signer returned, so `check --hardware` and `accept --hardware` refuse the policy. Make the wallet again with `wallet init-fvk`. Then give the policy file to `hardware-key-request`, in place of the name and the number of keys. The command issues no new multisig account: it asks the hardware signer for the keys of the multisig account that the policy holds for this cosigner. `check` and `accept` then compare the keys that the hardware signer returns with the policy.

```sh
zcash-devtool wallet -w "$wallet" bonsai multisig hardware-key-request --policy treasury.policy \
  --out alice.key-request.pczt
zcash-devtool pczt to-qr alice.key-request.pczt
zcash-devtool pczt from-qr --output alice.key-answer.pczt
zcash-devtool wallet -w "$wallet" bonsai multisig hardware-key-batch alice.key-answer.pczt \
  --out alice.batch
zcash-devtool wallet -w "$wallet" bonsai multisig check --hardware treasury.policy
zcash-devtool wallet -w "$wallet" bonsai multisig accept --hardware treasury.policy \
  --policy-id "$policy_id" --threshold 2-of-3 --confirmed Bob --confirmed Carol
```

With `--device-emulator`, the regtest test runs this flow for Alice: her wallet holds no seed, and the `pq_device` example of the Keystone firmware gives her keys and signs for her. The test then makes her wallet again without its database, and gets the threshold wallet back with `hardware-key-request --policy`.

### Video tutorial of Zcash Devtool
Kris Nuttycombe (@nuttycom) presented this tool during ZconVI. The session is available
on Youtube [here](https://www.youtube.com/watch?v=5gvQF5oFT8E)

[![Youtube preview of the ZconVI presentation Zcash-devtool: the Zcash development multitool](https://img.youtube.com/vi/5gvQF5oFT8E/0.jpg)](https://www.youtube.com/watch?v=5gvQF5oFT8E)

The code developed in this demo resulted in [this](https://github.com/zcash/zcash-devtool/pull/86) pull request.

## Documentation

For a step-by-step guide for how to get started using these tools, see [this
walkthrough](doc/walkthrough.md).

For a step-by-step setup of a post-quantum threshold wallet with three members, see the
[threshold wallet tutorial](doc/threshold-wallet-tutorial.md).

## License

All code in this workspace is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
