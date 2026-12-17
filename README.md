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

If you want to run with debug or trace logging:
```
RUST_LOG=debug cargo run --release -- wallet -w <wallet_dir> <command>
```
### Bonsai on NU8 Testnet and regtest

Use `wallet bonsai` with a seed-derived wallet and the age identity used when creating or restoring it. NU8 activates at block 4,726,000 on public Testnet. For a new regtest wallet, set `nu8` in the file passed to `wallet init --activation-heights`. For an existing wallet, update `nu8` in the `[activation_heights]` table of its `keys.toml`. The node and wallet must use the same activation height.

#### Pay and spend an exact amount

```sh
bob_ua=$(zcash-devtool wallet -w "$bob" bonsai address -i "$bob_identity" --key-index 0)
zcash-devtool wallet -w "$bob" bonsai address -i "$bob_identity" --key-index 0 --details
zcash-devtool wallet -w "$alice" bonsai fund -i "$alice_identity" \
  --input "$txid1:$vout1:$value1:external:0" --input "$txid2:$vout2:$value2:external:1" \
  --address "$bob_ua" --amount 100000 --target-height "$next_height" --broadcast -s "$server"
# After confirmation, get the new height and the PQ outpoint from your node.
zcash-devtool wallet -w "$bob" bonsai spend -i "$bob_identity" --key-index 0 \
  --input "$fund_txid:$pq_vout:100000" --address "$alice_address" \
  --amount 20000 --target-height "$next_height" --output bonsai-spend.bin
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

V3 and V4 transactions do not encode their consensus branch ID. For signature checks, `--lookup` uses the height where the transaction itself was mined. For offline inspection, supply `"branchid"` as an eight-digit hexadecimal string in the JSON context when you know the branch. If the branch is unknown, `inspect` skips those checks.

#### Run the NU8 regtest round trip

Use Zebra [v8.0.0-rc.0](https://github.com/ZcashFoundation/zebra/releases/tag/v8.0.0-rc.0) and the [NU8 lightwalletd build at `8e77e25`](https://github.com/zcashlabs/lightwalletd/commit/8e77e2518aa668c4c0e65ca37405a267ea8bef69). The test starts both services on loopback with a fresh chain and two wallets. It uses Zebra's default regtest relaxation to fund directly from mature coinbase outputs; public Testnet does not have this relaxation. The test covers binary-file sweeps, exact-amount funding from two P2PKH coins, and exact-amount Bonsai spends to transparent and Ironwood destinations. It checks the mined transactions, their outpoints, values, fees and change, and exercises `inspect` with both local lookup and offline verification.

```sh
cargo build --locked --features regtest_support
python3 tests/bonsai_regtest.py --devtool target/debug/zcash-devtool \
  --zebrad /path/to/zebrad --lightwalletd /path/to/lightwalletd
```

### Video tutorial of Zcash Devtool
Kris Nuttycombe (@nuttycom) presented this tool during ZconVI. The session is available
on Youtube [here](https://www.youtube.com/watch?v=5gvQF5oFT8E)

[![Youtube preview of the ZconVI presentation Zcash-devtool: the Zcash development multitool](https://img.youtube.com/vi/5gvQF5oFT8E/0.jpg)](https://www.youtube.com/watch?v=5gvQF5oFT8E)

The code developed in this demo resulted in [this](https://github.com/zcash/zcash-devtool/pull/86) pull request.

## Documentation

For a step-by-step guide for how to get started using these tools, see [this
walkthrough](doc/walkthrough.md).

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
