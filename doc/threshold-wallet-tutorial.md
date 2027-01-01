A post-quantum threshold wallet, step by step
=============================================

This tutorial sets up a threshold wallet with `zcash-devtool`, pays to it, and spends
from it. You type every command yourself, for every member of the wallet.

A *threshold wallet* is a wallet that several people control together. Each payment from
it needs the signatures of a fixed number of them. The wallet of this tutorial has three
members, Alice, Bob and Carol, and a payment needs two signatures. This is a "2-of-3"
wallet. The commands and the [README](../README.md) call a member a *cosigner*.

Some background on the words that follow:

- **NU8** is a network upgrade of Zcash. It adds signatures that a quantum computer
  cannot forge, called post-quantum signatures. **Bonsai** is the name of that signature
  scheme, and the keys of this wallet are Bonsai keys.
- **[ZIP 48]** is the Zcash specification for threshold wallets with transparent funds.
  The commands follow its draft Revision 1.
- **Regtest** is a private test chain on your own computer. It makes a block when a
  program asks for one, and its coins have no value. The commands of this tutorial work
  on regtest and on Testnet only.
- **ZEC** is the currency. A value in a command is in **zatoshis**: 1 ZEC is 100,000,000
  zatoshis.
- A **coin** is one unspent output of a transaction: an amount that an address received
  and has not spent.
- Zcash has **transparent** funds, which everyone can see on the chain, and **shielded**
  funds, which only the owner can see. To **shield** a coin is to move it from the first
  kind to the second. **Ironwood** is the name of the shielded pool that devtool uses on
  this chain. A threshold wallet of this tutorial holds transparent funds.

[ZIP 48]: https://zips.z.cash/zip-0048

One computer plays three people
-------------------------------

In a real setup, each member has their own computer, and the members send files to each
other, for example in a Signal group. Here, one computer plays all roles:

- One folder plays the computer of each member: `alice`, `bob` and `carol`. A file in a
  member's folder is private to that member.
- The folder `signal` plays the group chat. A file in it is visible to every member.
- To **send** a file, a member copies it from their folder to `signal`.
- To **receive** a file, a member copies it from `signal` to their folder.

So you can see what is sent and what stays private. Each message of the tutorial is one
file that one member copies to `signal`. In a real setup, the member attaches that file to
a chat message.

The four phases
---------------

1. **Wallets and key batches.** Each member makes a wallet, and sends a *key batch* to
   the group. A key batch holds public keys of that member, one for each address that the
   threshold wallet can have.
2. **The policy.** One person, the *coordinator*, makes the *policy* from the three key
   batches, and sends it to the group. The policy is the definition of the threshold
   wallet: the public keys of every member, and the number of signatures that a payment
   needs. Each member checks the policy and records it in their wallet. Here, Bob is the
   coordinator.
3. **A payment to the wallet.** Anyone pays to an address of the threshold wallet.
4. **A payment from the wallet.** One member proposes a payment, two members sign it, and
   one member submits the transaction.

This diagram shows the seven messages. Each arrow is one file that a member sends to the
group.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob (coordinator)
    participant C as Carol
    participant G as Group chat (signal)
    Note over A,G: Phase 1: wallets and key batches
    A->>G: 1. Alice.batch
    B->>G: 2. Bob.batch
    C->>G: 3. Carol.batch
    Note over A,G: Phase 2: the policy
    B->>G: 4. treasury.policy
    Note over A,C: Each member checks the policy. On a call, the members compare the batch digests and the policy ID.
    Note over A,G: Phase 3: Bob pays to the wallet (no message)
    Note over A,G: Phase 4: a payment from the wallet
    B->>G: 5. spend.pczt
    A->>G: 6. spend.alice.pczt
    C->>G: 7. spend.carol.pczt
    Note over B: Bob makes the transaction and submits it
```

What you need
-------------

- **Rust**, to build devtool (see https://rustup.rs/), and **Python 3**, to run the helper
  script of this tutorial. The script needs no extra Python package.
- **`zcash-devtool`**, built with the `regtest_support` feature:

  ```sh
  cargo build --locked --features regtest_support
  ```

- **Zebra and Zinder for NU8.** Use
  [Zebra v8.0.0](https://github.com/ZcashFoundation/zebra/commit/55fd7f753) or later and
  [Zinder v0.43.0](https://github.com/ZcashFoundation/zinder/releases/tag/v0.43.0).
  Zebra runs the local Zcash node. Zinder reads the chain from Zebra and serves the
  wallets. The tutorial script starts Zinder with the `wallet` preset so that wallets
  can query post-quantum addresses.
- **Two terminals**, both in the root folder of this repository. The first terminal runs
  the chain. You type the commands of the members in the second one.

The commands are for bash and zsh. In another shell, set the variables in the way of that
shell.

Start the chain
---------------

The script `tests/bonsai_local_chain.py` runs the local chain. This tutorial calls it the
*chain helper*. In the first terminal, start it, with the paths of your two builds:

```sh
python3 tests/bonsai_local_chain.py start --dir "$HOME/threshold-tutorial/chain" \
  --zebrad /path/to/zebrad --zinder /path/to/zinder
```

The command prints "The local chain runs" and keeps running. It plays the network:

- It makes a block each time a transaction waits, and then prints "Block N confirms" with
  the ID of the transaction. So a transaction that a wallet submits is confirmed after a
  few seconds.
- It makes no other block. A transaction is valid only for a number of blocks after it is
  made, so on this chain a transaction does not expire while you type.

In the second terminal, set three variables, and make the folders:

```sh
Z="$PWD/target/debug/zcash-devtool"
C="$HOME/threshold-tutorial"
S=$(python3 tests/bonsai_local_chain.py server --dir "$C/chain")
mkdir -p "$C/alice" "$C/bob" "$C/carol" "$C/signal"
```

- `Z` is the devtool program.
- `C` is the folder of the tutorial.
- `S` is the address of the lightwallet server of the local chain. A wallet command that
  needs the chain takes it with `-s`.

To start again from nothing, stop the chain helper with Ctrl-C, delete the folder
`$HOME/threshold-tutorial`, and begin at this section. A new start makes a new, empty
chain with another server address, and the wallets of an earlier chain do not fit it.

Phase 1: wallets and key batches
--------------------------------

**Step 1. Each member makes a wallet.** Each command asks for a mnemonic phrase. Press
Enter, and devtool makes a new one and keeps it encrypted in the wallet folder. You do not
need to write it down for this tutorial. The file `identity.txt` is the key for that
encryption. devtool makes it, and prints "Generating a new age identity".

The file `activation-heights.toml` tells the wallet at which block each network upgrade
starts on this chain. The chain helper wrote it.

```sh
"$Z" wallet -w "$C/alice" init --name Alice -i "$C/alice/identity.txt" -n regtest \
  --activation-heights "$C/chain/activation-heights.toml" -s "$S"
"$Z" wallet -w "$C/bob" init --name Bob -i "$C/bob/identity.txt" -n regtest \
  --activation-heights "$C/chain/activation-heights.toml" -s "$S"
"$Z" wallet -w "$C/carol" init --name Carol -i "$C/carol/identity.txt" -n regtest \
  --activation-heights "$C/chain/activation-heights.toml" -s "$S"
```

**Step 2. Each member writes a key batch.** Each address of the threshold wallet uses one
new key of each member. Only a member can make their own keys, so each member gives the
keys for all future addresses now. `--count 2` gives two keys, so this threshold wallet can
have two addresses. The shortest key batch sets the number of addresses, and this version
cannot add keys later. Each command prints "Issued multisig account 0 with 2 keys".

Each command also prints a *batch digest*: a hash of the key batch, as 32 hexadecimal
digits. The member keeps it, and reads it out to the other members in step 7.

```sh
"$Z" wallet -w "$C/alice" bonsai multisig key-batch -i "$C/alice/identity.txt" \
  --name Alice --count 2 --out "$C/alice/Alice.batch"
"$Z" wallet -w "$C/bob" bonsai multisig key-batch -i "$C/bob/identity.txt" \
  --name Bob --count 2 --out "$C/bob/Bob.batch"
"$Z" wallet -w "$C/carol" bonsai multisig key-batch -i "$C/carol/identity.txt" \
  --name Carol --count 2 --out "$C/carol/Carol.batch"
```

**Step 3. Messages 1 to 3: each member sends their key batch to the group.**

```sh
cp "$C/alice/Alice.batch" "$C/signal/"
cp "$C/bob/Bob.batch" "$C/signal/"
cp "$C/carol/Carol.batch" "$C/signal/"
```

Look at one of them with `cat "$C/signal/Bob.batch"`. A key batch is text between a
`BEGIN` line and an `END` line, so a member can also paste it in a chat. It holds only
public keys, so it is not secret. But a person who changes it on the way could put their
own keys in the wallet. Step 7 is the check against that.

Phase 2: the policy
-------------------

**Step 4. Bob, the coordinator, receives the key batches and makes the policy.**
`--required 2` is the number of signatures that a payment needs. The command prints the
policy: its name, "Signatures required: 2 of 3", the three members, and its ID.

```sh
cp "$C/signal/Alice.batch" "$C/signal/Carol.batch" "$C/bob/"
"$Z" wallet bonsai multisig create --name Treasury --required 2 \
  "$C/bob/Alice.batch" "$C/bob/Bob.batch" "$C/bob/Carol.batch" --out "$C/bob/treasury.policy"
```

Bob does not change the policy after this step. A policy carries no signature: each
member checks it in step 6.

`create` only writes the policy file. It records nothing in a wallet, so Bob checks and
accepts the policy in his own wallet in the next steps, like the other members. For the
same reason, a person who is not a member of the wallet can be the coordinator.

**Step 5. Message 4: Bob sends the policy to the group. Alice and Carol receive it.**

```sh
cp "$C/bob/treasury.policy" "$C/signal/"
cp "$C/signal/treasury.policy" "$C/alice/"
cp "$C/signal/treasury.policy" "$C/carol/"
```

**Step 6. Each member checks the policy.** `check` compares the keys of the wallet with the
keys that the policy holds for this member. It then prints the policy, as `create` did.
The line of each member ends with the batch digest of the keys that the policy holds for
that member. The last line is the *policy ID*. The policy ID is a hash of the whole policy,
so two policies that differ in any key or in the number of signatures have two different
IDs. `check` records nothing.

```sh
"$Z" wallet -w "$C/alice" bonsai multisig check -i "$C/alice/identity.txt" "$C/alice/treasury.policy"
"$Z" wallet -w "$C/bob" bonsai multisig check -i "$C/bob/identity.txt" "$C/bob/treasury.policy"
"$Z" wallet -w "$C/carol" bonsai multisig check -i "$C/carol/identity.txt" "$C/carol/treasury.policy"
```

Each command ends with "This wallet's keys in the policy are correct". If the policy held
another key for this member, the command would stop with an error that names the key
index, and print no policy ID.

**Step 7. The members compare the batch digests and the policy ID, and not in the group
chat.** In a real setup they do it on a call where each member knows the voices of the
others. No file is sent in this step.

- Each member reads out the batch digest that their `key-batch` printed in step 2. The
  other two members compare it with the digest that `check` printed for that member. If
  someone replaced the key batch of a member on the way, the two digests differ, and the
  members stop.
- The members read out the policy ID. If two members received two different policies, they
  see two different IDs, and they stop.
- The members agree on the number of signatures and the number of members: here 2 of 3.

Here, the three commands of step 6 printed the same ID. Put it in a variable:

```sh
ID=$("$Z" wallet -w "$C/bob" bonsai multisig check -i "$C/bob/identity.txt" "$C/bob/treasury.policy" \
  | sed -n 's/^Policy ID: //p')
echo "$ID"
```

**Step 8. Each member accepts the policy, with what they compared in step 7.** Each member
gives the policy ID, the agreed threshold as `--threshold 2-of-3`, and one `--confirmed`
with the name of each other member whose batch digest they compared. `accept` refuses a
policy with another ID, another threshold or another number of members, and it refuses
while the name of another member is missing. It makes the key check again, and records the
policy in the wallet. Each command prints "This wallet accepted the policy", and then says
that the next `wallet sync` makes the wallet account of the threshold wallet.

```sh
"$Z" wallet -w "$C/alice" bonsai multisig accept -i "$C/alice/identity.txt" \
  "$C/alice/treasury.policy" --policy-id "$ID" --threshold 2-of-3 \
  --confirmed Bob --confirmed Carol
"$Z" wallet -w "$C/bob" bonsai multisig accept -i "$C/bob/identity.txt" \
  "$C/bob/treasury.policy" --policy-id "$ID" --threshold 2-of-3 \
  --confirmed Alice --confirmed Carol
"$Z" wallet -w "$C/carol" bonsai multisig accept -i "$C/carol/identity.txt" \
  "$C/carol/treasury.policy" --policy-id "$ID" --threshold 2-of-3 \
  --confirmed Alice --confirmed Bob
```

**Step 9. Each member shows the first address of the threshold wallet.** The three commands
print the same address. It starts with `turegtest1`: it is a Zcash unified address that
holds only a post-quantum receiver.

`--policy-backed-up` is the statement of the member that they stored a copy of the policy
file. The mnemonic phrase alone cannot recover the funds of a threshold wallet: a member
also needs the policy. Without this option, `address` refuses to show the address.

```sh
"$Z" wallet -w "$C/alice" bonsai multisig address "$C/alice/treasury.policy" --index 0 --policy-backed-up
"$Z" wallet -w "$C/bob" bonsai multisig address "$C/bob/treasury.policy" --index 0 --policy-backed-up
"$Z" wallet -w "$C/carol" bonsai multisig address "$C/carol/treasury.policy" --index 0 --policy-backed-up
```

Put the address in a variable for the next phase:

```sh
ADDRESS=$("$Z" wallet -w "$C/bob" bonsai multisig address "$C/bob/treasury.policy" \
  --index 0 --policy-backed-up | tail -1)
echo "$ADDRESS"
```

The threshold wallet now exists. `"$Z" wallet -w "$C/bob" bonsai multisig list` shows the
policy and the address that Bob's wallet recorded.

Phase 3: a payment to the wallet
--------------------------------

A payment to a threshold wallet is a normal payment to its address. No command of the
threshold wallet is involved, and no message. Here, Bob pays from his own wallet.

**Step 10. Bob gets a coin.** This step is only for the local chain: on a real network, Bob
already has funds. The chain helper gives the reward of a new block to the first
transparent address of Bob's wallet. It prints the address, the value of the coin, and the
height of the chain.

```sh
BOB=$("$Z" wallet -w "$C/bob" derive-path -i "$C/bob/identity.txt" transparent "m/44'/1'/0'/0/0" \
  | sed -n 's/^ - P2PKH address: //p')
python3 tests/bonsai_local_chain.py coin --dir "$C/chain" --address "$BOB"
```

**Step 11. Bob shields the coin.** `wallet send` pays from shielded funds, so Bob shields
his coin first. `sync` reads the chain, and `balance` then shows the value of the coin as the
total of Bob's account. `balance` with the UUID of the account shows the coin as "Unshielded
Spendable".

```sh
"$Z" wallet -w "$C/bob" sync -s "$S"
"$Z" wallet -w "$C/bob" balance
"$Z" wallet -w "$C/bob" shield -i "$C/bob/identity.txt" -s "$S"
```

The first terminal prints "Block N confirms" for the shielding transaction. Bob's wallet
spends shielded funds only after 10 confirmations, so add 10 blocks, and sync again:

```sh
python3 tests/bonsai_local_chain.py mine --dir "$C/chain" 10
"$Z" wallet -w "$C/bob" sync -s "$S"
"$Z" wallet -w "$C/bob" balance
```

With the UUID of Bob's account, `balance` now shows the funds as "Ironwood Spendable".

**Step 12. Bob pays 1 ZEC to the threshold wallet.**

```sh
"$Z" wallet -w "$C/bob" send -i "$C/bob/identity.txt" --address "$ADDRESS" \
  --value 100000000 -s "$S"
```

The command prints the ID of the transaction. Wait until the first terminal prints "Block
N confirms" with that ID. The threshold wallet now holds one coin of 1 ZEC. One
confirmation is sufficient for the next step, because the next step asks the server, and
the server reports a coin as soon as a block holds it.

Each member can see the coin in their own wallet. The first `sync` after `accept` prints a
line that starts with "Registered the threshold wallet Treasury": the wallet now has an
account that watches the addresses of the policy. `balance` then prints a line for the account
"Treasury", with the value 1.00000000 and "(threshold wallet, needs 2 of 3 signatures)". The
line of the member's own account does not include this coin.

```sh
"$Z" wallet -w "$C/carol" sync -s "$S"
"$Z" wallet -w "$C/carol" balance
```

Phase 4: a payment from the wallet
----------------------------------

**Step 13. Bob proposes a payment.** `propose` asks the server for the unspent coins of the
address, and makes a transaction that pays all of them to one address, minus the fee. Here
the money goes back to Bob's transparent address. To pay only part of the coins, add
`--value` with a number of zatoshis: the transaction then returns the rest, minus the
fee, to the address of the threshold wallet as change, and `sign` shows that output as
change. `--address` also accepts a Unified Address: the payment then goes to its Orchard
receiver and enters the Ironwood pool. `propose` creates the proof of the Ironwood part,
which takes a few seconds. The result is a *PCZT*, a partially
created Zcash transaction: a file that holds the transaction and, later, the signatures.
`propose` needs no key, so any member can run it.

```sh
"$Z" wallet -w "$C/bob" bonsai multisig propose "$C/bob/treasury.policy" --index 0 \
  --address "$BOB" --out "$C/bob/spend.pczt" -s "$S"
```

The command prints what the transaction does:

```
Spends 1 coin(s) with 100000000 zatoshis at index 0 of the threshold wallet Treasury.
Pays 99980000 zatoshis to <the address of Bob>
Fee: 20000 zatoshis
Signatures required: 2 of 3
```

**Step 14. Message 5: Bob sends the proposal to the group. Alice and Carol receive it.**

```sh
cp "$C/bob/spend.pczt" "$C/signal/"
cp "$C/signal/spend.pczt" "$C/alice/"
cp "$C/signal/spend.pczt" "$C/carol/"
```

**Step 15. Alice and Carol check the proposal and sign it.** `sign` prints each payment of
the transaction and the fee, and then asks whether to sign. Here it prints one payment of
99980000 zatoshis to the address of Bob, and a fee of 20000 zatoshis, as `propose` did for
Bob. Answer `y` to sign. A member who sees another payment answers `n`: `sign` then signs
nothing and writes no file.

```sh
"$Z" wallet -w "$C/alice" bonsai multisig sign -i "$C/alice/identity.txt" \
  "$C/alice/treasury.policy" "$C/alice/spend.pczt" --out "$C/alice/spend.alice.pczt"
"$Z" wallet -w "$C/carol" bonsai multisig sign -i "$C/carol/identity.txt" \
  "$C/carol/treasury.policy" "$C/carol/spend.pczt" --out "$C/carol/spend.carol.pczt"
```

Two signatures are sufficient, so Bob does not sign. Any two of the three members can sign.

**Step 16. Messages 6 and 7: Alice and Carol send their signed copies. Bob receives them.**

```sh
cp "$C/alice/spend.alice.pczt" "$C/signal/"
cp "$C/carol/spend.carol.pczt" "$C/signal/"
cp "$C/signal/spend.alice.pczt" "$C/signal/spend.carol.pczt" "$C/bob/"
```

**Step 17. Bob makes the transaction and submits it.** `finalize` merges the signed copies,
checks the signatures, and writes the transaction to the file that `--output` names. With
`--broadcast` it also submits the transaction to the server. `finalize` needs no key, so
anyone who has two signed copies can run it.

```sh
"$Z" wallet -w "$C/bob" bonsai multisig finalize "$C/bob/spend.alice.pczt" "$C/bob/spend.carol.pczt" \
  --output "$C/bob/spend.bin" --broadcast -s "$S"
```

The command prints the transaction ID and "The server accepted the transaction". The first
terminal prints "Block N confirms" with the same ID. The threshold wallet paid.

To see the result, sync Bob's wallet and read its balance. The total of Bob's account now
includes the 0.9998 ZEC that the threshold wallet paid to Bob's transparent address.

```sh
"$Z" wallet -w "$C/bob" sync -s "$S"
"$Z" wallet -w "$C/bob" balance
```

`sync` asks the server for unspent coins only, so the line of the account "Treasury" can
still show the coin that the threshold wallet spent. `enhance` fetches the transactions of
each address, and the line then shows the value 0:

```sh
"$Z" wallet -w "$C/bob" enhance -s "$S"
"$Z" wallet -w "$C/bob" balance
```

Every message of the tutorial
-----------------------------

| Message | Who sends | File | Content | Secret |
| --- | --- | --- | --- | --- |
| 1 to 3 | Each member | `<Name>.batch` | The public keys of that member | No. It must not be changed on the way: step 7 checks that. |
| 4 | Bob | `treasury.policy` | The public keys of every member, and "2 of 3" | No. Step 7 checks it too. |
| 5 | Bob | `spend.pczt` | The transaction, with no signature | No |
| 6 | Alice | `spend.alice.pczt` | The transaction, with the signature of Alice | No |
| 7 | Carol | `spend.carol.pczt` | The transaction, with the signature of Carol | No |

A mnemonic phrase and an `identity.txt` file never leave the folder of a member.

A signed copy is about 8 kB for each coin that the transaction spends, because a Bonsai
signature is large.

A member with a hardware signer
-------------------------------

A *hardware signer* is a separate device that holds the mnemonic phrase of a member, for
example a Keystone. The devtool wallet of that member holds no mnemonic phrase. It asks
the device for public keys and for signatures, and the device shows each request on its
screen before the member confirms it.

The wallet and the device exchange data as QR codes:

- `pczt to-qr` draws a file as an animated QR code in the terminal, and the member scans
  it with the camera of the device.
- `pczt from-qr` and `keystone read-accounts` read the animated QR code that the device
  shows, with a camera of the computer. They need a build with the `pczt-qr` feature:
  `cargo build --locked --features regtest_support,pczt-qr`. The terminal shows the camera
  image with a frame in the middle. Hold the device so that it fills the frame. The frame
  is green while the command sees a code, and the command ends when it has read all parts.

The device needs firmware that supports Bonsai keys and the key request of the `pczt`
crate.

In this section, Alice uses a hardware signer. Four steps change for her. Bob and Carol
run the tutorial as before, and so does every step that is not listed here.

**Step 1 for Alice: a wallet without a mnemonic phrase.** Set the device to Testnet. The
key of an account depends on the coin type of the network, and regtest has the coin type
of Testnet, so the Testnet keys of the device are its regtest keys. `read-accounts`
refuses a key that the device gives for Mainnet. On the device, open the screen that
connects a software wallet, and choose the Zcash wallet. The device shows its accounts as
an animated QR code. Read it:

```sh
"$Z" keystone read-accounts --network regtest
```

The command prints the *seed fingerprint* of the device, which is a hash that names its
mnemonic phrase, and the *viewing key* of each account, which lets a wallet see the funds
of the account and cannot spend them. Make Alice's wallet from the two values:

```sh
"$Z" wallet -w "$C/alice" init-fvk --name Alice --fvk "<Viewing key (Regtest)>" \
  --seed-fingerprint "<Seed fingerprint>" --hd-account-index 0 \
  --activation-heights "$C/chain/activation-heights.toml" -s "$S"
```

**Step 2 for Alice: the device gives the key batch.** The wallet writes a request for two
keys, and shows it to the device:

```sh
"$Z" wallet -w "$C/alice" bonsai multisig hardware-key-request --name Alice --count 2 \
  --out "$C/alice/key-request.pczt"
"$Z" pczt to-qr "$C/alice/key-request.pczt"
```

Scan the code with the device, then stop `to-qr` with Ctrl-C. The device shows the page
"Export Public Keys", with the kind of wallet, the network, the account and the key
indices. It signs nothing in this step. Confirm on the device, and read its answer:

```sh
"$Z" pczt from-qr --output "$C/alice/key-answer.pczt"
"$Z" wallet -w "$C/alice" bonsai multisig hardware-key-batch "$C/alice/key-answer.pczt" \
  --out "$C/alice/Alice.batch"
```

Scan the answer straight from the screen of the device, and do not take it from another
person: nothing in the answer proves which device wrote the keys. `hardware-key-batch`
prints the batch digest of Alice, as `key-batch` does for the other members.

**Steps 6 and 8 for Alice: `--hardware` in place of the identity file.** `check` and
`accept` compare the policy with the keys that the device gave in step 2.

```sh
"$Z" wallet -w "$C/alice" bonsai multisig check --hardware "$C/alice/treasury.policy"
"$Z" wallet -w "$C/alice" bonsai multisig accept --hardware "$C/alice/treasury.policy" \
  --policy-id "$ID" --threshold 2-of-3 --confirmed Bob --confirmed Carol
```

**Step 15 for Alice: the device signs.** Alice shows the proposal to the device:

```sh
"$Z" pczt to-qr "$C/alice/spend.pczt"
```

Scan the code with the device, then stop `to-qr` with Ctrl-C. The device shows the
transaction: the threshold wallet that pays, the address that receives, the amount and
the fee. Check them, and confirm. Then read the signed copy from the device:

```sh
"$Z" pczt from-qr --output "$C/alice/spend.alice.pczt"
```

A signed copy is about 8 kB for each coin, which the device shows as about 45 QR codes.
Reading them takes from 20 seconds to a minute, so put the device down in front of the
camera.

Alice's wallet cannot pay with `wallet send`, because it holds no mnemonic phrase. In
phase 3, another wallet pays to the address.

**If Alice loses her wallet folder.** The device still holds the mnemonic phrase, but the
wallet lost the keys that the device gave in step 2. Alice makes the wallet again as in
step 1, and puts the copy of the policy that she stored for step 9 in the new folder. She
then asks the device for the keys of the same threshold wallet. She gives the policy in
place of the name and the number of keys, and the wallet issues no new multisig account:

```sh
"$Z" wallet -w "$C/alice" bonsai multisig hardware-key-request \
  --policy "$C/alice/treasury.policy" --out "$C/alice/key-request.pczt"
```

She shows the request to the device, reads the answer and runs `hardware-key-batch`, as in
step 2. She then runs `check` and `accept` again, as in steps 6 and 8.

What changes on Testnet
-----------------------

- Each member has their own computer and their own devtool wallet, and each copy to or
  from `signal` becomes a chat message with a file.
- There is no chain helper. Wallets take `-n test` and no `--activation-heights`, and `-s`
  names a Testnet lightwallet server that supports NU8. Steps 10 and 11 are not needed
  when the payer already has shielded funds.
- A block takes about 75 seconds, so wait for the confirmations where this tutorial adds
  blocks.

The [README](../README.md) describes each command, and the rules of ZIP 48 that the
commands enforce.
