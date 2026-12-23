# zcash-devtool

A CLI for operating Zcash wallets and inspecting chain data, including against
throwaway regtest chains whose consensus parameters the operator defines.

## Language

### Regtest consensus parameters

**Activation Heights File**:
The operator-authored TOML naming an activation height (or `"never"`) per
network upgrade, required when creating a regtest wallet. The operator keeps it
in revision control and in sync with the validator's own configuration by hand.
_Avoid_: regtest config, node config (the validator never reads this file)

**Wallet Config**:
The per-wallet persisted record of a wallet's identity and, for regtest, a copy
of its Activation Heights File taken at creation time, so every later command
sees the same chain the wallet was created against.
_Avoid_: keys file, wallet settings

**Explicitly Inactive**:
An upgrade whose key is written as `"never"` in an Activation Heights File or
Wallet Config — a deliberate operator choice that the upgrade does not exist on
this chain. Loads silently.
_Avoid_: disabled, off

**Implicitly Inactive**:
An upgrade whose key is absent entirely. Treated as inactive, but warned about
on load, because absence may only mean the file predates the tool's knowledge
of that upgrade.
_Avoid_: unset, missing (without qualification)

**Fallback Heights**:
The baked-in regtest heights used only by commands that take no Activation
Heights File; they mirror the `zcash_local_net` wallet-funding validator
fixture. Wallets created with an Activation Heights File never consult them.
_Avoid_: default network, default heights

**Height Drift**:
Disagreement between a wallet's recorded activation heights and those of the
validator it talks to. Drift makes the wallet derive a different consensus
branch ID than the validator expects, so the validator rejects its
transactions.
_Avoid_: mismatch (without saying between what)

### Ironwood (NU6.3)

**Ironwood Pool**:
The shielded value pool introduced by the Ironwood (NU6.3) upgrade — a fourth
pool alongside transparent, Sapling, and Orchard, with its own note-encryption
domain, note commitment tree, and nullifier set. Within one proposal step,
shielded inputs come from a single pool: Ironwood notes are never co-spent
with Sapling or Orchard notes.
_Avoid_: V6 pool (V6 names the transaction format, not the pool), NU6.3 pool,
scan model (upstream's branch name, not a concept of this tool)

### Manual transaction construction

**Input Reference**:
The spelling `<pool>:<txid>:<index>` of one note or coin that the wallet holds.
The pool is `sapling`, `orchard`, `ironwood` or `transparent`. The txid is in
the byte-reversed hexadecimal form that block explorers show. For a note, the
index counts the outputs or actions in the pool's bundle. For a coin, the index
counts the transparent outputs of the transaction, legacy outputs before
post-quantum (PQ) outputs. A PQ coin is a transparent coin at a PQ receiver.
`wallet send-manual --input` reads this spelling. `wallet list-unspent` prints
the unspent notes and coins of an account in this spelling, except the
following, which the wallet does not return as unspent:
- each note or coin worth no more than the ZIP 317 marginal fee;
- the transparent coins of unmined transactions;
- immature coinbase coins;
- PQ coins before NU8.

_Avoid_: note id (a row number in the wallet database; neither command reads or
prints note ids), outpoint (only a transparent coin has an outpoint)

**Change Pool**:
The pool into which `wallet send-manual` pays the change output: `sapling`,
`orchard`, `ironwood`, `transparent` or `pq`. The operator names the pool with
`--change-pool`. Without `--change-pool` and without `--change-address`, the
Change Pool is the shielded pool of the input notes. Transparent inputs do not
count. If the input notes come from more than one shielded pool, or if no input
is a note, the command refuses the inputs. With `--change-address` and without
`--change-pool`, the command pays the first receiver of that address in the
order Orchard (Ironwood once NU6.3 is active), Sapling, PQ, legacy transparent.
_Avoid_: change protocol (`pq` and `transparent` name no shielded protocol)

**Change Account**:
The account that receives the change output of `wallet send-manual` when the
operator gives no `--change-address`. The Change Account is the account that
`--change-account` names, or, without that flag, the account that owns every
input. Without `--change-account`, the command refuses inputs of more than
one account. The change goes to the following receiver of the Change Account
in the Change Pool:
- `sapling`, `orchard` and `transparent`: the account's internal address;
- `ironwood`: the account's internal Orchard address, in the Ironwood pool;
- `pq`: the receiver of the account's first registered PQ key.

The holder of the Change Account's outgoing viewing key can recover each
shielded output. After NU6.3, `wallet send-manual` pairs Orchard change with a
spend, and signs that spend with the Change Account's spend authorizing key.
The Change Account must therefore be derived from the wallet's mnemonic.
_Avoid_: sending account (a manual transaction can spend from several accounts)
