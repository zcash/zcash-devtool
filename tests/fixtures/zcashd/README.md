# zcashd wallet files

zcashd 6.20.0 wrote both files on a regtest network. They come from the test fixtures of the
[`zewif-zcashd`](https://github.com/zcash/zewif-zcashd) crate. The keys in these files hold no
funds.

- `plaintext-regtest-wallet.dat` is a copy of a wallet from before its encryption.
- `encrypted-regtest-wallet.dat` is the same wallet after the command
  `encryptwallet "test-passphrase-42"`.
