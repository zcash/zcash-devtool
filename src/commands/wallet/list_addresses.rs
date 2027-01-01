use anyhow::anyhow;
use clap::{Args, ValueEnum};
use uuid::Uuid;
use zcash_client_backend::data_api::{Account, WalletRead};
use zcash_keys::{
    address::{Address, UnifiedAddress},
    keys::zip273::{PqKeyIndex, zip48::WalletPolicy},
};
use zcash_protocol::consensus::Parameters;

use crate::{
    commands::{default_address_request, select_account},
    config::get_wallet_network,
    wallet_db::open_wallet_db,
};

#[cfg(feature = "qr")]
use qrcode::{QrCode, render::unicode};

/// Which receiver of the account's unified address to emit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Receiver {
    /// The full unified address (all available receivers).
    Unified,
    /// The transparent (P2PKH) receiver, as a bare transparent address.
    Transparent,
    /// The Sapling receiver, as a bare Sapling address.
    Sapling,
    /// The Orchard receiver, as a unified address carrying only Orchard.
    Orchard,
    /// Each post-quantum (ZIP 333) receiver that the wallet stores for the account, as a
    /// unified address carrying only that receiver.
    Pq,
}

// Options accepted for the `list-addresses` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account to list addresses for. For the account of a threshold wallet,
    /// the command lists the address at each key index of the policy
    account_id: Option<Uuid>,

    /// Which receiver(s) to emit. May be repeated to emit several. Defaults to
    /// `unified`, which preserves the full default-address output. Non-unified
    /// receivers are printed one per line as `Receiver(<pool>): <address>`.
    #[arg(long, value_enum)]
    receiver: Vec<Receiver>,

    /// A flag indicating whether a QR code should be displayed for the address.
    #[cfg(feature = "qr")]
    #[arg(long, default_value = "true")]
    display_qr: bool,
}

/// Returns the addresses of a threshold wallet, in the order of their key indices.
///
/// - Inputs: `params` is the network of the wallet, and `policy` is the policy of the
///   threshold wallet.
/// - Outputs: for each key index at which every cosigner has a key, the index and the Unified
///   Address with only the post-quantum receiver of the policy at that index.
/// - Side effects: none.
fn policy_addresses<P: Parameters>(params: &P, policy: &WalletPolicy) -> Vec<(PqKeyIndex, String)> {
    policy
        .address_indices()
        .filter_map(|index| {
            policy.receiver(index).map(|receiver| {
                let address = UnifiedAddress::from_zip273_receiver(None, receiver, None, None);
                (index, address.encode(params))
            })
        })
        .collect()
}

#[cfg(feature = "qr")]
fn print_qr(address: &str) -> anyhow::Result<()> {
    let code = QrCode::new(address)?;
    let qr = code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    println!("{}", qr);
    Ok(())
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let params = get_wallet_network(wallet_dir.as_ref())?;
        let db_data = open_wallet_db(wallet_dir.as_ref(), params, (), ())?;

        let account = select_account(&db_data, self.account_id)?;
        // An empty `--receiver` list defaults to the unified address, preserving
        // the historical output.
        let receivers = if self.receiver.is_empty() {
            &[Receiver::Unified][..]
        } else {
            &self.receiver[..]
        };

        // The account of a threshold wallet has no default address. Its addresses are those of
        // the policy, and a post-quantum receiver is their only receiver.
        if let Some(policy) = db_data.get_account_threshold_policy(account.id())? {
            let addresses = policy_addresses(&params, &policy);
            for receiver in receivers {
                match receiver {
                    Receiver::Unified => {
                        println!("Account {:?}", account.id());
                        for (index, address) in &addresses {
                            println!("     Address {}: {address}", index.to_u32());
                            #[cfg(feature = "qr")]
                            if self.display_qr {
                                print_qr(address)?;
                            }
                        }
                    }
                    Receiver::Transparent => {
                        for (_, address) in &addresses {
                            println!("Receiver(transparent): {address}");
                        }
                    }
                    Receiver::Pq => {
                        for (_, address) in &addresses {
                            println!("Receiver(pq): {address}");
                        }
                    }
                    Receiver::Sapling => {
                        return Err(anyhow!("Account address has no sapling receiver"));
                    }
                    Receiver::Orchard => {
                        return Err(anyhow!("Account address has no orchard receiver"));
                    }
                }
            }
            return Ok(());
        }

        let (ua, _) = account.uivk().default_address(default_address_request(
            &db_data,
            &params,
            account.id(),
        )?)?;

        for receiver in receivers {
            match receiver {
                Receiver::Unified => {
                    println!("Account {:?}", account.id());
                    let ua_str = ua.encode(&params);
                    println!("     Default Address: {ua_str}");

                    #[cfg(feature = "qr")]
                    if self.display_qr {
                        print_qr(&ua_str)?;
                    }
                }
                Receiver::Transparent => {
                    let addr = ua
                        .transparent()
                        .ok_or_else(|| anyhow!("Account address has no transparent receiver"))?;
                    let receiver = match addr {
                        zcash_keys::address::TransparentReceiver::Legacy(addr) => {
                            Address::from(*addr).encode(&params)
                        }
                        zcash_keys::address::TransparentReceiver::Zip273(receiver) => {
                            zcash_keys::address::UnifiedAddress::from_zip273_receiver(
                                None, *receiver, None, None,
                            )
                            .encode(&params)
                        }
                    };
                    println!("Receiver(transparent): {receiver}");
                }
                Receiver::Sapling => {
                    let addr = ua
                        .sapling()
                        .ok_or_else(|| anyhow!("Account address has no sapling receiver"))?;
                    println!(
                        "Receiver(sapling): {}",
                        Address::from(*addr).encode(&params)
                    );
                }
                Receiver::Orchard => {
                    let addr = ua
                        .orchard()
                        .ok_or_else(|| anyhow!("Account address has no orchard receiver"))?;
                    // Orchard receivers have no bare encoding; emit a unified
                    // address carrying only the Orchard receiver.
                    let orchard_only =
                        UnifiedAddress::from_receivers(Some(*addr), None, None, None, None)
                            .ok_or_else(|| {
                                anyhow!("Failed to encode orchard-only unified address")
                            })?;
                    println!("Receiver(orchard): {}", orchard_only.encode(&params));
                }
                Receiver::Pq => {
                    let pq_addresses = db_data
                        .get_transparent_receivers(account.id(), false, false)?
                        .into_keys()
                        .filter_map(|receiver| {
                            receiver.zip273().map(|pq| {
                                UnifiedAddress::from_zip273_receiver(None, *pq, None, None)
                                    .encode(&params)
                            })
                        })
                        .collect::<std::collections::BTreeSet<_>>();
                    if pq_addresses.is_empty() {
                        println!("Receiver(pq): none stored for this account");
                    }
                    for address in pq_addresses {
                        println!("Receiver(pq): {address}");
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use zcash_client_backend::data_api::WalletRead;
    use zcash_protocol::consensus::TEST_NETWORK;

    use super::policy_addresses;
    use crate::commands::wallet::bonsai::multisig::testing::{
        Registration, address, register, vector_policy, wallet_with_one_account,
    };

    #[test]
    fn the_account_of_a_threshold_wallet_has_the_addresses_of_its_policy() {
        let (mut wallet, _, birthday) = wallet_with_one_account();
        let policy = vector_policy();
        let Registration::Imported(account) = register(&mut wallet, &policy, &birthday).unwrap()
        else {
            panic!("the first call adds the policy account");
        };
        let stored = wallet
            .get_account_threshold_policy(account)
            .unwrap()
            .unwrap();

        let addresses = policy_addresses(&TEST_NETWORK, &stored);
        assert_eq!(addresses.len(), policy.address_count());
        for (index, listed) in addresses {
            assert_eq!(Some(listed), address(&policy, index));
        }
    }
}
