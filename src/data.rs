use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::path::{Path, PathBuf};
use zcash_client_sqlite::chain::init::init_blockmeta_db;
use zcash_client_sqlite::util::SystemClock;
use zcash_client_sqlite::wallet::init::init_wallet_db;
use zcash_client_sqlite::{FsBlockDb, WalletDb};

use zcash_client_sqlite::chain::BlockMeta;
use zcash_protocol::{
    consensus::{self, BlockHeight, Parameters},
    zip315,
};
#[cfg(feature = "regtest_support")]
use zcash_protocol::{
    consensus::{NetworkUpgrade, UPGRADES_IN_ORDER},
    local_consensus::{ActivationOrderError, LocalNetwork},
};

use crate::error;

pub(crate) const DEFAULT_WALLET_DIR: &str = "./zec_sqlite_wallet";
const BLOCKS_FOLDER: &str = "blocks";
const DATA_DB: &str = "data.sqlite";
const BLOCK_META_DB: &str = "blockmeta.sqlite";
const TOR_DIR: &str = "tor";

#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Network {
    #[default]
    Test,
    Main,
    /// Regtest, carrying the caller-chosen activation heights. These are
    /// fixed at `init` (from `--activation-heights`) and persisted in the
    /// wallet config so later commands agree. [`RegtestHeights`] keeps the
    /// raw [`ActivationHeights`] beside the [`LocalNetwork`] that they
    /// describe, so persistence is verbatim: an explicit `"never"` and an
    /// absent key both deactivate an upgrade but must survive the round-trip
    /// distinctly.
    #[cfg(feature = "regtest_support")]
    Regtest(RegtestHeights),
}

impl Network {
    pub(crate) fn parse(name: &str) -> Result<Network, String> {
        match name {
            "main" => Ok(Network::Main),
            "test" => Ok(Network::Test),
            // `-n regtest` on the CLI yields the default heights; `init`
            // overrides them from the required `--activation-heights` file
            // before persisting. Commands that only need the network *type*
            // (e.g. address encoding) are unaffected by the heights.
            #[cfg(feature = "regtest_support")]
            "regtest" => Ok(Network::Regtest(DEFAULT_REGTEST)),
            other => Err(format!("Unsupported network: {other}")),
        }
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Network::Test => "test",
            Network::Main => "main",
            #[cfg(feature = "regtest_support")]
            Network::Regtest(_) => "regtest",
        }
    }

    /// Regtest with the built-in default activation heights, for CLI paths
    /// (address encoding, UFVK import) that don't take an explicit set.
    #[cfg(feature = "regtest_support")]
    pub(crate) fn default_regtest() -> Network {
        Network::Regtest(DEFAULT_REGTEST)
    }
}

/// Fallback regtest activation heights for CLI paths that don't take an
/// explicit set (see [`Network::default_regtest`]). Wallets created by
/// `init` do NOT use this — they carry the heights from the required
/// `--activation-heights` file. These defaults match the `zcash_local_net`
/// wallet-funding zebrad fixture through NU7 (pre-NU5 at 1 and NU5 through NU7
/// at 2). NU8 is inactive in the fallback schedule.
///
/// Transaction construction picks the consensus branch ID from the active
/// heights, so any drift between a wallet's heights and the launched
/// validator's makes the validator reject transactions built while the tip
/// is inside the drifted window.
#[cfg(feature = "regtest_support")]
const DEFAULT_REGTEST: RegtestHeights = RegtestHeights {
    stated: ActivationHeights {
        overwinter: Some(HeightSetting::At(1)),
        sapling: Some(HeightSetting::At(1)),
        blossom: Some(HeightSetting::At(1)),
        heartwood: Some(HeightSetting::At(1)),
        canopy: Some(HeightSetting::At(1)),
        nu5: Some(HeightSetting::At(2)),
        nu6: Some(HeightSetting::At(2)),
        nu6_1: Some(HeightSetting::At(2)),
        nu6_2: Some(HeightSetting::At(2)),
        nu6_3: Some(HeightSetting::At(2)),
        nu7: Some(HeightSetting::At(2)),
        nu8: Some(HeightSetting::Never),
    },
    // The compiler evaluates this constant, so the failure arm cannot run in the tool.
    // The test `default_regtest_network_matches_its_stated_heights` checks that it is
    // the network of `stated`.
    network: match LocalNetwork::new(&[
        (NetworkUpgrade::Canopy, BlockHeight::from_u32(1)),
        (NetworkUpgrade::Nu7, BlockHeight::from_u32(2)),
    ]) {
        Ok(network) => network,
        Err(_) => panic!("the default regtest heights respect the activation order"),
    },
};

/// One entry in the activation-heights schema: activate at a block height, or
/// `"never"` — the operator's explicit statement that the upgrade does not
/// exist on this chain. A key that is absent entirely (`None` around this
/// type) also deactivates the upgrade, but is warned about on load, since
/// absence may only mean the file predates this tool's knowledge of the
/// upgrade.
#[cfg(feature = "regtest_support")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeightSetting {
    At(u32),
    Never,
}

#[cfg(feature = "regtest_support")]
impl serde::Serialize for HeightSetting {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            HeightSetting::At(height) => serializer.serialize_u32(*height),
            HeightSetting::Never => serializer.serialize_str("never"),
        }
    }
}

#[cfg(feature = "regtest_support")]
impl<'de> serde::Deserialize<'de> for HeightSetting {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Height(u32),
            Word(String),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Height(height) => Ok(HeightSetting::At(height)),
            Raw::Word(word) if word == "never" => Ok(HeightSetting::Never),
            Raw::Word(word) => Err(serde::de::Error::custom(format!(
                "invalid activation height {word:?}: expected a block height or \"never\""
            ))),
        }
    }
}

/// A `LocalNetwork`-shaped set of regtest activation heights, one optional
/// [`HeightSetting`] per network upgrade (a missing entry means "not
/// active"). This is the schema of the `--activation-heights` TOML file and
/// of the `[activation_heights]` table persisted in the wallet config; the
/// two share this type so a wallet's heights round-trip verbatim from the
/// file the operator commits to revision control.
#[cfg(feature = "regtest_support")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ActivationHeights {
    pub(crate) overwinter: Option<HeightSetting>,
    pub(crate) sapling: Option<HeightSetting>,
    pub(crate) blossom: Option<HeightSetting>,
    pub(crate) heartwood: Option<HeightSetting>,
    pub(crate) canopy: Option<HeightSetting>,
    pub(crate) nu5: Option<HeightSetting>,
    pub(crate) nu6: Option<HeightSetting>,
    pub(crate) nu6_1: Option<HeightSetting>,
    pub(crate) nu6_2: Option<HeightSetting>,
    pub(crate) nu6_3: Option<HeightSetting>,
    pub(crate) nu7: Option<HeightSetting>,
    pub(crate) nu8: Option<HeightSetting>,
}

#[cfg(feature = "regtest_support")]
impl ActivationHeights {
    /// Returns the setting that these heights state for `upgrade`.
    ///
    /// The match has one arm for each network upgrade and no wildcard arm. A
    /// dependency bump that adds a network upgrade therefore fails to compile
    /// here, until this schema has a key for the new upgrade.
    fn setting(&self, upgrade: NetworkUpgrade) -> Option<HeightSetting> {
        match upgrade {
            NetworkUpgrade::Overwinter => self.overwinter,
            NetworkUpgrade::Sapling => self.sapling,
            NetworkUpgrade::Blossom => self.blossom,
            NetworkUpgrade::Heartwood => self.heartwood,
            NetworkUpgrade::Canopy => self.canopy,
            NetworkUpgrade::Nu5 => self.nu5,
            NetworkUpgrade::Nu6 => self.nu6,
            NetworkUpgrade::Nu6_1 => self.nu6_1,
            NetworkUpgrade::Nu6_2 => self.nu6_2,
            NetworkUpgrade::Nu6_3 => self.nu6_3,
            NetworkUpgrade::Nu7 => self.nu7,
            NetworkUpgrade::Nu8 => self.nu8,
        }
    }

    /// Checks these heights against the activation order of [`Parameters`],
    /// and returns them with the [`LocalNetwork`] that they describe.
    ///
    /// Consensus queries go through [`LocalNetwork`] and not through a local
    /// `Parameters` implementation, because [`LocalNetwork`] cannot hold
    /// heights that break the activation order.
    ///
    /// # Errors
    ///
    /// - [`ActivationHeightsError::EarlierUpgradeInactive`] if an upgrade has
    ///   a height and an earlier upgrade has none.
    /// - [`ActivationHeightsError::Order`] if an upgrade has a height below
    ///   the height of an earlier upgrade.
    pub(crate) fn checked(self) -> Result<RegtestHeights, ActivationHeightsError> {
        let mut network = LocalNetwork::new(&[]).map_err(ActivationHeightsError::Order)?;
        // The first upgrade that these heights leave inactive.
        let mut inactive = None;
        for upgrade in UPGRADES_IN_ORDER.iter().copied() {
            match self.setting(upgrade) {
                Some(HeightSetting::At(height)) => {
                    if let Some(earlier) = inactive {
                        return Err(ActivationHeightsError::EarlierUpgradeInactive {
                            upgrade,
                            earlier,
                        });
                    }
                    network = network
                        .activating_through(upgrade, BlockHeight::from_u32(height))
                        .map_err(ActivationHeightsError::Order)?;
                }
                Some(HeightSetting::Never) | None => {
                    inactive = inactive.or(Some(upgrade));
                }
            }
        }
        Ok(RegtestHeights {
            stated: self,
            network,
        })
    }

    /// Warn about upgrades this binary knows that `self` leaves implicitly
    /// inactive (key absent). Explicit entries — a height or `"never"` — are
    /// silent.
    pub(crate) fn warn_on_implicitly_inactive(&self, source: &str) {
        let absent: Vec<&str> = [
            ("overwinter", self.overwinter),
            ("sapling", self.sapling),
            ("blossom", self.blossom),
            ("heartwood", self.heartwood),
            ("canopy", self.canopy),
            ("nu5", self.nu5),
            ("nu6", self.nu6),
            ("nu6_1", self.nu6_1),
            ("nu6_2", self.nu6_2),
            ("nu6_3", self.nu6_3),
            ("nu7", self.nu7),
            ("nu8", self.nu8),
        ]
        .iter()
        .filter(|(_, setting)| setting.is_none())
        .map(|(key, _)| *key)
        .collect();
        if !absent.is_empty() {
            tracing::warn!(
                "{source} does not mention {}; treating as inactive. State a height or \
                 \"never\" explicitly to silence this warning, and ensure the validator's \
                 configuration agrees.",
                absent.join(", ")
            );
        }
    }
}

/// The reason a set of [`ActivationHeights`] describes no regtest network:
/// the heights break the activation order that [`Parameters`] requires.
#[cfg(feature = "regtest_support")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivationHeightsError {
    /// A network upgrade has an activation height, and an earlier network
    /// upgrade has none. The earlier upgrade is absent or is `"never"`.
    EarlierUpgradeInactive {
        /// The network upgrade that has an activation height.
        upgrade: NetworkUpgrade,
        /// The first earlier network upgrade that has none.
        earlier: NetworkUpgrade,
    },
    /// A network upgrade has an activation height below the height of an
    /// earlier network upgrade.
    Order(ActivationOrderError),
}

#[cfg(feature = "regtest_support")]
impl std::fmt::Display for ActivationHeightsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActivationHeightsError::EarlierUpgradeInactive { upgrade, earlier } => write!(
                f,
                "{upgrade} has an activation height, but the earlier upgrade {earlier} has \
                 none; network upgrades activate in order, so give {earlier} a height that \
                 is no greater"
            ),
            ActivationHeightsError::Order(e) => write!(f, "{e}"),
        }
    }
}

#[cfg(feature = "regtest_support")]
impl std::error::Error for ActivationHeightsError {}

/// Regtest activation heights that respect the activation order of
/// [`Parameters`]: the heights as the operator stated them, and the
/// [`LocalNetwork`] that they describe. [`ActivationHeights::checked`] is the
/// only way to build a value from stated heights.
#[cfg(feature = "regtest_support")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RegtestHeights {
    stated: ActivationHeights,
    network: LocalNetwork,
}

#[cfg(feature = "regtest_support")]
impl RegtestHeights {
    /// Returns the heights as the operator stated them. The wallet config
    /// persists this form.
    pub(crate) fn stated(&self) -> ActivationHeights {
        self.stated
    }
}

/// Load a `--activation-heights` TOML file, warning about upgrades the file
/// leaves implicitly inactive.
///
/// Returns an error if the file cannot be read or parsed, or if its heights
/// break the activation order ([`ActivationHeightsError`]).
#[cfg(feature = "regtest_support")]
pub(crate) fn load_activation_heights(path: &Path) -> anyhow::Result<RegtestHeights> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("reading activation-heights file {path:?}: {e}"))?;
    let heights: ActivationHeights = toml::from_str(&contents)
        .map_err(|e| anyhow::anyhow!("parsing activation-heights file {path:?}: {e}"))?;
    heights.warn_on_implicitly_inactive(&format!("activation-heights file {path:?}"));
    Ok(heights.checked()?)
}

impl Parameters for Network {
    fn network_type(&self) -> consensus::NetworkType {
        match self {
            Network::Test => consensus::Network::TestNetwork.network_type(),
            Network::Main => consensus::Network::MainNetwork.network_type(),
            #[cfg(feature = "regtest_support")]
            Network::Regtest(heights) => heights.network.network_type(),
        }
    }

    fn activation_height(&self, nu: consensus::NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            Network::Test => consensus::Network::TestNetwork.activation_height(nu),
            Network::Main => consensus::Network::MainNetwork.activation_height(nu),
            #[cfg(feature = "regtest_support")]
            Network::Regtest(heights) => heights.network.activation_height(nu),
        }
    }
}

impl zip315::Parameters for Network {
    fn epoch(&self, height: BlockHeight) -> Option<zip315::Epoch> {
        match self {
            Network::Test => consensus::Network::TestNetwork.epoch(height),
            Network::Main => consensus::Network::MainNetwork.epoch(height),
            #[cfg(feature = "regtest_support")]
            Network::Regtest(heights) => heights.network.epoch(height),
        }
    }
}

pub(crate) fn get_db_paths<P: AsRef<Path>>(wallet_dir: Option<P>) -> (PathBuf, PathBuf) {
    let a = wallet_dir
        .as_ref()
        .map(|p| p.as_ref())
        .unwrap_or(DEFAULT_WALLET_DIR.as_ref())
        .to_owned();
    let mut b = a.clone();
    b.push(DATA_DB);
    (a, b)
}

pub(crate) fn get_block_path(fsblockdb_root: &Path, meta: &BlockMeta) -> PathBuf {
    meta.block_file_path(&fsblockdb_root.join(BLOCKS_FOLDER))
}

/// The directory holding the cached compact-block files (named
/// `<height>-<hash>-compactblock`).
pub(crate) fn get_blocks_dir(fsblockdb_root: &Path) -> PathBuf {
    fsblockdb_root.join(BLOCKS_FOLDER)
}

pub(crate) fn get_tor_dir<P: AsRef<Path>>(wallet_dir: Option<P>) -> PathBuf {
    wallet_dir
        .as_ref()
        .map(|p| p.as_ref())
        .unwrap_or(DEFAULT_WALLET_DIR.as_ref())
        .join(TOR_DIR)
}

/// Replaces the wallet database with the one in another directory, and erases the downloaded
/// blocks.
///
/// Preconditions: [`init_dbs`] created the databases in `replacement`. No connection to a
/// database in either directory is open. Both directories are on one file system.
///
/// Inputs: `wallet_dir` is the wallet directory, or `None` for the default directory;
/// `replacement` is the directory of the new databases.
///
/// Outputs: None. An error if a file cannot be moved or erased.
///
/// Side effects: erases the downloaded blocks, and moves the databases out of `replacement`. The
/// wallet database is replaced last, in one step. After an error, `wallet_dir` holds the earlier
/// wallet database, and `wallet sync` downloads the erased blocks again when it needs them.
pub(crate) fn replace_wallet_state<P: AsRef<Path>>(
    wallet_dir: Option<P>,
    replacement: &Path,
) -> std::io::Result<()> {
    let (fsblockdb_root, db_data) = get_db_paths(wallet_dir);
    let (_, new_db_data) = get_db_paths(Some(replacement));
    // The list of blocks goes first, so that it never names an erased block.
    std::fs::rename(
        replacement.join(BLOCK_META_DB),
        fsblockdb_root.join(BLOCK_META_DB),
    )?;
    let blocks = fsblockdb_root.join(BLOCKS_FOLDER);
    if blocks.try_exists()? {
        std::fs::remove_dir_all(&blocks)?;
    }
    std::fs::rename(replacement.join(BLOCKS_FOLDER), blocks)?;
    std::fs::rename(new_db_data, db_data)
}

pub(crate) fn init_dbs<P: Parameters + zip315::Parameters + 'static>(
    params: P,
    wallet_dir: Option<&String>,
) -> Result<WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>, anyhow::Error> {
    // Initialise the block and wallet DBs.
    let (db_cache, db_data) = get_db_paths(wallet_dir);
    let mut db_cache = FsBlockDb::for_path(db_cache).map_err(error::Error::from)?;
    let mut db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;
    init_blockmeta_db(&mut db_cache)?;
    init_wallet_db(&mut db_data, None)?;

    Ok(db_data)
}

#[cfg(all(test, feature = "regtest_support"))]
mod tests {
    use super::*;
    use consensus::NetworkUpgrade;

    #[test]
    fn activation_heights_toml_maps_to_local_network() {
        // An explicit "never" (here nu7) and a missing key (here nu8) both
        // leave the upgrade inactive on the resulting chain.
        let toml = "\
overwinter = 1
sapling = 1
blossom = 1
heartwood = 1
canopy = 1
nu5 = 2
nu6 = 2
nu6_1 = 2
nu6_2 = 2
nu6_3 = 10
nu7 = \"never\"
";
        let heights: ActivationHeights = toml::from_str(toml).unwrap();
        let net = Network::Regtest(heights.checked().unwrap());

        assert_eq!(
            net.activation_height(NetworkUpgrade::Sapling),
            Some(BlockHeight::from_u32(1))
        );
        assert_eq!(
            net.activation_height(NetworkUpgrade::Nu5),
            Some(BlockHeight::from_u32(2))
        );
        assert_eq!(
            net.activation_height(NetworkUpgrade::Nu6_3),
            Some(BlockHeight::from_u32(10))
        );
        assert_eq!(net.activation_height(NetworkUpgrade::Nu7), None);
        assert_eq!(net.activation_height(NetworkUpgrade::Nu8), None);
    }

    /// Network upgrades activate in order. Heights that give a later upgrade
    /// a height, and an earlier upgrade none, describe no network.
    #[test]
    fn heights_after_an_inactive_upgrade_are_refused() {
        // `nu6_2` is "never", `nu6_3` is absent, and `nu8` has a height.
        let never: ActivationHeights = toml::from_str(
            "overwinter = 1\nsapling = 1\nblossom = 1\nheartwood = 1\ncanopy = 1\n\
             nu5 = 2\nnu6 = 2\nnu6_1 = 2\nnu6_2 = \"never\"\nnu8 = 10\n",
        )
        .unwrap();
        assert_eq!(
            never.checked(),
            Err(ActivationHeightsError::EarlierUpgradeInactive {
                upgrade: NetworkUpgrade::Nu8,
                earlier: NetworkUpgrade::Nu6_2,
            })
        );

        // Every upgrade before `nu5` is absent.
        let absent: ActivationHeights = toml::from_str("nu5 = 7\n").unwrap();
        assert_eq!(
            absent.checked(),
            Err(ActivationHeightsError::EarlierUpgradeInactive {
                upgrade: NetworkUpgrade::Nu5,
                earlier: NetworkUpgrade::Overwinter,
            })
        );
    }

    /// A later upgrade cannot activate below an earlier upgrade.
    #[test]
    fn heights_below_an_earlier_upgrade_are_refused() {
        let heights: ActivationHeights = toml::from_str("overwinter = 5\nsapling = 4\n").unwrap();
        assert!(matches!(
            heights.checked(),
            Err(ActivationHeightsError::Order(
                ActivationOrderError::HeightBelowEarlierUpgrade { .. }
            ))
        ));
    }

    /// The constant network of the default heights is the network that the
    /// check builds from those heights.
    #[test]
    fn default_regtest_network_matches_its_stated_heights() {
        assert_eq!(DEFAULT_REGTEST.stated().checked(), Ok(DEFAULT_REGTEST));
    }

    #[test]
    fn activation_heights_round_trip_verbatim() {
        let original: ActivationHeights = toml::from_str("nu5 = 7\nnu6 = \"never\"\n").unwrap();
        assert_eq!(original.nu5, Some(HeightSetting::At(7)));
        assert_eq!(original.nu6, Some(HeightSetting::Never));

        let reserialized = toml::to_string(&original).unwrap();
        let restored: ActivationHeights = toml::from_str(&reserialized).unwrap();
        assert_eq!(restored.nu5, Some(HeightSetting::At(7)));
        assert_eq!(restored.nu6, Some(HeightSetting::Never));
        // An absent key stays absent — implicitly inactive is preserved, not
        // laundered into an explicit "never".
        assert_eq!(restored.nu6_3, None);
    }

    #[test]
    fn activation_heights_reject_words_other_than_never() {
        assert!(toml::from_str::<ActivationHeights>("nu5 = \"nevr\"\n").is_err());
    }

    /// Regression: a heights file written before NU6.3 support (integer
    /// values only, no `nu6_3` key) must keep parsing, with the identical
    /// consensus view it had under the old binary.
    #[test]
    fn legacy_integer_only_heights_file_still_parses() {
        // Verbatim shape of a pre-NU6.3 operator file.
        let legacy = "\
overwinter = 1
sapling = 1
blossom = 1
heartwood = 1
canopy = 1
nu5 = 2
nu6 = 2
nu6_1 = 2
nu6_2 = 2
";
        let heights: ActivationHeights = toml::from_str(legacy).unwrap();
        let net = Network::Regtest(heights.checked().unwrap());

        for (nu, expected) in [
            (NetworkUpgrade::Overwinter, 1),
            (NetworkUpgrade::Sapling, 1),
            (NetworkUpgrade::Blossom, 1),
            (NetworkUpgrade::Heartwood, 1),
            (NetworkUpgrade::Canopy, 1),
            (NetworkUpgrade::Nu5, 2),
            (NetworkUpgrade::Nu6, 2),
            (NetworkUpgrade::Nu6_1, 2),
            (NetworkUpgrade::Nu6_2, 2),
        ] {
            assert_eq!(
                net.activation_height(nu),
                Some(BlockHeight::from_u32(expected)),
                "{nu:?}"
            );
        }
        assert_eq!(net.activation_height(NetworkUpgrade::Nu6_3), None);
    }

    /// Regression: heights that use no `"never"` entries must serialize in
    /// the legacy integer-only format, so a wallet config that predates
    /// NU6.3 support re-persists byte-compatibly and remains readable by
    /// older binaries (whose `deny_unknown_fields` would reject new keys).
    #[test]
    fn integer_heights_serialize_in_legacy_format() {
        let heights: ActivationHeights = toml::from_str("nu5 = 2\nnu6 = 2\n").unwrap();
        let serialized = toml::to_string(&heights).unwrap();
        assert_eq!(serialized, "nu5 = 2\nnu6 = 2\n");
    }

    /// Regression: unknown keys are still rejected, as before the upgrade.
    #[test]
    fn unknown_upgrade_keys_still_rejected() {
        assert!(toml::from_str::<ActivationHeights>("nu9 = 1\n").is_err());
    }

    /// Regression: the built-in fallback heights still match the
    /// `zcash_local_net` wallet-funding zebrad fixture (pre-NU5 at 1,
    /// everything NU5+ at 2) for all upgrades that predate NU6.3 support,
    /// and the network still reports itself as regtest.
    #[test]
    fn default_regtest_fallback_heights_unchanged() {
        let net = Network::parse("regtest").unwrap();

        assert_eq!(net.network_type(), consensus::NetworkType::Regtest);
        for (nu, expected) in [
            (NetworkUpgrade::Overwinter, 1),
            (NetworkUpgrade::Sapling, 1),
            (NetworkUpgrade::Blossom, 1),
            (NetworkUpgrade::Heartwood, 1),
            (NetworkUpgrade::Canopy, 1),
            (NetworkUpgrade::Nu5, 2),
            (NetworkUpgrade::Nu6, 2),
            (NetworkUpgrade::Nu6_1, 2),
            (NetworkUpgrade::Nu6_2, 2),
        ] {
            assert_eq!(
                net.activation_height(nu),
                Some(BlockHeight::from_u32(expected)),
                "{nu:?}"
            );
        }
    }
}
