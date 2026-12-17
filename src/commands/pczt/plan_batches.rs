use std::path::PathBuf;

use anyhow::anyhow;
use clap::Args;
use pczt::{Pczt, roles::verifier::Verifier};

use super::qr_density::QrDensity;

// Options accepted for the `pczt plan-batches` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// PCZT files to plan into signing rounds, in order (e.g. topological build order, as
    /// written by `migration commit --external`)
    #[arg(long, required = true, num_args = 1..)]
    pczt: Vec<PathBuf>,

    /// Maximum total Orchard + Ironwood actions per round. Keystone's batch-signing firmware
    /// has its own real caps on PCZT count and total payload bytes too (see
    /// `ZCASH_BATCH_MAX_PCZTS`/`ZCASH_BATCH_MAX_TOTAL_BYTES` in the firmware build you're
    /// targeting) -- this only bounds the action count, so still watch for those separately.
    #[arg(long)]
    action_budget: usize,

    /// Include `--redact` in the printed `batch-sign` commands (needed for real Keystone
    /// hardware; see `pczt to-qr-batch --help`)
    #[arg(long)]
    redact: bool,

    /// Include `--camera <substring>` in the printed `batch-sign` commands, to skip the
    /// interactive camera picker every round (e.g. "iphone" for a Continuity Camera phone)
    #[arg(long)]
    camera: Option<String>,

    /// Include `--qr-density <TIER>` in the printed `batch-sign` commands. `batch-sign`'s own
    /// default (`low`, 100 bytes per QR code) is far more conservative than other
    /// Zcash/Keystone integrations -- Vizor uses 140 bytes, zodl-ios's production signing flow
    /// uses KeystoneSDK's own default of 400 (`high`) -- so the default here is slower than it
    /// needs to be. Not raised automatically since
    /// this tool renders the QR as terminal Unicode block characters (coarser than a native
    /// app's pixel-perfect image), so a value proven fine on a phone screen may still need
    /// checking here before trusting it on real hardware.
    #[arg(long, value_enum)]
    qr_density: Option<QrDensity>,

    /// Include `--interval <ms>` in the printed `batch-sign` commands. `to-qr-batch`'s own
    /// default (500) is slower than Vizor/zodl-ios (200).
    #[arg(long)]
    interval: Option<u64>,
}

impl Command {
    pub(crate) fn run(mut self) -> anyhow::Result<()> {
        if self.action_budget == 0 {
            return Err(anyhow!("--action-budget must be nonzero"));
        }

        // Files are named `<id>.pczt` in the topological (dependency) order `migration commit
        // --external` assigned; that order matters (a later layer/transfer depends on an earlier
        // one's outputs) and must be preserved into each round. A shell glob like `*.pczt` sorts
        // lexicographically (0, 1, 10, 11, ..., 2, 20, ...), not numerically, so trusting the
        // order args arrived in is a real footgun -- sort by the numeric stem instead. Falls back
        // to the given order untouched if any filename doesn't parse as `<number>.pczt`.
        let all_numeric = self.pczt.iter().all(|p| numeric_stem(p).is_some());
        if all_numeric {
            self.pczt.sort_by_key(|p| numeric_stem(p).unwrap());
        } else {
            eprintln!(
                "warning: not every --pczt file is named `<number>.pczt`; using the given order \
                 as-is. If these came from `migration commit --external`, double check they're \
                 in topological (dependency) order, not just alphabetical."
            );
        }

        // Mirrors zcash_pool_migration::engine::batch_unsigned_by_action_budget's greedy,
        // order-preserving packing exactly (a session never splits a file across rounds, and
        // always holds at least one file even if it alone exceeds the budget) -- that function
        // only takes the engine's own `UnsignedMigrationTx` (built fresh at commit time, with its
        // action count already known), so PCZTs already written to disk by an earlier `migration
        // commit --external` are regrouped here by parsing each file's own action count instead.
        let mut rounds: Vec<Vec<(&PathBuf, usize)>> = Vec::new();
        let mut current: Vec<(&PathBuf, usize)> = Vec::new();
        let mut current_actions = 0usize;

        for path in &self.pczt {
            let actions = count_actions(path)?;
            if !current.is_empty() && current_actions.saturating_add(actions) > self.action_budget {
                rounds.push(std::mem::take(&mut current));
                current_actions = 0;
            }
            current_actions = current_actions.saturating_add(actions);
            current.push((path, actions));
        }
        if !current.is_empty() {
            rounds.push(current);
        }

        let total_actions: usize = rounds.iter().flatten().map(|(_, a)| a).sum();
        println!(
            "{} PCZT(s), {total_actions} action(s) total, planned into {} round(s) of <= {} \
             actions each:\n",
            self.pczt.len(),
            rounds.len(),
            self.action_budget,
        );

        let redact_flag = if self.redact { " --redact" } else { "" };
        let camera_flag = match &self.camera {
            Some(camera) => format!(" --camera {camera}"),
            None => String::new(),
        };
        let qr_density_flag = match self.qr_density {
            Some(density) => format!(" --qr-density {density}"),
            None => String::new(),
        };
        let interval_flag = match self.interval {
            Some(ms) => format!(" --interval {ms}"),
            None => String::new(),
        };
        for (i, round) in rounds.iter().enumerate() {
            let round_actions: usize = round.iter().map(|(_, a)| a).sum();
            println!(
                "# round {i}: {} PCZT(s), {round_actions} action(s)",
                round.len()
            );
            let files = round
                .iter()
                .map(|(path, _)| path.display().to_string())
                .collect::<Vec<_>>()
                .join(" ");
            // One combined send-then-scan command per round: shows the outgoing QR with no
            // camera opened, then -- once you press Enter, once you're ready to flip the camera
            // around and point it at the device -- switches straight into scanning for the
            // signed response. See `pczt batch-sign --help`.
            println!(
                "pczt batch-sign{redact_flag}{camera_flag}{qr_density_flag}{interval_flag} --pczt {files}\n"
            );
        }

        Ok(())
    }
}

/// Extracts `N` from a `.../N.pczt` path, if the filename stem is purely numeric.
fn numeric_stem(path: &std::path::Path) -> Option<u64> {
    path.file_stem()?.to_str()?.parse().ok()
}

/// Parses a PCZT file and counts its total Orchard + Ironwood actions (the unit Keystone's
/// batch-signing firmware budgets memory by), the same technique `pczt inspect` uses.
fn count_actions(path: &std::path::Path) -> anyhow::Result<usize> {
    let bytes =
        std::fs::read(path).map_err(|e| anyhow!("Failed to read {}: {e}", path.display()))?;
    let pczt =
        Pczt::parse(&bytes).map_err(|e| anyhow!("Failed to parse {}: {:?}", path.display(), e))?;

    let mut orchard = 0usize;
    let mut ironwood = 0usize;
    Verifier::new(pczt)
        .map_err(|e| anyhow!("Invalid PCZT: {e:?}"))?
        .with_orchard(|bundle| {
            orchard = bundle.actions().len();
            Ok::<_, pczt::roles::verifier::OrchardError<()>>(())
        })
        .map_err(|e| anyhow!("{} failed Orchard verification: {e:?}", path.display()))?
        .with_ironwood(|bundle| {
            ironwood = bundle.actions().len();
            Ok::<_, pczt::roles::verifier::OrchardError<()>>(())
        })
        .map_err(|e| anyhow!("{} failed Ironwood verification: {e:?}", path.display()))?;

    Ok(orchard + ironwood)
}
