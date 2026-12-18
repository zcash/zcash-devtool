use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::anyhow;
use clap::Args;
use image::buffer::ConvertBuffer;
use minicbor::data::{Int, Type};
use nokhwa::{
    Camera, nokhwa_check, nokhwa_initialize,
    pixel_format::RgbFormat,
    utils::{
        CameraFormat, CameraInfo, FrameFormat, RequestedFormat, RequestedFormatType, Resolution,
    },
};
use pczt::Pczt;
use pczt::roles::signer::Signer;
use pczt::roles::signer::batch::{BatchSignRequest, BatchSignResponse};
use qrcode::{QrCode, render::unicode};
use rand::rand_core::Rng as _;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt, Stdout, stdin, stdout},
};

use zcash_protocol::consensus::{NetworkType, Parameters};

use super::qr_density::QrDensity;
use crate::{ShutdownListener, data::Network};

#[cfg(feature = "tui")]
use crate::tui::Tui;

#[cfg(feature = "tui")]
mod scan_tui;
#[cfg(feature = "tui")]
mod tui;

const ZCASH_PCZT: &str = "zcash-pczt";
const UR_ZCASH_PCZT: &str = "ur:zcash-pczt";

/// Matches `valargroup/keystone-sdk-rust`'s `ur_registry::zcash::zcash_sign_batch::ZCASH_SIGN_BATCH`
/// registry type (`"zcash-sign-batch"`, CBOR tag 49205) -- the UR type Keystone firmware's batch
/// PCZT signing (`check_zcash_batch_tx_cypherpunk`) already decodes.
const ZCASH_SIGN_BATCH: &str = "zcash-sign-batch";

/// Matches firmware's `ZCASH_BATCH_SIG_RESULT` registry type (`"zcash-batch-sig-result"`) --
/// the UR type produced by `check_zcash_batch_tx_cypherpunk`'s signing response, wrapping the
/// PCZT crate's `pczt::roles::signer::batch::BatchSignResponse` bytes plus the request id and
/// firmware version.
const UR_ZCASH_BATCH_SIG_RESULT: &str = "ur:zcash-batch-sig-result";

// Options accepted for the `pczt to-qr` command
#[cfg(feature = "pczt-qr")]
#[derive(Debug, Args)]
pub(crate) struct Send {
    /// The duration in milliseconds to wait between QR codes (default is 500)
    #[arg(long)]
    #[arg(default_value_t = 500)]
    interval: u64,

    /// How much of the PCZT each QR code carries. A denser code needs fewer frames, but it is
    /// larger and harder for a camera to read.
    #[arg(long, value_enum, default_value_t = QrDensity::Low)]
    qr_density: QrDensity,

    /// Show the QR code, its UR text, and the log in a full-screen terminal UI. Press `q` to
    /// quit.
    #[cfg(feature = "tui")]
    #[arg(long)]
    pub(crate) tui: bool,

    /// Path to a file from which to read the PCZT. If not provided, reads from stdin.
    input: Option<PathBuf>,
}

impl Send {
    pub(crate) async fn run(
        self,
        mut shutdown: ShutdownListener,
        #[cfg(feature = "tui")] tui: Tui,
    ) -> Result<(), anyhow::Error> {
        let mut buf = vec![];
        if let Some(input_path) = &self.input {
            File::open(input_path).await?.read_to_end(&mut buf).await?;
        } else {
            stdin().read_to_end(&mut buf).await?;
        }

        let pczt = Pczt::parse(&buf).map_err(|e| anyhow!("Failed to read PCZT: {:?}", e))?;

        let pczt_data = pczt
            .serialize()
            .map_err(|e| anyhow!("Failed to serialize PCZT: {:?}", e))?;
        let mut pczt_packet = vec![];
        minicbor::encode(&ZcashPczt { data: pczt_data }, &mut pczt_packet)
            .map_err(|e| anyhow!("Failed to encode PCZT packet: {:?}", e))?;

        #[cfg(feature = "tui")]
        let tui_handle = if self.tui {
            let mut app = tui::App::new(shutdown.tui_quit_signal());
            let handle = app.handle();
            tokio::spawn(async move {
                if let Err(e) = app.run(tui).await {
                    tracing::error!("Error while running TUI: {e}");
                }
            });
            Some(handle)
        } else {
            None
        };

        let mut encoder =
            ur::Encoder::new(&pczt_packet, self.qr_density.bytes_per_qr(), ZCASH_PCZT)
                .map_err(|e| anyhow!("Failed to build UR encoder: {e}"))?;

        let mut stdout = stdout();
        let mut interval = tokio::time::interval(Duration::from_millis(self.interval));
        loop {
            interval.tick().await;

            if shutdown.requested() {
                return Ok(());
            }

            let ur = encoder
                .next_part()
                .map_err(|e| anyhow!("Failed to encode PCZT part: {e}"))?;

            async fn render_cli(stdout: &mut Stdout, ur: String) -> anyhow::Result<()> {
                stdout.write_all(render_qr_frame(&ur)?.as_bytes()).await?;
                stdout.flush().await?;
                Ok(())
            }

            #[cfg(feature = "tui")]
            if let Some(handle) = tui_handle.as_ref() {
                if handle.set_ur(ur) {
                    // TUI exited.
                    return Ok(());
                }
            } else {
                render_cli(&mut stdout, ur).await?;
            }

            #[cfg(not(feature = "tui"))]
            render_cli(&mut stdout, ur).await?;
        }
    }
}

// Options accepted for the `pczt to-qr-batch` command
#[cfg(feature = "pczt-qr")]
#[derive(Debug, Args)]
pub(crate) struct SendBatch {
    /// Path to a PCZT file. Repeat, or pass multiple paths (e.g. a shell glob), to include
    /// multiple PCZTs in the batch.
    #[arg(long = "pczt", required = true, num_args = 1..)]
    pczts: Vec<PathBuf>,

    /// The duration in milliseconds to wait between QR codes (default is 500). Ignored with
    /// --out-file.
    #[arg(long)]
    #[arg(default_value_t = 500)]
    interval: u64,

    /// How much of the batch each QR code carries. A denser code needs fewer frames, but it is
    /// larger and harder for a camera to read. With --out-file no camera reads the codes, so
    /// `max` is safe there, and a large batch can otherwise need thousands of codes.
    #[arg(long, value_enum, default_value_t = QrDensity::Low)]
    qr_density: QrDensity,

    /// Instead of rendering an animated QR loop, write every sequential UR fragment to this
    /// file, one per line, then exit -- the format the Keystone simulator's file-based QR input
    /// (`ui_simulator/assets/qrcode_data.txt`) and `e2e/keystone_helper.py` expect.
    #[arg(long)]
    out_file: Option<PathBuf>,

    /// Redact the batch-signer fields (clears spend_auth_sig/output_ock/
    /// output_zip32_derivation/output_user_address from every Orchard and Ironwood action)
    /// before batching. Required for Keystone: a freshly-built PCZT's dummy padding actions
    /// already carry a self-signed spend_auth_sig (correct PCZT behavior -- the wallet is the
    /// only party that ever holds their throwaway keys), and Keystone firmware rejects any
    /// batch member with a pre-existing spend_auth_sig outright, real or dummy. Off by default
    /// since this is a destructive, Keystone-specific transform, not something every batch
    /// consumer wants -- pass it explicitly when Keystone is the target.
    #[arg(long)]
    redact: bool,
}

/// Clears every Orchard and Ironwood action's `spend_auth_sig`, output `ock`, output
/// `zip32_derivation`, and output `user_address` -- based on the batch-signer redaction
/// `vizor-wallet` applies (`redact_pczt_for_batch_signer`) before Keystone batch signing, minus
/// its `clear_spend_fvk` step (see below).
///
/// The `spend_auth_sig` clear is the one that matters for correctness: any freshly-built
/// PCZT's dummy padding actions already have this filled in (the wallet self-signs them at
/// construction time, since it's the only party that ever holds a dummy action's throwaway
/// key), and Keystone firmware rejects a batch member carrying ANY pre-existing
/// `spend_auth_sig`, dummy or real, before it ever reaches per-signature verification. The
/// other three clears are wire-savings/privacy trims Vizor applies alongside it that don't
/// affect input-ownership checks (they're all on the output half of each action).
///
/// Deliberately does NOT clear spend `fvk`, unlike Vizor's version. Vizor can skip sending it
/// because the device recovers the spending FVK itself from each spend's `zip32_derivation`;
/// `zcash_pool_migration`'s PCZTs never populate that field (confirmed directly:
/// every action's `zip32_derivation` is `None`, real and dummy alike, while `fvk` is always
/// `Some`), so clearing `fvk` here leaves the device with no way to attribute ANY input to
/// the account -- this was confirmed against real hardware output ("Invalid QR Code / None of
/// inputs belong to the provided account").
///
/// The caller keeps the original, unredacted PCZT (whose dummy `spend_auth_sig`s are still
/// intact) for the post-signing combine -- see `apply_batch_signatures_and_write`, which
/// applies the device's returned real-spend signatures onto the original files, not the
/// redacted copies sent over the wire.
fn redact_for_batch_signer(pczt: Pczt) -> Result<Pczt, pczt::ValidationError> {
    use pczt::roles::redactor::Redactor;

    fn redact_bundle(r: pczt::roles::redactor::orchard::OrchardRedactor<'_>) {
        let mut r = r;
        r.redact_actions(|mut action| {
            action.clear_spend_auth_sig();
            action.clear_output_ock();
            action.clear_output_zip32_derivation();
            action.clear_output_user_address();
        });
    }

    Ok(Redactor::new(pczt)?
        .redact_orchard_with(redact_bundle)
        .redact_ironwood_with(redact_bundle)
        .finish())
}

/// Applies [`redact_for_batch_signer`] to every PCZT when `redact` is set, otherwise passes
/// them through unchanged. Shared by `to-qr-batch` and `batch-sign`'s outgoing side.
///
/// # Errors
///
/// Returns the [`pczt::ValidationError`] of the first PCZT that is not valid.
fn maybe_redact_batch(pczts: Vec<Pczt>, redact: bool) -> Result<Vec<Pczt>, pczt::ValidationError> {
    if redact {
        pczts.into_iter().map(redact_for_batch_signer).collect()
    } else {
        Ok(pczts)
    }
}

/// Reads and parses every `--pczt` path given, in order. Shared by every command that takes a
/// batch of PCZT files.
fn read_pczts(paths: &[PathBuf]) -> anyhow::Result<Vec<Pczt>> {
    paths
        .iter()
        .map(|path| {
            let bytes = std::fs::read(path)
                .map_err(|e| anyhow!("Failed to read {}: {e}", path.display()))?;
            Pczt::parse(&bytes).map_err(|e| anyhow!("Failed to parse {}: {:?}", path.display(), e))
        })
        .collect()
}

/// Serializes a [`BatchSignRequest`] and wraps it in the `zcash-sign-batch` CBOR envelope
/// (with a fresh random request id, also returned so the caller can verify a later response
/// actually correlates to this request -- see [`decode_batch_sig_result`]), ready to hand to a
/// `ur::Encoder`. Shared by `to-qr-batch` and `batch-sign`'s outgoing side.
fn build_batch_request_packet(pczts: Vec<Pczt>) -> anyhow::Result<(Vec<u8>, [u8; 16])> {
    let data = BatchSignRequest::new(pczts)
        .serialize()
        .map_err(|e| anyhow!("Failed to serialize batch: {:?}", e))?;

    let mut request_id = [0u8; 16];
    UnwrapErr(SysRng).fill_bytes(&mut request_id);

    let mut batch_packet = vec![];
    minicbor::encode(
        &ZcashSignBatch {
            data,
            request_id: request_id.to_vec(),
        },
        &mut batch_packet,
    )
    .map_err(|e| anyhow!("Failed to encode batch packet: {:?}", e))?;
    Ok((batch_packet, request_id))
}

/// Renders one animated-QR-loop frame: the QR image (as unicode block art) followed by the raw
/// UR text, ready to print. Shared by `to-qr`, `to-qr-batch`, and `batch-sign`'s outgoing side.
///
/// On a terminal, the frame starts with the codes that clear the screen and move the cursor to
/// the top, so each frame replaces the one before and the code stays at one place. A camera
/// cannot follow a code that moves up the screen. When the output is not a terminal (a file or
/// a pipe), the frames follow each other, separated by blank lines.
fn render_qr_frame(ur: &str) -> anyhow::Result<String> {
    use std::io::IsTerminal as _;
    render_qr_frame_for(ur, std::io::stdout().is_terminal())
}

/// [`render_qr_frame`] with the kind of output given by the caller: `in_place` is true for a
/// terminal.
fn render_qr_frame_for(ur: &str, in_place: bool) -> anyhow::Result<String> {
    let code = render_qr(ur)?;
    Ok(if in_place {
        format!("{CLEAR_SCREEN_AND_HOME}{code}\n{ur}\n")
    } else {
        format!("{code}\n{ur}\n\n\n\n")
    })
}

/// The ANSI codes that clear the terminal and move the cursor to its top left corner.
const CLEAR_SCREEN_AND_HOME: &str = "\x1B[2J\x1B[H";

/// Draws `ur` as a QR code in half-block characters, light on dark, with a quiet zone. Each
/// module is one column wide and half a row tall.
fn render_qr(ur: &str) -> anyhow::Result<String> {
    let code = QrCode::new(ur.to_ascii_uppercase())
        .map_err(|e| anyhow!("Too much data for one QR code ({e}); lower --qr-density"))?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

impl SendBatch {
    pub(crate) async fn run(self, mut shutdown: ShutdownListener) -> Result<(), anyhow::Error> {
        let pczts = maybe_redact_batch(read_pczts(&self.pczts)?, self.redact)
            .map_err(|e| anyhow!("Invalid PCZT: {e:?}"))?;
        println!("Batching {} PCZT(s)", pczts.len());

        // `to-qr-batch` never scans for a response itself, so it has no use for the request id
        // beyond what's already embedded in the outgoing packet.
        let (batch_packet, _request_id) = build_batch_request_packet(pczts)?;
        let mut encoder = ur::Encoder::new(
            &batch_packet,
            self.qr_density.bytes_per_qr(),
            ZCASH_SIGN_BATCH,
        )
        .map_err(|e| anyhow!("Failed to build UR encoder: {e}"))?;

        if let Some(out_file) = &self.out_file {
            let fragment_count = encoder.fragment_count();
            let mut lines = Vec::with_capacity(fragment_count);
            for _ in 0..fragment_count {
                lines.push(
                    encoder
                        .next_part()
                        .map_err(|e| anyhow!("Failed to encode batch part: {e}"))?,
                );
            }
            std::fs::write(out_file, lines.join("\n") + "\n")
                .map_err(|e| anyhow!("Failed to write {}: {e}", out_file.display()))?;
            println!(
                "Wrote {fragment_count} UR fragment(s) to {}",
                out_file.display()
            );
            return Ok(());
        }

        let mut stdout = stdout();
        let mut interval = tokio::time::interval(Duration::from_millis(self.interval));
        loop {
            interval.tick().await;

            if shutdown.requested() {
                return Ok(());
            }

            let ur = encoder
                .next_part()
                .map_err(|e| anyhow!("Failed to encode batch part: {e}"))?;
            stdout.write_all(render_qr_frame(&ur)?.as_bytes()).await?;
            stdout.flush().await?;
        }
    }
}

// Options accepted for the `pczt from-qr` command
#[cfg(feature = "pczt-qr")]
#[derive(Debug, Args)]
pub(crate) struct Receive {
    /// The duration in milliseconds to wait between scanning for QR codes (default is 500)
    #[arg(long)]
    #[arg(default_value_t = 500)]
    interval: u64,

    /// Don't render a live terminal preview of the camera feed. The preview redraws the
    /// screen every tick using ANSI truecolor blocks, which some terminals/loggers don't
    /// handle well -- pass this to fall back to plain scanning-status lines instead.
    #[arg(long)]
    no_preview: bool,

    /// Show the camera feed, scan progress, and log in a full-screen terminal UI with fixed
    /// panes. Press `q` to quit.
    #[cfg(feature = "tui")]
    #[arg(long, conflicts_with = "no_preview")]
    pub(crate) tui: bool,

    /// Select the camera whose name contains this text (case-insensitive), e.g. "iphone" to
    /// always use a Continuity Camera phone instead of the built-in webcam. Skips the
    /// interactive picker and errors out if no camera name matches.
    #[arg(long)]
    camera: Option<String>,

    /// Path to a file to which to write the PCZT. If not provided, writes to stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

impl Receive {
    pub(crate) async fn run(
        self,
        mut shutdown: ShutdownListener,
        #[cfg(feature = "tui")] tui: Tui,
    ) -> Result<(), anyhow::Error> {
        let mut camera = open_scan_camera(self.camera.as_deref()).await?;

        eprintln!("Starting detection loop");
        let outcome = scan_with_display(
            &mut camera,
            UR_ZCASH_PCZT,
            self.interval,
            self.no_preview,
            #[cfg(feature = "tui")]
            self.tui.then_some(tui),
            &mut shutdown,
        )
        .await?;
        camera.stop_stream()?;

        let pczt_packet = match outcome {
            ScanOutcome::Complete(bytes) => bytes,
            ScanOutcome::ShutdownRequested => return Ok(()),
        };

        let pczt = Pczt::parse(
            &minicbor::decode::<'_, ZcashPczt>(&pczt_packet)
                .map_err(|e| anyhow!("Failed to decode PCZT packet: {:?}", e))?
                .data,
        )
        .map_err(|e| anyhow!("Failed to read PCZT from QR codes: {:?}", e))?;

        let pczt_bytes = pczt
            .serialize()
            .map_err(|e| anyhow!("Failed to serialize PCZT: {:?}", e))?;
        if let Some(output_path) = &self.output {
            let mut file = File::create(output_path).await?;
            file.write_all(&pczt_bytes).await?;
            file.flush().await?;
        } else {
            let mut stdout = stdout();
            stdout.write_all(&pczt_bytes).await?;
            stdout.flush().await?;
        }

        Ok(())
    }
}

// Options accepted for the `pczt from-qr-batch` command
#[cfg(feature = "pczt-qr")]
#[derive(Debug, Args)]
pub(crate) struct ReceiveBatch {
    /// Path to an unsigned PCZT file that was included in the scanned batch, in the SAME
    /// order they were passed to `to-qr-batch`. Each file is overwritten in place with its
    /// signed PCZT once the batch result is decoded, unless --out-suffix is given.
    #[arg(long = "pczt", required = true, num_args = 1..)]
    pczts: Vec<PathBuf>,

    /// The network of the PCZTs: "main", "test" or "regtest" (requires the `regtest_support`
    /// feature). The Signer refuses a PCZT whose coin type or recipient addresses are not of
    /// this network.
    #[arg(short, long)]
    #[arg(value_parser = Network::parse)]
    network: Network,

    /// Instead of overwriting each --pczt file in place, write the signed PCZT alongside it
    /// with this suffix appended to the filename (e.g. ".signed" writes "0.pczt.signed").
    #[arg(long)]
    out_suffix: Option<String>,

    /// The duration in milliseconds to wait between scanning for QR codes (default is 500)
    #[arg(long)]
    #[arg(default_value_t = 500)]
    interval: u64,

    /// Don't render a live terminal preview of the camera feed. The preview redraws the
    /// screen every tick using ANSI truecolor blocks, which some terminals/loggers don't
    /// handle well -- pass this to fall back to plain scanning-status lines instead.
    #[arg(long)]
    no_preview: bool,

    /// Show the camera feed, scan progress, and log in a full-screen terminal UI with fixed
    /// panes. Press `q` to quit.
    #[cfg(feature = "tui")]
    #[arg(long, conflicts_with = "no_preview")]
    pub(crate) tui: bool,

    /// Select the camera whose name contains this text (case-insensitive), e.g. "iphone" to
    /// always use a Continuity Camera phone instead of the built-in webcam. Skips the
    /// interactive picker and errors out if no camera name matches.
    #[arg(long)]
    camera: Option<String>,
}

impl ReceiveBatch {
    pub(crate) async fn run(
        self,
        mut shutdown: ShutdownListener,
        #[cfg(feature = "tui")] tui: Tui,
    ) -> Result<(), anyhow::Error> {
        let pczts = read_pczts(&self.pczts)?;
        let mut camera = open_scan_camera(self.camera.as_deref()).await?;

        eprintln!("Starting detection loop");
        let outcome = scan_with_display(
            &mut camera,
            UR_ZCASH_BATCH_SIG_RESULT,
            self.interval,
            self.no_preview,
            #[cfg(feature = "tui")]
            self.tui.then_some(tui),
            &mut shutdown,
        )
        .await?;
        camera.stop_stream()?;

        let result_packet = match outcome {
            ScanOutcome::Complete(bytes) => bytes,
            ScanOutcome::ShutdownRequested => return Ok(()),
        };

        // No expected request id to check against -- `from-qr-batch` is a standalone command
        // that never saw the original `to-qr-batch` invocation's request id.
        let response = decode_batch_sig_result(&result_packet, None)?;
        apply_batch_signatures_and_write(
            &self.pczts,
            pczts,
            &response,
            self.network.network_type(),
            self.out_suffix.as_deref(),
        )
    }
}

// Options accepted for the `pczt batch-sign` command
#[cfg(feature = "pczt-qr")]
#[derive(Debug, Args)]
pub(crate) struct BatchSign {
    /// Path to an unsigned PCZT file to include in the batch. Repeat, or pass multiple paths
    /// (e.g. a shell glob), to include multiple PCZTs. Each file is overwritten with its signed
    /// PCZT once the device's response is decoded, unless --out-suffix is given.
    #[arg(long = "pczt", required = true, num_args = 1..)]
    pczts: Vec<PathBuf>,

    /// The network of the PCZTs: "main", "test" or "regtest" (requires the `regtest_support`
    /// feature). The Signer refuses a PCZT whose coin type or recipient addresses are not of
    /// this network.
    #[arg(short, long)]
    #[arg(value_parser = Network::parse)]
    network: Network,

    /// Instead of overwriting each --pczt file in place, write the signed PCZT alongside it
    /// with this suffix appended to the filename (e.g. ".signed" writes "0.pczt.signed").
    #[arg(long)]
    out_suffix: Option<String>,

    /// The duration in milliseconds between animated-QR frames and camera scans (default 500)
    #[arg(long)]
    #[arg(default_value_t = 500)]
    interval: u64,

    /// How much of the outgoing batch each QR code carries. A denser code needs fewer frames,
    /// but it is larger and harder for a camera to read.
    #[arg(long, value_enum, default_value_t = QrDensity::Low)]
    qr_density: QrDensity,

    /// Redact the outgoing batch before sending. See `to-qr-batch --redact`.
    #[arg(long)]
    redact: bool,

    /// Don't render a live terminal preview of the camera feed once scanning starts.
    #[arg(long)]
    no_preview: bool,

    /// Show the camera feed, scan progress, and log in a full-screen terminal UI with fixed
    /// panes once scanning starts. The outgoing QR still shows as plain output before that.
    /// Press `q` to quit the scan.
    #[cfg(feature = "tui")]
    #[arg(long, conflicts_with = "no_preview")]
    pub(crate) tui: bool,

    /// Select the camera whose name contains this text (case-insensitive), e.g. "iphone".
    /// Skips the interactive picker and errors out if no camera name matches.
    #[arg(long)]
    camera: Option<String>,
}

impl BatchSign {
    /// Shows the outgoing batch QR loop first, with no camera opened at all, then -- once you
    /// press Enter -- opens the camera and switches straight into scanning for the signed
    /// response. One command for the whole round trip instead of `to-qr-batch` stopped by hand
    /// and `from-qr-batch` started separately, but without opening the camera before you're
    /// actually ready to point it at the device.
    ///
    /// There's no way to auto-detect "the device is done scanning the outgoing QR" without the
    /// camera already open and pointed at the device -- and during that phase the physical
    /// setup is the other way around anyway (the *device's* camera is pointed at *this* screen,
    /// not the other way round), so opening ours from the start doesn't reflect reality and
    /// needlessly holds the camera the whole time you're still just showing the outgoing loop.
    /// Enter is the deliberate handoff instead of a guess.
    pub(crate) async fn run(
        self,
        mut shutdown: ShutdownListener,
        #[cfg(feature = "tui")] tui: Tui,
    ) -> Result<(), anyhow::Error> {
        let original_pczts = read_pczts(&self.pczts)?;
        let outgoing_pczts = maybe_redact_batch(original_pczts.clone(), self.redact)
            .map_err(|e| anyhow!("Invalid PCZT: {e:?}"))?;
        println!("Sending batch of {} PCZT(s)", outgoing_pczts.len());

        let (batch_packet, request_id) = build_batch_request_packet(outgoing_pczts)?;
        let mut send_encoder = ur::Encoder::new(
            &batch_packet,
            self.qr_density.bytes_per_qr(),
            ZCASH_SIGN_BATCH,
        )
        .map_err(|e| anyhow!("Failed to build UR encoder: {e}"))?;

        eprintln!(
            "Showing the outgoing batch QR -- scan it on the device, then review and sign as \
             usual. When you're ready to point the camera at the device to catch its signed \
             response, press Enter here."
        );

        let (ready_tx, mut ready_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut line = String::new();
            let mut reader = tokio::io::BufReader::new(stdin());
            let _ = tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line).await;
            let _ = ready_tx.send(());
        });

        let mut send_interval = tokio::time::interval(Duration::from_millis(self.interval));
        loop {
            tokio::select! {
                _ = send_interval.tick() => {
                    if shutdown.requested() {
                        return Ok(());
                    }
                    let ur = send_encoder
                        .next_part()
                        .map_err(|e| anyhow!("Failed to encode batch part: {e}"))?;
                    print!("{}", render_qr_frame(&ur)?);
                }
                _ = &mut ready_rx => {
                    break;
                }
            }
        }

        let mut camera = open_scan_camera(self.camera.as_deref()).await?;

        eprintln!("Starting detection loop");
        let outcome = scan_with_display(
            &mut camera,
            UR_ZCASH_BATCH_SIG_RESULT,
            self.interval,
            self.no_preview,
            #[cfg(feature = "tui")]
            self.tui.then_some(tui),
            &mut shutdown,
        )
        .await?;
        camera.stop_stream()?;

        let result_packet = match outcome {
            ScanOutcome::Complete(bytes) => bytes,
            ScanOutcome::ShutdownRequested => return Ok(()),
        };

        // Same process sent and is now scanning, so it always has the request id to check the
        // response actually correlates to this batch, not a stale/unrelated one.
        let response = decode_batch_sig_result(&result_packet, Some(&request_id))?;
        apply_batch_signatures_and_write(
            &self.pczts,
            original_pczts,
            &response,
            self.network.network_type(),
            self.out_suffix.as_deref(),
        )
    }
}

/// Decodes a `zcash-batch-sig-result` message into its [`BatchSignResponse`], printing the
/// signing device's firmware version and the response's request id along the way. Shared by
/// `from-qr-batch` and `batch-sign`'s scan phase.
///
/// With `expected_request_id`, verifies the response's id matches the request this batch was
/// actually sent with -- the `pczt` crate's own doc comment on `BatchSignRequest`/
/// `BatchSignResponse` is explicit that "request and response correlation is the responsibility
/// of the application transport," i.e. this tool, not the crate. `batch-sign` sends and scans in
/// the same run, so it always has the id to check. `from-qr-batch` is a standalone command that
/// never saw the original request (that id only ever existed in the sender's process and the
/// QR code itself, not persisted anywhere a separate `from-qr-batch` invocation could read it),
/// so it passes `None` and skips the check -- there's nothing to compare against.
fn decode_batch_sig_result(
    result_packet: &[u8],
    expected_request_id: Option<&[u8]>,
) -> anyhow::Result<BatchSignResponse> {
    let result = minicbor::decode::<'_, ZcashBatchSigResult>(result_packet)
        .map_err(|e| anyhow!("Failed to decode batch sig result packet: {:?}", e))?;

    println!(
        "Batch signing result from firmware {}.{}.{}, request id {}",
        result.firmware_version[0],
        result.firmware_version[1],
        result.firmware_version[2],
        hex::encode(&result.request_id),
    );

    if let Some(expected) = expected_request_id
        && result.request_id != expected
    {
        return Err(anyhow!(
            "Response request id {} does not match the request id {} this batch was sent \
                 with -- this response may belong to a different, unrelated batch request",
            hex::encode(&result.request_id),
            hex::encode(expected),
        ));
    }

    BatchSignResponse::parse(&result.data)
        .map_err(|e| anyhow!("Failed to parse batch sign response: {:?}", e))
}

/// Applies a [`BatchSignResponse`]'s signatures onto the original (unredacted) PCZTs, in the
/// same order as `paths`, and writes each result out -- overwriting in place, or alongside with
/// `out_suffix` appended to the filename. Shared by `from-qr-batch` and `batch-sign`.
///
/// Each signature is applied via [`Signer::apply_orchard_spend_auth_signature`], which --
/// despite its name -- dispatches on the signature's value pool, routing Ironwood signatures
/// to the Ironwood bundle: a future batch carrying real Ironwood spends is already handled
/// here. Every batch this tool produces today only exercises the Orchard arm (a migration
/// batch's real spends are all Orchard, and its Ironwood actions' dummy `spend_auth_sig`s are
/// still intact on the original files -- redaction only ever touched the copies sent over the
/// wire). The crate verifies each signature against its action's randomized verification key
/// (`rk`) before storing it, so a wrong or hostile response errors out with nothing written --
/// which is what makes `from-qr-batch`'s documented opt-out of request-id correlation safe.
fn apply_batch_signatures_and_write(
    paths: &[PathBuf],
    pczts: Vec<Pczt>,
    response: &BatchSignResponse,
    network: NetworkType,
    out_suffix: Option<&str>,
) -> anyhow::Result<()> {
    if response.signatures().len() != pczts.len() {
        return Err(anyhow!(
            "Batch sign response has {} PCZT(s) worth of signatures, but {} --pczt file(s) \
             were given -- pass the SAME files, in the SAME order, given when sending the batch",
            response.signatures().len(),
            pczts.len()
        ));
    }

    for ((path, pczt), signatures) in paths.iter().zip(pczts).zip(response.signatures().iter()) {
        let mut signer = Signer::new(pczt, network)
            .map_err(|e| anyhow!("Failed to load {}: {:?}", path.display(), e))?;
        for signature in signatures {
            signer
                .apply_orchard_spend_auth_signature(signature)
                .map_err(|e| anyhow!("Failed to apply signature to {}: {:?}", path.display(), e))?;
        }
        let signed = signer.finish();
        let signed_bytes = signed
            .serialize()
            .map_err(|e| anyhow!("Failed to serialize signed {}: {:?}", path.display(), e))?;

        let out_path = match out_suffix {
            Some(suffix) => PathBuf::from(format!("{}{suffix}", path.display())),
            None => path.clone(),
        };
        // Stage-and-rename rather than writing in place: without a suffix, `out_path` IS the
        // unsigned original, and a crash mid-write would destroy both it and the signed result
        // -- the only output of a signing session that cost a physical device round trip.
        let staged_path = PathBuf::from(format!("{}.tmp", out_path.display()));
        std::fs::write(&staged_path, &signed_bytes)
            .map_err(|e| anyhow!("Failed to write {}: {e}", staged_path.display()))?;
        replace_file(&staged_path, &out_path)
            .map_err(|e| anyhow!("Failed to move signed PCZT to {}: {e}", out_path.display()))?;
        println!("  wrote signed PCZT to {}", out_path.display());
    }

    Ok(())
}

/// Moves `staged` over `dest`, replacing `dest` if it exists. `staged` must be on the same
/// filesystem as `dest` (the callers stage as `<dest>.tmp`, so it always is).
///
/// A plain `std::fs::rename` replaces an existing destination on every supported platform
/// (on Windows, Rust maps it to a replace-if-exists move rather than C `rename` semantics),
/// but on Windows that replacement can still fail where Unix would succeed: the destination
/// being momentarily held open by antivirus/indexing, or carrying the read-only attribute.
/// If the rename fails while `dest` exists, clear `dest` and retry once. The fallback gives
/// up crash-atomicity, but `staged` survives any failure, so the signed PCZT is never lost.
fn replace_file(staged: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::rename(staged, dest) {
        Ok(()) => Ok(()),
        Err(_) if dest.exists() => {
            if let Ok(metadata) = dest.metadata() {
                let mut permissions = metadata.permissions();
                if permissions.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    permissions.set_readonly(false);
                    let _ = std::fs::set_permissions(dest, permissions);
                }
            }
            std::fs::remove_file(dest)?;
            std::fs::rename(staged, dest)
        }
        Err(e) => Err(e),
    }
}

const DATA: u8 = 1;

struct ZcashPczt {
    data: Vec<u8>,
}

impl<C> minicbor::Encode<C> for ZcashPczt {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut minicbor::Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.map(1)?;

        e.int(Int::from(DATA))?.bytes(&self.data)?;

        Ok(())
    }
}

impl<'b, C> minicbor::Decode<'b, C> for ZcashPczt {
    fn decode(
        d: &mut minicbor::Decoder<'b>,
        _ctx: &mut C,
    ) -> Result<Self, minicbor::decode::Error> {
        let mut result = ZcashPczt { data: vec![] };
        cbor_map(d, &mut result, |key, obj, d| {
            let key =
                u8::try_from(key).map_err(|e| minicbor::decode::Error::message(e.to_string()))?;
            if key == DATA {
                obj.data = d.bytes()?.to_vec();
            }
            Ok(())
        })?;
        Ok(result)
    }
}

const BATCH_REQUEST_ID: u8 = 2;

/// Mirrors `ur_registry::zcash::zcash_sign_batch::ZcashSignBatch`'s CBOR shape exactly (map keys
/// `1` = data, `2` = request id) rather than depending on the `ur-registry` crate, matching this
/// file's existing `ZcashPczt`/`keystone.rs`'s `ZcashAccounts` pattern of small local structs for
/// each UR type devtool produces.
struct ZcashSignBatch {
    /// The serialized `pczt::roles::signer::batch::BatchSignRequest` -- an opaque, versioned
    /// payload the PCZT crate owns; this wrapper only adds the UR envelope and request id.
    data: Vec<u8>,
    request_id: Vec<u8>,
}

impl<C> minicbor::Encode<C> for ZcashSignBatch {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut minicbor::Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.map(2)?;
        e.int(Int::from(DATA))?.bytes(&self.data)?;
        e.int(Int::from(BATCH_REQUEST_ID))?
            .bytes(&self.request_id)?;
        Ok(())
    }
}

const FIRMWARE_VERSION: u8 = 3;

/// Mirrors `ur_registry::zcash::zcash_batch_sig_result::ZcashBatchSigResult`'s CBOR shape
/// exactly (map keys `1` = data, `2` = request id, `3` = 3-byte firmware version) -- the
/// response counterpart to [`ZcashSignBatch`], decode-only since devtool only ever receives
/// this UR type, never produces it.
struct ZcashBatchSigResult {
    /// The serialized `pczt::roles::signer::batch::BatchSignResponse`.
    data: Vec<u8>,
    request_id: Vec<u8>,
    firmware_version: [u8; 3],
}

impl<'b, C> minicbor::Decode<'b, C> for ZcashBatchSigResult {
    fn decode(
        d: &mut minicbor::Decoder<'b>,
        _ctx: &mut C,
    ) -> Result<Self, minicbor::decode::Error> {
        let mut result = ZcashBatchSigResult {
            data: vec![],
            request_id: vec![],
            firmware_version: [0; 3],
        };
        cbor_map(d, &mut result, |key, obj, d| {
            let key =
                u8::try_from(key).map_err(|e| minicbor::decode::Error::message(e.to_string()))?;
            if key == DATA {
                obj.data = d.bytes()?.to_vec();
            } else if key == BATCH_REQUEST_ID {
                obj.request_id = d.bytes()?.to_vec();
            } else if key == FIRMWARE_VERSION {
                let bytes = d.bytes()?;
                obj.firmware_version = bytes.try_into().map_err(|_| {
                    minicbor::decode::Error::message(format!(
                        "expected a 3-byte firmware version, got {} bytes",
                        bytes.len()
                    ))
                })?;
            }
            Ok(())
        })?;
        Ok(result)
    }
}

fn cbor_map<'b, F, T>(
    d: &mut minicbor::Decoder<'b>,
    obj: &mut T,
    mut cb: F,
) -> Result<(), minicbor::decode::Error>
where
    F: FnMut(Int, &mut T, &mut minicbor::Decoder<'b>) -> Result<(), minicbor::decode::Error>,
{
    let entries = d.map()?;
    let mut index = 0;
    loop {
        let key = d.int()?;
        (cb)(key, obj, d)?;
        index += 1;
        if let Some(len) = entries
            && len == index
        {
            break;
        }
        if let Type::Break = d.datatype()? {
            d.skip()?;
            break;
        }
    }
    Ok(())
}

/// Requesting `FrameFormat::MJPEG` explicitly (to decode via `image::load_from_memory`'s JPEG
/// decoder instead of hand-rolling raw pixel conversion) was tried and abandoned: nokhwa's
/// `Closest`/`Exact` matchers on this macOS backend refuse to fulfill an MJPEG request at all
/// (`Cannot fulfill request`, tried both an oversized 10000x10000 target and a realistic
/// 1920x1080 one), and `compatible_camera_formats()` returns empty before the stream opens, so
/// there's no reliable way to discover what the negotiator would actually accept. Left on
/// `AbsoluteHighestResolution` and fixed the real bug at the source instead -- see
/// `convert_buffer_to_image`'s YUYV byte-order comment.
fn scan_camera_format() -> RequestedFormat<'static> {
    RequestedFormat::new::<RgbFormat>(RequestedFormatType::AbsoluteHighestResolution)
}

/// Picks which camera to scan from. With `name_filter`, matches case-insensitively against
/// each camera's `human_name()` (e.g. "iphone" to always pick up a Continuity Camera phone
/// instead of the built-in webcam) and errors out if nothing matches, skipping the interactive
/// picker entirely -- useful since re-selecting a numbered camera by hand every run is exactly
/// the kind of friction that makes people reach for a phone as the steadier/better-positioned
/// camera in the first place. Without a filter, falls back to the previous behavior: the sole
/// camera if there's only one, otherwise an interactive numbered prompt.
/// Returns the cameras that a scan can choose from.
///
/// Linux lists every `/dev/video*` node, in no fixed order. One camera usually has several
/// nodes with the same name, and only the node with the lowest number captures pictures:
/// the others carry metadata. With `one_node_for_each_name`, the result holds the node with
/// the lowest number of each name, in increasing order of that number. Without it, the
/// result holds every camera in the given order.
fn capture_candidates(cameras: &[CameraInfo], one_node_for_each_name: bool) -> Vec<&CameraInfo> {
    let mut candidates: Vec<&CameraInfo> = cameras.iter().collect();
    if one_node_for_each_name {
        candidates.sort_by_key(|camera| camera.index().as_index().unwrap_or(u32::MAX));
        let mut names: Vec<String> = Vec::new();
        candidates.retain(|camera| {
            let name = camera.human_name();
            let first = !names.contains(&name);
            if first {
                names.push(name);
            }
            first
        });
    }
    candidates
}

async fn select_camera<'a>(
    cameras: &'a [CameraInfo],
    name_filter: Option<&str>,
) -> anyhow::Result<&'a CameraInfo> {
    let candidates = capture_candidates(cameras, cfg!(target_os = "linux"));
    if let Some(filter) = name_filter {
        let filter = filter.to_ascii_lowercase();
        return candidates
            .iter()
            .copied()
            .find(|camera| camera.human_name().to_ascii_lowercase().contains(&filter))
            .ok_or_else(|| {
                anyhow!(
                    "No camera name contains '{filter}'. Available cameras: {}",
                    candidates
                        .iter()
                        .map(|c| c.human_name())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            });
    }

    if candidates.len() > 1 {
        eprintln!("Available cameras:");
        for (i, camera) in candidates.iter().enumerate() {
            eprintln!("{}: {} ({})", i, camera.human_name(), camera.description());
        }
        eprint!("Select a camera: ");
        // `read_u8` reads a single raw byte, not a parsed number -- any non-ASCII-digit byte
        // (including a bare Enter, which sends '\n' = 10) must be rejected before subtracting
        // b'0', since the subtraction would otherwise underflow (panics in debug, wraps to a
        // huge bogus index in release).
        let byte = stdin().read_u8().await?;
        let index = (byte as char)
            .to_digit(10)
            .ok_or_else(|| anyhow!("Invalid camera selection: expected a single digit"))?;
        candidates
            .get(index as usize)
            .copied()
            .ok_or(anyhow!("Invalid camera"))
    } else {
        candidates.first().copied().ok_or(anyhow!("No camera"))
    }
}

/// Finds, opens, and starts streaming a camera in one call: permissions check, device query and
/// selection (see [`select_camera`]), and stream startup. Shared by every command that scans a
/// QR via the camera.
async fn open_scan_camera(name_filter: Option<&str>) -> anyhow::Result<Camera> {
    nokhwa_initialize(|_| ());
    if !nokhwa_check() {
        return Err(anyhow!("Failed to obtain macOS camera permissions"));
    }

    let cameras = nokhwa::query(nokhwa::utils::ApiBackend::Auto)?;
    let camera = select_camera(&cameras, name_filter).await?;

    eprintln!("Creating camera");
    let mut camera = Camera::new(camera.index().clone(), scan_camera_format())?;

    eprintln!("Opening camera stream");
    camera
        .open_stream()
        .map_err(|e| anyhow!("Could not open camera stream: {e}"))?;

    Ok(camera)
}

/// Scans QR codes with a camera until one UR of the type `ur_type` is complete.
///
/// Inputs: `ur_type` is the start of each part of the UR, for example `ur:zcash-pczt`.
/// `camera`, `interval_ms` and `no_preview` have the meaning of the options of
/// `pczt from-qr`.
///
/// Outputs: the CBOR bytes of the UR, or `None` if a shutdown was requested first.
pub(crate) async fn scan_ur(
    ur_type: &str,
    camera: Option<&str>,
    interval_ms: u64,
    no_preview: bool,
    shutdown: &mut ShutdownListener,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut camera = open_scan_camera(camera).await?;
    eprintln!("Starting detection loop");
    let outcome = scan_with_display(
        &mut camera,
        ur_type,
        interval_ms,
        no_preview,
        #[cfg(feature = "tui")]
        None,
        shutdown,
    )
    .await?;
    camera.stop_stream()?;
    Ok(match outcome {
        ScanOutcome::Complete(bytes) => Some(bytes),
        ScanOutcome::ShutdownRequested => None,
    })
}

/// What [`scan_for_ur`] found once its loop ends: either the fully-reconstructed message, or
/// notice that shutdown was requested mid-scan (the camera is left open; callers should stop it
/// themselves before returning, same as they already do on every other early-return path).
enum ScanOutcome {
    Complete(Vec<u8>),
    ShutdownRequested,
}

/// How [`scan_for_ur`] shows scan progress each tick.
enum ScanDisplay {
    /// Redraws the camera feed and status lines in place on stderr.
    Preview,
    /// Prints only error lines.
    Plain,
    /// Sends each frame and the progress state to a full-screen terminal UI.
    #[cfg(feature = "tui")]
    Tui(scan_tui::AppHandle),
}

impl ScanDisplay {
    fn from_no_preview(no_preview: bool) -> Self {
        if no_preview {
            ScanDisplay::Plain
        } else {
            ScanDisplay::Preview
        }
    }
}

/// Runs [`scan_for_ur`] with the full-screen scan TUI when `tui` is given, or else with the
/// preview that `no_preview` selects. Restores the terminal before it returns, so the caller
/// can write any error or output.
async fn scan_with_display(
    camera: &mut Camera,
    expected_ur_type: &str,
    interval_ms: u64,
    no_preview: bool,
    #[cfg(feature = "tui")] tui: Option<Tui>,
    shutdown: &mut ShutdownListener,
) -> anyhow::Result<ScanOutcome> {
    #[cfg(feature = "tui")]
    if let Some(tui) = tui {
        let mut app = scan_tui::App::new(shutdown.tui_quit_signal());
        let display = ScanDisplay::Tui(app.handle());
        let finish_handle = app.handle();
        let task = tokio::spawn(async move {
            if let Err(e) = app.run(tui).await {
                tracing::error!("Error while running TUI: {e}");
            }
        });

        let outcome = scan_for_ur(camera, expected_ur_type, interval_ms, &display, shutdown).await;
        finish_handle.finish();
        task.await?;
        return outcome;
    }

    scan_for_ur(
        camera,
        expected_ur_type,
        interval_ms,
        &ScanDisplay::from_no_preview(no_preview),
        shutdown,
    )
    .await
}

/// Reads camera frames on a fixed interval, looking for a multi-part UR whose text starts with
/// `expected_ur_type`, until the full message is reconstructed. Shows progress through
/// `display` each tick. Shared by `from-qr`, `from-qr-batch`, and `batch-sign`'s scan phase --
/// the only thing that differs between them is which UR type they're waiting for and what they
/// do with the bytes once complete.
async fn scan_for_ur(
    camera: &mut Camera,
    expected_ur_type: &str,
    interval_ms: u64,
    display: &ScanDisplay,
    shutdown: &mut ShutdownListener,
) -> anyhow::Result<ScanOutcome> {
    let mut decoder = ur::Decoder::default();
    let mut progress = ScanProgress {
        camera: describe_camera_format(camera.camera_format()),
        ..Default::default()
    };
    if matches!(display, ScanDisplay::Plain) {
        eprintln!("{}", progress.camera);
    }
    let mut saved_frames = SavedFrames::from_env();
    let mut interval = tokio::time::interval(Duration::from_millis(interval_ms));

    while !decoder.complete() {
        interval.tick().await;

        if shutdown.requested() {
            return Ok(ScanOutcome::ShutdownRequested);
        }

        let frame = camera.frame()?;
        let decoded = convert_buffer_to_image(frame)?;
        if let Some(saved) = &mut saved_frames
            && let Err(error) = saved.save(&decoded)
        {
            progress.last_status = format!("Could not save a camera frame: {error}");
        }
        let detected_result = detect_qr(&decoded);
        let detected = matches!(detected_result, Ok((true, _)));

        match &detected_result {
            Ok((_, Some(content))) if content.starts_with(expected_ur_type) => {
                progress.record(content);
                match decoder.receive(content) {
                    Ok(()) => progress.update_fragments(&decoder),
                    // A frame of the right UR type can still be rejected by the decoder -- a
                    // stale QR from a previous run, the device looping back to an earlier
                    // message, or a corrupted read that kept the type prefix intact. That's a
                    // property of the one frame, not the scan: record it and keep scanning (same
                    // as grid-decode errors below) rather than aborting a possibly
                    // hundreds-of-parts session.
                    Err(e) => {
                        progress.last_status = format!("Rejected QR part: {e:?}");
                        if matches!(display, ScanDisplay::Plain) {
                            eprintln!("Rejected QR part: {e:?}");
                        }
                    }
                }
            }
            Ok((_, Some(content))) => {
                progress.last_status = format!("Unexpected UR type: {content}");
            }
            Ok((_, None)) => {}
            Err(e) => {
                progress.last_status = format!("Error while detecting grids: {e}");
            }
        }

        match display {
            ScanDisplay::Preview => render_preview(&decoded, detected, &progress),
            ScanDisplay::Plain => {
                if let Err(e) = &detected_result {
                    eprintln!("{e}");
                }
            }
            #[cfg(feature = "tui")]
            ScanDisplay::Tui(handle) => handle.update(decoded, detected, progress.clone()),
        }
    }

    Ok(ScanOutcome::Complete(
        decoder
            .message()
            .map_err(|e| anyhow!("Failed to extract full message from QR codes: {:?}", e))?
            .expect("complete"),
    ))
}

/// Tries to find and decode a single QR code in a captured camera frame. `Ok((true, Some(_)))`
/// means a code was found and decoded; `Ok((false, None))` means no code was found this frame
/// (normal -- most ticks won't have one, e.g. while a device is still on a review screen);
/// `Err` means a code was found but failed to decode (a corrupted/partial read). Shared by
/// `from-qr`, `from-qr-batch`, and `batch-sign`'s scan phase.
///
/// The width in pixels of the camera frames that the guide frame of the preview is made for.
const GUIDE_CAMERA_WIDTH: u32 = 1920;

/// Describes the format of the camera frames for the user, in one line.
///
/// A camera with fewer pixels than [`GUIDE_CAMERA_WIDTH`] shows the code of a hardware signer
/// with fewer pixels for each module, so the line then says how to hold the signer.
fn describe_camera_format(format: CameraFormat) -> String {
    let line = format!(
        "Camera: {}x{} {:?}, {} frames per second",
        format.width(),
        format.height(),
        format.format(),
        format.frame_rate(),
    );
    if format.width() < GUIDE_CAMERA_WIDTH {
        format!(
            "{line}. This camera has fewer pixels than the guide frame is made for: hold the signer closer than the frame shows, or use a camera of {GUIDE_CAMERA_WIDTH} pixels in width."
        )
    } else {
        line
    }
}

/// Saves some of the camera frames of a scan as PNG files, to find out why a scan reads no
/// code. The user turns it on with the environment variable [`SavedFrames::VARIABLE`].
struct SavedFrames {
    directory: PathBuf,
    /// The number of frames that the scan has read.
    read: usize,
}

impl SavedFrames {
    /// The environment variable that names the directory for the frames. The directory must
    /// exist.
    const VARIABLE: &'static str = "ZCASH_DEVTOOL_SCAN_FRAMES";
    /// The scan saves one frame of this number of frames.
    const ONE_OF: usize = 5;
    /// The scan saves this number of frames at most, because a frame shows what is in front
    /// of the camera and takes about 1 MB.
    const MAX_FILES: usize = 40;

    fn from_env() -> Option<Self> {
        let directory = std::env::var_os(Self::VARIABLE).filter(|value| !value.is_empty())?;
        Some(Self {
            directory: PathBuf::from(directory),
            read: 0,
        })
    }

    /// The file for the frame number `read` of a scan, or `None` if the scan does not save
    /// that frame.
    fn file_for(&self, read: usize) -> Option<PathBuf> {
        (read.is_multiple_of(Self::ONE_OF) && read / Self::ONE_OF < Self::MAX_FILES)
            .then(|| self.directory.join(format!("frame-{read:04}.png")))
    }

    /// Counts `frame`, and saves it if it is one of the frames to save.
    fn save(
        &mut self,
        frame: &image::ImageBuffer<image::Rgb<u8>, Vec<u8>>,
    ) -> image::ImageResult<()> {
        let file = self.file_for(self.read);
        self.read += 1;
        match file {
            Some(file) => frame.save(file),
            None => Ok(()),
        }
    }
}

/// A hardware signer shows a dense code (61 modules or more) on a small screen. A laptop camera
/// with a fixed focus sees it at 2.5 to 5 pixels per module, slightly blurred, and often as a dim
/// screen in front of a bright background. The decoder is tried twice for that reason: on the
/// frame, and when that finds nothing, on the frame enlarged by [`SECOND_PASS_SCALE`].
fn detect_qr(
    img: &image::ImageBuffer<image::Rgb<u8>, Vec<u8>>,
) -> anyhow::Result<(bool, Option<String>)> {
    let luma: image::GrayImage = img.convert();
    match decode_qr(&luma) {
        Ok(Some(content)) => return Ok((true, Some(content))),
        Ok(None) => {}
        Err(first_pass) => {
            // A second look can still read a code that the first pass located and failed to
            // decode; report the first failure only if the second pass reads nothing.
            let enlarged = enlarge_for_second_pass(&luma);
            return match decode_qr(&enlarged) {
                Ok(Some(content)) => Ok((true, Some(content))),
                Ok(None) | Err(_) => Err(first_pass.into()),
            };
        }
    }
    match decode_qr(&enlarge_for_second_pass(&luma))? {
        Some(content) => Ok((true, Some(content))),
        None => Ok((false, None)),
    }
}

/// The factor by which [`detect_qr`] enlarges a frame for its second pass.
const SECOND_PASS_SCALE: u32 = 2;

fn enlarge_for_second_pass(luma: &image::GrayImage) -> image::GrayImage {
    image::imageops::resize(
        luma,
        luma.width() * SECOND_PASS_SCALE,
        luma.height() * SECOND_PASS_SCALE,
        image::imageops::FilterType::CatmullRom,
    )
}

/// A QR code that was located in a frame and could not be decoded.
#[derive(Debug)]
struct QrDecodeError(rxing::Exceptions);

impl std::fmt::Display for QrDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a QR code was found and could not be decoded: {}",
            self.0
        )
    }
}

impl std::error::Error for QrDecodeError {}

/// Looks for one QR code in a greyscale image.
///
/// Outputs: the text of the code in lower case, or `None` when the image shows no code.
///
/// Errors: [`QrDecodeError`] when a code is located and its content cannot be read.
fn decode_qr(luma: &image::GrayImage) -> Result<Option<String>, QrDecodeError> {
    let mut hints = rxing::DecodeHints {
        TryHarder: Some(true),
        ..Default::default()
    };
    match rxing::helpers::detect_in_luma_slice_with_hints(
        luma.as_raw(),
        luma.width(),
        luma.height(),
        Some(rxing::BarcodeFormat::QR_CODE),
        &mut hints,
    ) {
        Ok(result) => Ok(Some(result.getText().to_ascii_lowercase())),
        Err(rxing::Exceptions::NotFoundException(_)) => Ok(None),
        Err(e) => Err(QrDecodeError(e)),
    }
}

/// Tracks how a QR scan is progressing across ticks, for live terminal feedback: how many of
/// the message's source fragments the fountain decoder has recovered, how many matching frames
/// were read, and the most recent scan-loop status line.
///
/// Progress counts recovered fragments, not distinct part sequence numbers. Parts past the
/// first pass are XOR mixes of several fragments, so their sequence numbers do not map to
/// fragments and a count of them can exceed the fragment total.
#[derive(Clone, Default)]
struct ScanProgress {
    /// `(recovered, total)` source fragments, once the first multi-part frame is accepted.
    fragments: Option<(usize, usize)>,
    frames_seen: usize,
    last_status: String,
    /// The format of the camera frames, as [`describe_camera_format`] gives it.
    camera: String,
}

impl ScanProgress {
    /// Records a successfully-decoded QR frame's raw UR text.
    fn record(&mut self, content: &str) {
        self.frames_seen += 1;
        self.last_status = match parse_ur_sequence(content) {
            Some((seq, _)) => format!("received part #{seq}"),
            None => "received part (no sequence info)".to_string(),
        };
    }

    /// Copies the decoder's fragment-recovery state, after the decoder accepts a part.
    fn update_fragments(&mut self, decoder: &ur::Decoder) {
        self.fragments = decoder
            .resolved_fragment_count()
            .map(|recovered| (recovered, decoder.fragment_count()));
    }

    /// Describes fragment recovery as a count, a bar, and a percentage.
    fn fragments_summary(&self) -> String {
        const BAR_WIDTH: usize = 20;
        match self.fragments {
            Some((recovered, total)) if total > 0 => {
                let filled = recovered * BAR_WIDTH / total;
                format!(
                    "fragments recovered: {recovered}/{total} [{}{}] {}%",
                    "#".repeat(filled),
                    "-".repeat(BAR_WIDTH - filled),
                    recovered * 100 / total,
                )
            }
            _ => "fragments recovered: waiting for first part".to_string(),
        }
    }
}

/// Extracts `(seq, total)` from a multi-part UR's `ur:<type>/<seq>-<total>/<payload>` text.
/// `total` is the fragment count. Parts with `seq > total` are fountain-coded mixes of several
/// fragments. This is normal, not an error.
fn parse_ur_sequence(content: &str) -> Option<(usize, usize)> {
    let mut segments = content.splitn(3, '/');
    segments.next()?; // "ur:<type>"
    let (seq, total) = segments.next()?.split_once('-')?;
    Some((seq.parse().ok()?, total.parse().ok()?))
}

/// Renders a live terminal preview of the camera feed while scanning: the current frame as
/// ANSI truecolor half-block characters (two vertical pixels per character row, so the aspect
/// ratio roughly matches a normal terminal font), followed by a progress line (fragment recovery
/// and matching frames read) and a status line (QR detection and the last scan event). The
/// progress line comes first so it holds its position while the status text changes length.
/// A guide frame in the middle shows where to hold a hardware signer: it is amber while no code
/// is in view and green while one is. Redraws in place (clear + home) each call so it reads as a live video rather than scrolling
/// text.
fn render_preview(
    img: &image::ImageBuffer<image::Rgb<u8>, Vec<u8>>,
    qr_detected: bool,
    progress: &ScanProgress,
) {
    use std::fmt::Write as _;

    const COLS: u32 = 100;
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 {
        return;
    }
    let rows = (COLS * h / w / 2).max(1);

    let mut out = String::with_capacity((COLS * rows * 24) as usize);
    out.push_str(CLEAR_SCREEN_AND_HOME);
    // The guide frame: a hardware signer that fills it shows its code large enough to read.
    let guide_cols =
        COLS * (100 - GUIDE_WIDTH_PERCENT) / 200..=COLS * (100 + GUIDE_WIDTH_PERCENT) / 200;
    let guide_rows =
        rows * (100 - GUIDE_HEIGHT_PERCENT) / 200..=rows * (100 + GUIDE_HEIGHT_PERCENT) / 200;
    let guide_colour = if qr_detected {
        GUIDE_FOUND
    } else {
        GUIDE_SEARCHING
    };
    for row in 0..rows {
        for col in 0..COLS {
            let on_side = [guide_cols.start(), guide_cols.end()].contains(&&col);
            let on_end = [guide_rows.start(), guide_rows.end()].contains(&&row);
            if (on_side && guide_rows.contains(&row)) || (on_end && guide_cols.contains(&col)) {
                let [r, g, b] = guide_colour;
                let _ = write!(out, "\x1b[38;2;{r};{g};{b}m\x1b[48;2;{r};{g};{b}m▀");
                continue;
            }
            let (top, bot) = half_block_pixels(img, (col, row), (COLS, rows));
            let _ = write!(
                out,
                "\x1b[38;2;{};{};{}m\x1b[48;2;{};{};{}m▀",
                top[0], top[1], top[2], bot[0], bot[1], bot[2]
            );
        }
        out.push_str("\x1b[0m\n");
    }

    let _ = writeln!(
        out,
        "{}   |   matching frames read: {}",
        progress.fragments_summary(),
        progress.frames_seen,
    );
    let _ = writeln!(
        out,
        "QR detected: {}   |   {}",
        if qr_detected {
            "yes"
        } else {
            "no -- hold the signer so that it fills the frame, and keep it still"
        },
        progress.last_status,
    );
    let _ = writeln!(out, "{}", progress.camera);

    eprint!("{out}");
}

/// The width of the guide frame of the preview, in percent of the width of the camera frame. A
/// hardware signer of about 65 mm that fills it shows a 61-module code at 4 pixels per module
/// or more on a 1920-pixel frame.
const GUIDE_WIDTH_PERCENT: u32 = 28;
/// The height of the guide frame of the preview, in percent of the height of the camera frame.
const GUIDE_HEIGHT_PERCENT: u32 = 86;
/// The colour of the guide frame while no code is in view.
const GUIDE_SEARCHING: [u8; 3] = [255, 200, 0];
/// The colour of the guide frame while a code is in view.
const GUIDE_FOUND: [u8; 3] = [0, 220, 90];

/// Returns the top and bottom pixels of `img` for the half-block character at `(col, row)`
/// in a `(cols, rows)` character grid that covers the whole image. `img` must not be empty.
fn half_block_pixels(
    img: &image::ImageBuffer<image::Rgb<u8>, Vec<u8>>,
    (col, row): (u32, u32),
    (cols, rows): (u32, u32),
) -> (image::Rgb<u8>, image::Rgb<u8>) {
    let (w, h) = img.dimensions();
    let x = (col * w / cols).min(w - 1);
    let y_top = ((row * 2) * h / (rows * 2)).min(h - 1);
    let y_bot = ((row * 2 + 1) * h / (rows * 2)).min(h - 1);
    (*img.get_pixel(x, y_top), *img.get_pixel(x, y_bot))
}

fn convert_buffer_to_image(
    buffer: nokhwa::Buffer,
) -> anyhow::Result<image::ImageBuffer<image::Rgb<u8>, Vec<u8>>> {
    // `scan_camera_format` does NOT request MJPEG (see its doc comment for why that was tried
    // and abandoned on macOS), but nokhwa's negotiator may still hand back an MJPEG stream on
    // other backends -- decode it via the JPEG decoder rather than falling through to the
    // raw paths, which would misread compressed bytes as pixels.
    if buffer.source_frame_format() == FrameFormat::MJPEG {
        return Ok(image::load_from_memory(buffer.buffer())?.to_rgb8());
    }
    Ok(rgb_from_raw_frame(
        buffer.source_frame_format(),
        buffer.resolution(),
        buffer.buffer(),
    )?)
}

/// A camera frame that cannot be turned into a picture.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum FrameError {
    /// The frame has fewer bytes than its pixel format needs for its resolution.
    #[error(
        "the camera gave a {format:?} frame of {actual} bytes, but a frame of {width}x{height} pixels needs {expected} bytes"
    )]
    TooShort {
        format: FrameFormat,
        width: u32,
        height: u32,
        expected: usize,
        actual: usize,
    },
    /// The frame is compressed, so it has no fixed number of bytes for each pixel.
    #[error("a {0:?} frame is compressed and has no raw pixels")]
    Compressed(FrameFormat),
}

/// Converts a frame of raw pixels to an RGB picture.
///
/// A camera delivers the pixel format that its driver chooses. macOS delivers
/// [`FrameFormat::YUYV`]. A Linux camera can deliver any format of this function.
///
/// - Inputs: `format` is the pixel format of `data`, and `resolution` is its size in pixels.
/// - Outputs: the picture. [`FrameError::TooShort`] if `data` holds fewer bytes than the
///   format needs, and [`FrameError::Compressed`] for [`FrameFormat::MJPEG`].
fn rgb_from_raw_frame(
    format: FrameFormat,
    resolution: Resolution,
    data: &[u8],
) -> Result<image::ImageBuffer<image::Rgb<u8>, Vec<u8>>, FrameError> {
    let Resolution {
        width_x: width,
        height_y: height,
    } = resolution;
    let (w, h) = (width as usize, height as usize);
    // The chroma plane of NV12 holds one U and one V byte for each block of 2x2 pixels.
    let chroma_width = w.div_ceil(2);
    let expected = match format {
        FrameFormat::MJPEG => return Err(FrameError::Compressed(format)),
        // Two pixels share four bytes, so a row has an even number of pixels.
        FrameFormat::YUYV => chroma_width * 4 * h,
        FrameFormat::NV12 => w * h + chroma_width * 2 * h.div_ceil(2),
        FrameFormat::RAWRGB | FrameFormat::RAWBGR => w * h * 3,
        FrameFormat::GRAY => w * h,
    };
    if data.len() < expected {
        return Err(FrameError::TooShort {
            format,
            width,
            height,
            expected,
            actual: data.len(),
        });
    }
    let mut picture = image::ImageBuffer::<image::Rgb<u8>, Vec<u8>>::new(width, height);
    if w == 0 || h == 0 {
        return Ok(picture);
    }
    match format {
        FrameFormat::MJPEG => return Err(FrameError::Compressed(format)),
        FrameFormat::YUYV => {
            for (y, row) in data.chunks_exact(chroma_width * 4).take(h).enumerate() {
                for (pair, pixel) in row.as_chunks::<4>().0.iter().enumerate() {
                    // `FrameFormat::YUYV` is packed 4:2:2 in Y0 U Y1 V byte order (the
                    // fourcc's own name), not U Y0 V Y1 (UYVY) -- confirmed against a real
                    // capture, where reading this as UYVY pinned red and blue to 0 in every
                    // frame.
                    let [y1, u, y2, v] = pixel.map(f32::from);
                    let x = (pair * 2) as u32;
                    picture.put_pixel(x, y as u32, yuv_to_rgb(y1, u, v));
                    if x + 1 < width {
                        picture.put_pixel(x + 1, y as u32, yuv_to_rgb(y2, u, v));
                    }
                }
            }
        }
        FrameFormat::NV12 => {
            let (luma, chroma) = data.split_at(w * h);
            for (x, y, pixel) in picture.enumerate_pixels_mut() {
                let (column, row) = (x as usize, y as usize);
                let uv = (row / 2) * chroma_width * 2 + (column / 2) * 2;
                *pixel = yuv_to_rgb(
                    f32::from(luma[row * w + column]),
                    f32::from(chroma[uv]),
                    f32::from(chroma[uv + 1]),
                );
            }
        }
        FrameFormat::RAWRGB => {
            for (pixel, bytes) in picture.pixels_mut().zip(data.as_chunks::<3>().0) {
                *pixel = image::Rgb(*bytes);
            }
        }
        FrameFormat::RAWBGR => {
            for (pixel, [b, g, r]) in picture.pixels_mut().zip(data.as_chunks::<3>().0) {
                *pixel = image::Rgb([*r, *g, *b]);
            }
        }
        FrameFormat::GRAY => {
            for (pixel, grey) in picture.pixels_mut().zip(data) {
                *pixel = image::Rgb([*grey; 3]);
            }
        }
    }
    Ok(picture)
}

fn yuv_to_rgb(y: f32, u: f32, v: f32) -> image::Rgb<u8> {
    let r = y + 1.5748 * (v - 128.0);
    let g = y - 0.1873 * (u - 128.0) - 0.4681 * (v - 128.0);
    let b = y + 1.8556 * (u - 128.0);

    image::Rgb([r as u8, g as u8, b as u8])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text of one part of an animated code of a hardware signer: 455 upper-case characters,
    /// which make a 61-module code at error correction level L.
    fn signer_part() -> String {
        let mut text = String::from("UR:ZCASH-ACCOUNTS/2-3/LP");
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        while text.len() < 455 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            text.push((b'A' + (state % 26) as u8) as char);
        }
        text
    }

    /// Draws a 1920x1080 camera frame of a hardware signer in front of a bright wall. The screen
    /// of the signer shows `text` as a QR code with `module_px` pixels per module and with
    /// `white` as the level of its light modules. The code is turned by a few degrees, and the
    /// frame is blurred with `blur` as the standard deviation in pixels.
    fn signer_frame(
        text: &str,
        module_px: f32,
        white: u8,
        blur: f32,
    ) -> image::ImageBuffer<image::Rgb<u8>, Vec<u8>> {
        const SAMPLES: i32 = 4;
        const QUIET_MODULES: i32 = 4;
        const BLACK: f32 = 10.0;
        const WALL: f32 = 225.0;
        let code = QrCode::with_error_correction_level(text, qrcode::EcLevel::L).unwrap();
        let n = code.width() as i32;
        let dark = code.to_colors();
        let (sin, cos) = 0.05f32.sin_cos();
        let (cx, cy) = (931.3f32, 517.7f32);
        let half = n as f32 / 2.0;
        let frame = image::GrayImage::from_fn(1920, 1080, |x, y| {
            let mut sum = 0.0;
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let px = x as f32 + (sx as f32 + 0.5) / SAMPLES as f32 - cx;
                    let py = y as f32 + (sy as f32 + 0.5) / SAMPLES as f32 - cy;
                    let mx = (px * cos + py * sin) / module_px;
                    let my = (-px * sin + py * cos) / module_px;
                    let (ix, iy) = ((mx + half).floor() as i32, (my + half).floor() as i32);
                    let in_code = (0..n).contains(&ix) && (0..n).contains(&iy);
                    let quiet = -QUIET_MODULES..n + QUIET_MODULES;
                    sum += if in_code && dark[(iy * n + ix) as usize] == qrcode::Color::Dark {
                        BLACK
                    } else if quiet.contains(&ix) && quiet.contains(&iy) {
                        f32::from(white)
                    } else if mx.abs() < half * 1.6 && my.abs() < half * 2.4 {
                        // The rest of the signer: the screen around the code, and the case.
                        BLACK + 8.0
                    } else {
                        WALL
                    };
                }
            }
            image::Luma([(sum / (SAMPLES * SAMPLES) as f32) as u8])
        });
        let frame = if blur > 0.0 {
            image::imageops::blur(&frame, blur)
        } else {
            frame
        };
        frame.convert()
    }

    #[test]
    fn detect_qr_reads_a_dim_signer_screen_in_front_of_a_bright_wall() {
        let text = signer_part();
        let expected = (true, Some(text.to_ascii_lowercase()));
        // A slightly blurred code at 3.6 pixels per module.
        assert_eq!(
            detect_qr(&signer_frame(&text, 3.6, 60, 0.8)).unwrap(),
            expected
        );
        // A sharp code at 3.0 pixels per module: only the enlarged second pass reads it.
        let small = signer_frame(&text, 3.0, 60, 0.0);
        assert_eq!(decode_qr(&small.convert()).unwrap(), None);
        assert_eq!(detect_qr(&small).unwrap(), expected);
    }

    #[test]
    fn detect_qr_finds_nothing_in_a_frame_without_a_code() {
        let wall = image::ImageBuffer::from_pixel(1920, 1080, image::Rgb([225u8, 225, 225]));
        assert_eq!(detect_qr(&wall).unwrap(), (false, None));
    }

    /// The pixels of a picture, row by row.
    fn pixels(picture: &image::ImageBuffer<image::Rgb<u8>, Vec<u8>>) -> Vec<[u8; 3]> {
        picture.pixels().map(|pixel| pixel.0).collect()
    }

    #[test]
    fn a_raw_frame_of_each_pixel_format_gives_the_same_picture() {
        // Two rows of two pixels. With the chroma bytes at 128, a YUV pixel is grey.
        let grey = |values: [u8; 4]| values.map(|value| [value; 3]).to_vec();
        let size = Resolution::new(2, 2);
        let yuyv = [10, 128, 20, 128, 30, 128, 40, 128];
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::YUYV, size, &yuyv).unwrap()),
            grey([10, 20, 30, 40])
        );
        // NV12: four luma bytes, then one U and one V byte for the block of 2x2 pixels.
        let nv12 = [10, 20, 30, 40, 128, 128];
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::NV12, size, &nv12).unwrap()),
            grey([10, 20, 30, 40])
        );
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::GRAY, size, &[10, 20, 30, 40]).unwrap()),
            grey([10, 20, 30, 40])
        );
        let rgb = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::RAWRGB, size, &rgb).unwrap()),
            [[1, 2, 3], [4, 5, 6], [7, 8, 9], [10, 11, 12]]
        );
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::RAWBGR, size, &rgb).unwrap()),
            [[3, 2, 1], [6, 5, 4], [9, 8, 7], [12, 11, 10]]
        );
    }

    #[test]
    fn a_raw_frame_with_colour_uses_the_chroma_of_its_block() {
        // One row of two pixels with the same chroma: both pixels get the same colour as
        // the conversion of one pixel.
        let size = Resolution::new(2, 1);
        let expected = yuv_to_rgb(100.0, 90.0, 200.0).0;
        assert_ne!(expected, [100; 3]);
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::YUYV, size, &[100, 90, 100, 200]).unwrap()),
            [expected; 2]
        );
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::NV12, size, &[100, 100, 90, 200]).unwrap()),
            [expected; 2]
        );
    }

    #[test]
    fn a_raw_frame_with_an_odd_width_is_converted() {
        // Three pixels in a row: the last pixel has its own chroma block.
        let size = Resolution::new(3, 1);
        let yuyv = [10, 128, 20, 128, 30, 128, 0, 128];
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::YUYV, size, &yuyv).unwrap()),
            [[10; 3], [20; 3], [30; 3]]
        );
        let nv12 = [10, 20, 30, 128, 128, 128, 128];
        assert_eq!(
            pixels(&rgb_from_raw_frame(FrameFormat::NV12, size, &nv12).unwrap()),
            [[10; 3], [20; 3], [30; 3]]
        );
    }

    #[test]
    fn a_frame_that_is_too_short_or_compressed_is_refused() {
        let size = Resolution::new(2, 2);
        for (format, expected) in [
            (FrameFormat::YUYV, 8),
            (FrameFormat::NV12, 6),
            (FrameFormat::RAWRGB, 12),
            (FrameFormat::RAWBGR, 12),
            (FrameFormat::GRAY, 4),
        ] {
            assert!(rgb_from_raw_frame(format, size, &vec![0; expected]).is_ok());
            assert_eq!(
                rgb_from_raw_frame(format, size, &vec![0; expected - 1]),
                Err(FrameError::TooShort {
                    format,
                    width: 2,
                    height: 2,
                    expected,
                    actual: expected - 1,
                })
            );
        }
        assert_eq!(
            rgb_from_raw_frame(FrameFormat::MJPEG, size, &[0; 64]),
            Err(FrameError::Compressed(FrameFormat::MJPEG))
        );
        // A frame without pixels has no bytes to read.
        assert!(rgb_from_raw_frame(FrameFormat::NV12, Resolution::new(0, 0), &[]).is_ok());
    }

    #[test]
    fn linux_device_nodes_of_one_camera_give_one_candidate() {
        use nokhwa::utils::CameraIndex;

        let node = |name: &str, number: u32| {
            CameraInfo::new(
                name,
                &format!("Video4Linux Device @ /dev/video{number}"),
                "",
                CameraIndex::Index(number),
            )
        };
        // Linux lists the nodes in no fixed order. Nodes 1 and 3 carry metadata.
        let cameras = [
            node("USB Camera", 3),
            node("Integrated Camera", 1),
            node("USB Camera", 2),
            node("Integrated Camera", 0),
        ];
        let numbers = |candidates: Vec<&CameraInfo>| -> Vec<u32> {
            candidates
                .iter()
                .map(|camera| camera.index().as_index().unwrap())
                .collect()
        };
        assert_eq!(numbers(capture_candidates(&cameras, true)), [0, 2]);
        // Other systems list each camera once, so every entry stays, in the given order.
        assert_eq!(numbers(capture_candidates(&cameras, false)), [3, 1, 2, 0]);
        assert!(capture_candidates(&[], true).is_empty());
    }

    #[test]
    fn the_camera_line_warns_about_a_camera_with_few_pixels() {
        let format = |width, height| {
            CameraFormat::new(Resolution::new(width, height), FrameFormat::MJPEG, 30)
        };
        assert_eq!(
            describe_camera_format(format(1920, 1080)),
            "Camera: 1920x1080 MJPEG, 30 frames per second"
        );
        let small = describe_camera_format(format(1280, 720));
        assert!(small.starts_with("Camera: 1280x720 MJPEG, 30 frames per second. "));
        assert!(small.contains("hold the signer closer"));
    }

    #[test]
    fn a_scan_saves_one_frame_of_five_and_forty_at_most() {
        let saved = SavedFrames {
            directory: PathBuf::from("frames"),
            read: 0,
        };
        assert_eq!(
            saved.file_for(0),
            Some(PathBuf::from("frames/frame-0000.png"))
        );
        assert_eq!(saved.file_for(1), None);
        assert_eq!(
            saved.file_for(5),
            Some(PathBuf::from("frames/frame-0005.png"))
        );
        assert_eq!(
            saved.file_for(195),
            Some(PathBuf::from("frames/frame-0195.png"))
        );
        assert_eq!(saved.file_for(200), None);
    }

    #[test]
    fn a_scan_writes_the_frames_that_it_saves() {
        let directory = tempfile::tempdir().unwrap();
        let mut saved = SavedFrames {
            directory: directory.path().to_owned(),
            read: 0,
        };
        let frame = image::ImageBuffer::from_pixel(4, 2, image::Rgb([1u8, 2, 3]));
        for _ in 0..6 {
            saved.save(&frame).unwrap();
        }
        let mut files: Vec<String> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        assert_eq!(files, ["frame-0000.png", "frame-0005.png"]);
        let read = image::open(directory.path().join("frame-0005.png")).unwrap();
        assert_eq!(read.to_rgb8(), frame);
    }

    #[test]
    fn a_qr_frame_replaces_the_frame_before_it_only_on_a_terminal() {
        let ur = "ur:zcash-pczt/1-2/lpadaocfadbncyjy";
        let on_terminal = render_qr_frame_for(ur, true).unwrap();
        assert!(on_terminal.starts_with(CLEAR_SCREEN_AND_HOME));
        assert!(on_terminal.ends_with(&format!("\n{ur}\n")));
        let in_a_file = render_qr_frame_for(ur, false).unwrap();
        assert!(!in_a_file.contains('\x1B'));
        assert!(in_a_file.ends_with(&format!("\n{ur}\n\n\n\n")));
    }

    #[test]
    fn render_qr_rejects_a_fragment_too_large_for_a_qr_code() {
        let ur = format!("ur:zcash-pczt/1-2/{}", "ae".repeat(4000));
        let err = render_qr(&ur).unwrap_err().to_string();
        assert!(err.contains("lower --qr-density"), "{err}");
    }

    #[test]
    fn parse_ur_sequence_parses_valid_multi_part_ur() {
        assert_eq!(
            parse_ur_sequence("ur:zcash-sign-batch/1-619/lpadcfaojecfwnnecys"),
            Some((1, 619))
        );
        assert_eq!(
            parse_ur_sequence("ur:zcash-batch-sig-result/42-42/payload"),
            Some((42, 42))
        );
    }

    #[test]
    fn parse_ur_sequence_allows_seq_past_total_for_fountain_tail_parts() {
        // Fountain-code parts beyond the first full pass reuse the seq field for a combined
        // part index, which can legitimately exceed the announced total.
        assert_eq!(
            parse_ur_sequence("ur:zcash-pczt/650-619/data"),
            Some((650, 619))
        );
    }

    #[test]
    fn parse_ur_sequence_rejects_malformed_input() {
        assert_eq!(parse_ur_sequence(""), None);
        assert_eq!(parse_ur_sequence("not-a-ur-at-all"), None);
        assert_eq!(parse_ur_sequence("ur:zcash-pczt"), None); // no sequence segment
        assert_eq!(parse_ur_sequence("ur:zcash-pczt/nope/data"), None); // no '-'
        assert_eq!(parse_ur_sequence("ur:zcash-pczt/one-two/data"), None); // non-numeric
    }

    #[test]
    fn scan_progress_counts_frames_and_reports_last_part() {
        let mut progress = ScanProgress::default();
        progress.record("ur:zcash-pczt/1-3/aaa");
        progress.record("ur:zcash-pczt/2-3/bbb");
        progress.record("ur:zcash-pczt/1-3/aaa"); // duplicate frame, e.g. re-scanned

        assert_eq!(progress.frames_seen, 3); // every recorded frame counts, dup or not
        assert_eq!(progress.last_status, "received part #1");
    }

    #[test]
    fn scan_progress_handles_content_with_no_sequence_info() {
        let mut progress = ScanProgress::default();
        progress.record("ur:zcash-pczt");

        assert_eq!(progress.fragments, None);
        assert_eq!(progress.last_status, "received part (no sequence info)");
    }

    #[test]
    fn scan_progress_fragments_never_exceed_total() {
        let message = vec![0x5a; 400];
        let mut encoder = ur::Encoder::bytes(&message, 20).unwrap();
        let mut decoder = ur::Decoder::default();
        let mut progress = ScanProgress::default();
        let mut previous = 0;

        // Skip the simple first pass so that the decoder sees only mixed parts, where a count
        // of distinct sequence numbers overshoots the fragment total.
        for _ in 0..encoder.fragment_count() {
            encoder.next_part().unwrap();
        }
        while !decoder.complete() {
            let part = encoder.next_part().unwrap();
            decoder.receive(&part).unwrap();
            progress.update_fragments(&decoder);

            let (recovered, total) = progress.fragments.unwrap();
            assert_eq!(total, encoder.fragment_count());
            assert!(recovered <= total);
            assert!(recovered >= previous);
            previous = recovered;
        }
        assert_eq!(progress.fragments, Some((20, 20)));
        assert!(progress.fragments_summary().contains("20/20"));
        assert!(progress.fragments_summary().ends_with("100%"));
    }

    /// A scratch directory under the platform temp dir, removed on drop. Unique per test via
    /// the test name (tests run in one process, so pid alone wouldn't disambiguate them).
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(test_name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("zcash-devtool-{test_name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn replace_file_replaces_an_existing_destination() {
        let scratch = ScratchDir::new("replace-existing");
        let staged = scratch.0.join("out.pczt.tmp");
        let dest = scratch.0.join("out.pczt");
        std::fs::write(&staged, b"signed").unwrap();
        std::fs::write(&dest, b"unsigned original").unwrap();

        replace_file(&staged, &dest).unwrap();

        assert_eq!(std::fs::read(&dest).unwrap(), b"signed");
        assert!(!staged.exists());
    }

    #[test]
    fn replace_file_replaces_a_read_only_destination() {
        let scratch = ScratchDir::new("replace-read-only");
        let staged = scratch.0.join("out.pczt.tmp");
        let dest = scratch.0.join("out.pczt");
        std::fs::write(&staged, b"signed").unwrap();
        std::fs::write(&dest, b"unsigned original").unwrap();
        let mut permissions = dest.metadata().unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&dest, permissions).unwrap();

        replace_file(&staged, &dest).unwrap();

        assert_eq!(std::fs::read(&dest).unwrap(), b"signed");
        assert!(!staged.exists());
    }

    #[test]
    fn replace_file_works_when_destination_does_not_exist() {
        let scratch = ScratchDir::new("replace-fresh");
        let staged = scratch.0.join("out.pczt-signed.tmp");
        let dest = scratch.0.join("out.pczt-signed");
        std::fs::write(&staged, b"signed").unwrap();

        replace_file(&staged, &dest).unwrap();

        assert_eq!(std::fs::read(&dest).unwrap(), b"signed");
        assert!(!staged.exists());
    }

    /// Smoke test for `redact_for_batch_signer`: an empty PCZT (no Orchard/Ironwood actions,
    /// via the same `Creator`-only construction the `pczt` crate's own batch-signing tests use)
    /// should redact and round-trip without error. This only exercises the plumbing -- it can't
    /// assert field-level clearing on real actions without a fixture PCZT with actual dummy
    /// spends, which needs the full note-construction pipeline to produce. Field-level
    /// correctness (spend_auth_sig cleared, fvk retained) is verified against real migration
    /// PCZTs and real Keystone hardware output; see keystone-batch-migration-testing-plan.md.
    #[test]
    fn redact_for_batch_signer_round_trips_an_empty_pczt() {
        use pczt::roles::creator::Creator;
        use zcash_protocol::consensus::BranchId;

        let pczt = Creator::new(BranchId::Nu6_3.into(), 3_000_000, 133, None, None)
            .expect("valid consensus branch id")
            .build()
            .expect("empty PCZT builds");

        let redacted = redact_for_batch_signer(pczt).expect("an empty PCZT is valid");
        redacted.serialize().expect("redacted PCZT serializes");
    }

    #[test]
    fn maybe_redact_batch_is_a_no_op_when_not_requested() {
        use pczt::roles::creator::Creator;
        use zcash_protocol::consensus::BranchId;

        let pczt = Creator::new(BranchId::Nu6_3.into(), 3_000_000, 133, None, None)
            .expect("valid consensus branch id")
            .build()
            .expect("empty PCZT builds");
        let original_bytes = pczt.clone().serialize().expect("serializes");

        let passed_through = maybe_redact_batch(vec![pczt], false).expect("no redaction");
        assert_eq!(passed_through.len(), 1);
        assert_eq!(
            passed_through[0].clone().serialize().expect("serializes"),
            original_bytes
        );
    }
}

/// The CBOR and UR encodings below are a wire format shared with Keystone
/// hardware wallets. A dependency bump that still compiles can silently change
/// the bytes on the wire and break signing against real devices, so these
/// vectors pin the encoding rather than exercising the codec against itself.
///
/// The expected values were captured from this same code under the previous
/// `minicbor` 0.19 / `ur` 0.4 pair and are unchanged under `minicbor` 2 / `ur` 0.5.
#[cfg(test)]
mod wire_format_tests {
    use super::*;

    /// Deterministic stand-in for a serialized PCZT: long enough that the UR
    /// encoder must fragment it, so the fountain parts are covered too.
    fn sample_payload() -> Vec<u8> {
        (0u16..220).map(|i| (i % 251) as u8).collect()
    }

    const EXPECTED_PCZT_CBOR: &str = "a10158dc000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb";

    const EXPECTED_BATCH_CBOR: &str = "a20158dc000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb0250aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// Four consecutive parts: the three that carry the payload, plus one
    /// fountain-combined part, which exercises the XOR path as well.
    const EXPECTED_UR_PARTS: &[&str] = &[
        "ur:zcash-pczt/1-3/lpadaxcsvtcydyzmmnwkhdgroyadhduoaeadaoaxaaahamatayasbkbdbnbtbabsbebybgbwbbbzcmchcscfcycwcecackctcxclcpcndkdadsdidedtdrdndwdpdmdldyeheyeoeeecenemetesftfrfnfsfmfhfzfpfwfxfyfefgahsfyavl",
        "ur:zcash-pczt/2-3/lpaoaxcsvtcydyzmmnwkhdgrflfdgagegrgsgtglgwgdgygmgughgohfhghdhkhthphhhlhyhehnhsidiaieihiyioisinimjejzjnjtjljojsjpjkjykpkoktkskkknkgkekikblblalylflslrlplnltloldlelulklgmnmymhmefhsprehl",
        "ur:zcash-pczt/3-3/lpaxaxcsvtcydyzmmnwkhdgrmomumwmdmtmsmknlnyndnsntnnnenboyoeotoxonolospdptpkpypspmplpepfpaprqdqzrerprlrorhrdrkrfryrnrsrtsesasrssskswstspsosgsbsfsntotktitttdtetytltbtstptatnuyaesrbnzesb",
        "ur:zcash-pczt/4-3/lpaaaxcsvtcydyzmmnwkhdgrvagabymtgrgtgwgtgrgohggohphlhehlhpgohggogrgtgwgtgrkpktkpkgkilbkikgkpktkpgrgtgwgtgrgohggohphlhehlhpgohggogrgtgwgtgrrerlrerkryrsryrkrerlresbsntksnsbtltsbtiaryga",
    ];

    #[test]
    fn zcash_pczt_cbor_encoding_is_unchanged() {
        let mut packet = vec![];
        minicbor::encode(
            &ZcashPczt {
                data: sample_payload(),
            },
            &mut packet,
        )
        .expect("encoding succeeds");
        assert_eq!(hex::encode(&packet), EXPECTED_PCZT_CBOR);
    }

    #[test]
    fn zcash_sign_batch_cbor_encoding_is_unchanged() {
        let mut packet = vec![];
        minicbor::encode(
            &ZcashSignBatch {
                data: sample_payload(),
                request_id: vec![0xAA; 16],
            },
            &mut packet,
        )
        .expect("encoding succeeds");
        assert_eq!(hex::encode(&packet), EXPECTED_BATCH_CBOR);
    }

    #[test]
    fn ur_fragmentation_is_unchanged() {
        let mut packet = vec![];
        minicbor::encode(
            &ZcashPczt {
                data: sample_payload(),
            },
            &mut packet,
        )
        .expect("encoding succeeds");

        let mut encoder = ur::Encoder::new(&packet, 100, ZCASH_PCZT).expect("UR encoder builds");
        let parts: Vec<String> = (0..EXPECTED_UR_PARTS.len())
            .map(|_| encoder.next_part().expect("part encodes"))
            .collect();

        assert_eq!(parts, EXPECTED_UR_PARTS);
    }

    /// The decode side must still read what the encode side writes.
    #[test]
    fn zcash_pczt_cbor_round_trips() {
        let payload = sample_payload();
        let mut packet = vec![];
        minicbor::encode(
            &ZcashPczt {
                data: payload.clone(),
            },
            &mut packet,
        )
        .expect("encoding succeeds");

        let decoded = minicbor::decode::<'_, ZcashPczt>(&packet).expect("decoding succeeds");
        assert_eq!(decoded.data, payload);
    }
}
