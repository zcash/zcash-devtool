//! Scans QR codes with a camera.

use std::time::Duration;

use anyhow::anyhow;
use image::buffer::ConvertBuffer;
use nokhwa::{
    Camera, nokhwa_check, nokhwa_initialize,
    pixel_format::RgbFormat,
    utils::{CameraInfo, FrameFormat, RequestedFormat, RequestedFormatType, Resolution},
};
use secrecy::zeroize::Zeroizing;
use tokio::io::{AsyncReadExt, stdin};

#[cfg(feature = "tui")]
use crate::tui::Tui;
use crate::{ShutdownListener, ui::CLEAR_SCREEN_AND_HOME};

#[cfg(feature = "tui")]
mod tui;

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
async fn select_camera<'a>(
    cameras: &'a [CameraInfo],
    name_filter: Option<&str>,
) -> anyhow::Result<&'a CameraInfo> {
    if let Some(filter) = name_filter {
        let filter = filter.to_ascii_lowercase();
        return cameras
            .iter()
            .find(|camera| camera.human_name().to_ascii_lowercase().contains(&filter))
            .ok_or_else(|| {
                anyhow!(
                    "No camera name contains '{filter}'. Available cameras: {}",
                    cameras
                        .iter()
                        .map(|c| c.human_name())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            });
    }

    if cameras.len() > 1 {
        eprintln!("Available cameras:");
        for (i, camera) in cameras.iter().enumerate() {
            eprintln!("{}: {}", i, camera.human_name());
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
        cameras.get(index as usize).ok_or(anyhow!("Invalid camera"))
    } else {
        cameras.first().ok_or(anyhow!("No camera"))
    }
}

/// How a command scans a QR code with a camera.
#[derive(Debug)]
pub(crate) struct ScanOptions {
    /// A part of the name of the camera, in any case. Without it, the user chooses if there are
    /// several cameras.
    pub(crate) camera: Option<String>,
    /// The time between frames in milliseconds.
    pub(crate) interval: u64,
    /// Whether to leave out the camera preview.
    pub(crate) no_preview: bool,
}

/// Finds, opens, and starts streaming a camera in one call: permissions check, device query and
/// selection (see [`select_camera`]), and stream startup. Shared by every command that scans a
/// QR via the camera.
pub(crate) async fn open_scan_camera(name_filter: Option<&str>) -> anyhow::Result<Camera> {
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
pub(crate) enum ScanOutcome {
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
    Tui(tui::AppHandle),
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
pub(crate) async fn scan_with_display(
    camera: &mut Camera,
    expected_ur_type: &str,
    interval_ms: u64,
    no_preview: bool,
    #[cfg(feature = "tui")] tui: Option<Tui>,
    shutdown: &mut ShutdownListener,
) -> anyhow::Result<ScanOutcome> {
    #[cfg(feature = "tui")]
    if let Some(tui) = tui {
        let mut app = tui::App::new(shutdown.tui_quit_signal());
        let display = ScanDisplay::Tui(app.handle());
        let finish_handle = app.handle();
        let task = tokio::spawn(async move {
            if let Err(e) = app.run(tui).await {
                tracing::error!("Error while running TUI: {e}");
            }
        });

        let outcome = scan_for_ur(
            || convert_buffer_to_image(camera.frame()?),
            expected_ur_type,
            interval_ms,
            &display,
            shutdown,
        )
        .await;
        finish_handle.finish();
        task.await?;
        return outcome;
    }

    scan_for_ur(
        || convert_buffer_to_image(camera.frame()?),
        expected_ur_type,
        interval_ms,
        &ScanDisplay::from_no_preview(no_preview),
        shutdown,
    )
    .await
}

/// Reads frames from `next_frame` on a fixed interval, looking for a multi-part UR whose text starts with
/// `expected_ur_type`, until the full message is reconstructed. Shows progress through
/// `display` each tick. Shared by `from-qr`, `from-qr-batch`, and `batch-sign`'s scan phase --
/// the only thing that differs between them is which UR type they're waiting for and what they
/// do with the bytes once complete.
async fn scan_for_ur(
    next_frame: impl FnMut() -> anyhow::Result<image::RgbImage>,
    expected_ur_type: &str,
    interval_ms: u64,
    display: &ScanDisplay,
    shutdown: &mut ShutdownListener,
) -> anyhow::Result<ScanOutcome> {
    let mut decoder = ur::Decoder::default();
    let message = scan_frames(
        next_frame,
        ScanProgress::default(),
        interval_ms,
        display,
        shutdown,
        |content, progress| {
            if !content.starts_with(expected_ur_type) {
                progress.last_status = format!("Unexpected UR type: {content}");
                return Ok(CodeResult::KeepScanning);
            }
            progress.record(&content);
            // A frame of the right UR type can still be rejected by the decoder -- a stale QR
            // from a previous run, the device looping back to an earlier message, or a corrupted
            // read that kept the type prefix intact. That's a property of the one frame, not the
            // scan: record it and keep scanning (same as grid-decode errors) rather than aborting
            // a possibly hundreds-of-parts session.
            if let Err(e) = decoder.receive(&content) {
                return Ok(CodeResult::Rejected(format!("Rejected QR part: {e:?}")));
            }
            progress.update_fragments(&decoder);
            if !decoder.complete() {
                return Ok(CodeResult::KeepScanning);
            }
            decoder
                .message()
                .map_err(|e| anyhow!("Failed to extract full message from QR codes: {:?}", e))?
                .map(CodeResult::Complete)
                .ok_or_else(|| anyhow!("The QR codes hold no complete message"))
        },
    )
    .await?;
    Ok(message.map_or(ScanOutcome::ShutdownRequested, ScanOutcome::Complete))
}

/// Scans with a camera until one QR code holds a text that `parse` accepts.
///
/// Preconditions: The error messages of `parse` do not contain the text, because the terminal
/// shows them and the text can be a secret.
///
/// Inputs: `options` selects the camera and the display; `parse` reads the text of a QR code,
/// which is in lower case; `shutdown` tells the scan to stop.
///
/// Outputs: the value that `parse` returns, or `None` if a shutdown was requested first. An
/// error if the camera cannot be used. A text that `parse` refuses does not end the scan.
///
/// Side effects: uses the camera, and writes the camera preview and the progress to stderr.
/// Reads the choice of a camera from stdin if there are several and `options` names none.
pub(crate) async fn scan_text<T, E: std::fmt::Display>(
    options: &ScanOptions,
    parse: impl Fn(&str) -> Result<T, E>,
    shutdown: &mut ShutdownListener,
) -> anyhow::Result<Option<T>> {
    let mut camera = open_scan_camera(options.camera.as_deref()).await?;
    eprintln!("Starting detection loop");
    let value = scan_frames(
        || convert_buffer_to_image(camera.frame()?),
        ScanProgress::single_code(),
        options.interval,
        &ScanDisplay::from_no_preview(options.no_preview),
        shutdown,
        |content, _| Ok(read_text(content, &parse)),
    )
    .await?;
    camera.stop_stream()?;
    Ok(value)
}

/// Parses the text of a QR code, and erases the text.
fn read_text<T, E: std::fmt::Display>(
    content: String,
    parse: impl Fn(&str) -> Result<T, E>,
) -> CodeResult<T> {
    match parse(Zeroizing::new(content).as_str()) {
        Ok(value) => CodeResult::Complete(value),
        Err(e) => CodeResult::Rejected(e.to_string()),
    }
}

/// What a scan does after it read the text of a QR code.
enum CodeResult<T> {
    /// The scan is complete.
    Complete(T),
    /// The scan needs another code.
    KeepScanning,
    /// The scan shows this reason and needs another code.
    Rejected(String),
}

/// Reads frames on a fixed interval until `read_code` completes the scan.
///
/// Preconditions: `interval_ms` is not zero.
///
/// Inputs: `next_frame` captures a frame; `progress` is the state to start from; `interval_ms`
/// is the time between frames in milliseconds; `display` shows the progress; `shutdown` tells
/// the scan to stop; `read_code` gets the text of each QR code that a frame shows, in lower
/// case, and can change the progress.
///
/// Outputs: the value of [`CodeResult::Complete`], or `None` if a shutdown was requested first.
/// The errors of `next_frame` and `read_code` end the scan. A code that cannot be decoded does
/// not.
///
/// Side effects: those of `next_frame`, `display` and `read_code`.
async fn scan_frames<T>(
    mut next_frame: impl FnMut() -> anyhow::Result<image::RgbImage>,
    mut progress: ScanProgress,
    interval_ms: u64,
    display: &ScanDisplay,
    shutdown: &mut ShutdownListener,
    mut read_code: impl FnMut(String, &mut ScanProgress) -> anyhow::Result<CodeResult<T>>,
) -> anyhow::Result<Option<T>> {
    let mut interval = tokio::time::interval(Duration::from_millis(interval_ms));

    loop {
        interval.tick().await;

        if shutdown.requested() {
            return Ok(None);
        }

        let frame = next_frame()?;
        let (detected, result) = match detect_qr(&frame) {
            Ok((detected, Some(content))) => (detected, read_code(content, &mut progress)?),
            Ok((detected, None)) => (detected, CodeResult::KeepScanning),
            Err(e) => (
                false,
                CodeResult::Rejected(format!("Error while detecting grids: {e}")),
            ),
        };
        let complete = match result {
            CodeResult::Complete(value) => Some(value),
            CodeResult::KeepScanning => None,
            CodeResult::Rejected(reason) => {
                // The same code is usually in view for many frames.
                if matches!(display, ScanDisplay::Plain) && progress.last_status != reason {
                    eprintln!("{reason}");
                }
                progress.last_status = reason;
                None
            }
        };

        match display {
            ScanDisplay::Preview => render_preview(&frame, detected, &progress),
            ScanDisplay::Plain => {}
            #[cfg(feature = "tui")]
            ScanDisplay::Tui(handle) => handle.update(frame, detected, progress.clone()),
        }

        if complete.is_some() {
            return Ok(complete);
        }
    }
}

/// Tries to find and decode a single QR code in a captured camera frame. `Ok((true, Some(_)))`
/// means a code was found and decoded; `Ok((false, None))` means no code was found this frame
/// (normal -- most ticks won't have one, e.g. while a device is still on a review screen);
/// `Err` means a code was found but failed to decode (a corrupted/partial read). Shared by
/// `from-qr`, `from-qr-batch`, and `batch-sign`'s scan phase.
///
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
    /// Whether the scan needs only one code, which has no fragments.
    single_code: bool,
    /// `(recovered, total)` source fragments, once the first multi-part frame is accepted.
    fragments: Option<(usize, usize)>,
    frames_seen: usize,
    last_status: String,
}

impl ScanProgress {
    /// The start of a scan that needs only one code.
    fn single_code() -> Self {
        ScanProgress {
            single_code: true,
            ..ScanProgress::default()
        }
    }

    /// Describes how far the scan is.
    fn summary(&self) -> String {
        if self.single_code {
            "Looking for one QR code".to_string()
        } else {
            format!(
                "{}   |   matching frames read: {}",
                self.fragments_summary(),
                self.frames_seen,
            )
        }
    }

    /// Tells the user what to hold in front of the camera.
    fn hint(&self) -> &'static str {
        if self.single_code {
            "no -- hold the QR code so that it fills the frame, and keep it still"
        } else {
            "no -- hold the signer so that it fills the frame, and keep it still"
        }
    }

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

    let _ = writeln!(out, "{}", progress.summary());
    let _ = writeln!(
        out,
        "QR detected: {}   |   {}",
        if qr_detected { "yes" } else { progress.hint() },
        progress.last_status,
    );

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
    // raw-YUYV path, which would misread compressed bytes as pixels.
    if buffer.source_frame_format() == FrameFormat::MJPEG {
        return Ok(image::load_from_memory(buffer.buffer())?.to_rgb8());
    }

    let Resolution {
        width_x: width,
        height_y: height,
    } = buffer.resolution();
    let mut image_buffer = image::ImageBuffer::<image::Rgb<u8>, Vec<u8>>::new(width, height);
    let data = buffer.buffer();

    for (y, chunk) in data
        .chunks_exact((width * 2) as usize)
        .enumerate()
        .take(height as usize)
    {
        for (x, pixel) in chunk.as_chunks::<4>().0.iter().enumerate() {
            // `FrameFormat::YUYV` is packed 4:2:2 in Y0 U Y1 V byte order (the fourcc's own
            // name), not U Y0 V Y1 (UYVY) -- confirmed against a real capture, where reading
            // this as UYVY pinned red and blue to 0 in every frame.
            let [y1, u, y2, v] = pixel.map(f32::from);
            let x = (x * 2) as u32;
            image_buffer.put_pixel(x, y as u32, yuv_to_rgb(y1, u, v));
            image_buffer.put_pixel(x + 1, y as u32, yuv_to_rgb(y2, u, v));
        }
    }

    Ok(image_buffer)
}

//YUV to RGB conversion BT.709
fn yuv_to_rgb(y: f32, u: f32, v: f32) -> image::Rgb<u8> {
    let r = y + 1.5748 * (v - 128.0);
    let g = y - 0.1873 * (u - 128.0) - 0.4681 * (v - 128.0);
    let b = y + 1.8556 * (u - 128.0);

    image::Rgb([r as u8, g as u8, b as u8])
}

#[cfg(test)]
mod tests {
    use qrcode::QrCode;
    use sapling::zip32::ExtendedSpendingKey;
    use secrecy::ExposeSecret as _;
    use zcash_protocol::consensus::NetworkType;

    use super::*;
    use crate::sapling_key::{decode_sapling_key, encode_sapling_key};

    const UR_ZCASH_PCZT: &str = "ur:zcash-pczt";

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

    /// Scans `frames` for one Sapling spending key, and returns what the scan found and the number
    /// of frames that it read.
    async fn scan_for_key(
        frames: Vec<image::RgbImage>,
    ) -> (
        anyhow::Result<Option<(NetworkType, ExtendedSpendingKey)>>,
        usize,
    ) {
        let mut read = 0;
        let mut frames = frames.into_iter();
        let result = scan_frames(
            || {
                read += 1;
                frames.next().ok_or_else(|| anyhow!("no more frames"))
            },
            ScanProgress::single_code(),
            1,
            &ScanDisplay::Plain,
            &mut ShutdownListener::new(),
            |content, _| Ok(read_text(content, decode_sapling_key)),
        )
        .await;
        (result, read)
    }

    #[tokio::test]
    async fn a_scan_reads_a_sapling_key_after_other_codes() {
        let key = ExtendedSpendingKey::master(&[7; 32]).unwrap();
        let encoded = encode_sapling_key(NetworkType::Main, &key);
        let frame = |text: &str| signer_frame(text, 5.0, 230, 0.8);
        let wall = image::ImageBuffer::from_pixel(1920, 1080, image::Rgb([225u8, 225, 225]));
        // Bech32 allows a text in upper case, which makes a smaller code.
        for text in [
            encoded.expose_secret().clone(),
            encoded.expose_secret().to_ascii_uppercase(),
        ] {
            let frames = vec![
                wall.clone(),
                frame("another text"),
                frame(&text),
                wall.clone(),
            ];
            let (result, read) = scan_for_key(frames).await;
            assert!(result.unwrap() == Some((NetworkType::Main, key.clone())));
            assert_eq!(read, 3);
        }
    }

    #[tokio::test]
    async fn a_scan_without_a_key_ends_with_the_error_of_the_camera() {
        let frames = vec![signer_frame("another text", 5.0, 230, 0.8)];
        let (result, read) = scan_for_key(frames).await;
        assert_eq!(result.unwrap_err().to_string(), "no more frames");
        assert_eq!(read, 2);
    }

    #[test]
    fn a_refused_code_does_not_show_its_text() {
        let secret = "wine gesture someone salmon deposit fit";
        match read_text(secret.to_string(), decode_sapling_key) {
            CodeResult::Rejected(reason) => assert!(
                secret.split(' ').all(|word| !reason.contains(word)),
                "{reason}"
            ),
            _ => panic!("the text is not a key"),
        }
    }

    #[tokio::test]
    async fn a_scan_for_a_ur_reads_every_part() {
        let message = [7u8; 300];
        let mut encoder = ur::Encoder::new(&message, 120, "zcash-pczt").unwrap();
        let parts = (0..encoder.fragment_count())
            .map(|_| encoder.next_part().unwrap())
            .collect::<Vec<_>>();
        assert!(parts.len() > 1);
        let mut frames = ["another text".to_string()]
            .iter()
            .chain(&parts)
            .map(|text| signer_frame(text, 5.0, 230, 0.8))
            .collect::<Vec<_>>()
            .into_iter();
        let found = scan_for_ur(
            || frames.next().ok_or_else(|| anyhow!("no more frames")),
            UR_ZCASH_PCZT,
            1,
            &ScanDisplay::Plain,
            &mut ShutdownListener::new(),
        )
        .await
        .unwrap();
        assert!(matches!(found, ScanOutcome::Complete(bytes) if bytes == message));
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
}
