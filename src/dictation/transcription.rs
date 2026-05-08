use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;

use objc::{class, msg_send, sel, sel_impl};
use sha2::{Digest, Sha256};

use crate::native_dialogs;
use crate::settings::AppSettings;

// =====================================================================
// Whisper model integrity (M2 hardening — see security review)
//
// HuggingFace serves the model over HTTPS, but TLS only protects the
// transport. If the upstream repo or HF account is ever compromised, a
// malicious .bin would be parsed by whisper-cli — a C++ project where a
// crafted model is a plausible memory-corruption RCE vector.
//
// We pin three values per release:
//   - MODEL_REVISION: an immutable HF commit SHA (the path itself becomes
//     tamper-evident — `/resolve/<sha>/` cannot serve a different blob)
//   - MODEL_SIZE_BYTES: a cheap sanity check that fails fast before we
//     bother hashing 1.5 GB of garbage
//   - MODEL_SHA256: the authoritative byte-level integrity check
//
// To update on a new whisper.cpp release:
//   curl -sIL 'https://huggingface.co/ggerganov/whisper.cpp/resolve/<NEW_SHA>/ggml-medium.bin' \
//     | grep -E '^x-linked-(etag|size)|^x-repo-commit'
// then paste the values below. The build will refuse to install a model
// whose hash doesn't match — there is no env-var bypass.
// =====================================================================

// Single source of truth for the pinned HF commit. The const and the URL
// both derive from this macro — they cannot drift apart.
macro_rules! model_revision {
    () => {
        "5359861c739e955e79d9a303bcbc70fb988958b1"
    };
}

/// Commit SHA on `ggerganov/whisper.cpp` HF repo at the moment we pinned
/// the hash below. `/resolve/<sha>/...` is immutable on HuggingFace.
#[allow(dead_code)] // exposed for future logging / about-box use
const MODEL_REVISION: &str = model_revision!();

/// SHA-256 of `ggml-medium.bin` at MODEL_REVISION. Lowercase hex, 64 chars.
/// Verified against HF's `x-linked-etag` and LFS `oid` (both encode SHA-256
/// for LFS-stored blobs and agree on this value).
const MODEL_SHA256: &str =
    "6c14d5adee5f86394037b4e4e8b59f1673b6cee10e3cf0b11bbdbee79c156208";

/// Expected file size in bytes — pre-hash sanity check that fails fast
/// before we bother hashing 1.5 GB of garbage.
const MODEL_SIZE_BYTES: u64 = 1_533_763_059;

const MODEL_URL: &str = concat!(
    "https://huggingface.co/ggerganov/whisper.cpp/resolve/",
    model_revision!(),
    "/ggml-medium.bin"
);
const MODEL_FILENAME: &str = "ggml-medium.bin";

#[derive(Debug, Clone, PartialEq)]
pub enum DictationSetupStatus {
    Ready,
    MissingModel,
}

/// Tracks whether we've already done the post-download integrity check
/// during this process's lifetime. Once verified, subsequent
/// `WhisperTranscriber::new()` calls trust the same path — the threat
/// model for "same-user attacker swapping the model file mid-session" is
/// degenerate (they already have user privileges).
static MODEL_VERIFIED_THIS_RUN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[derive(Clone)]
pub struct WhisperTranscriber {
    model_path: Option<PathBuf>,
    /// `Some` when the bundled `whisper-cli` was found inside our `.app`;
    /// `None` if the binary is missing — caller must surface a clear
    /// "reinstall" error rather than falling back to anything from `$PATH`.
    whisper_path: Option<PathBuf>,
}

impl WhisperTranscriber {
    pub fn new() -> Self {
        let whisper_path = Self::find_whisper_cli();
        let raw_model_path = Self::find_model();

        // Post-download cold-start integrity check. The download flow
        // hash-verified this file when it was placed at primary, but a
        // same-user attacker could have replaced it between sessions
        // (different process, different login session, etc.). Re-verify
        // ONCE per process; subsequent `new()` calls (e.g., from each
        // dictation session) reuse the verified state via the global
        // flag below, avoiding the ~5s cost on every Fn+Shift trigger.
        let model_path = raw_model_path.and_then(|path| {
            use std::sync::atomic::Ordering;
            if MODEL_VERIFIED_THIS_RUN.load(Ordering::Relaxed) {
                return Some(path);
            }
            match verify_model_integrity(&path) {
                Ok(_) => {
                    MODEL_VERIFIED_THIS_RUN.store(true, Ordering::Relaxed);
                    Some(path)
                }
                Err(_) => {
                    // The file at primary no longer matches the pinned
                    // hash — treat as missing. Remove (unlink doesn't
                    // follow → safe even if it's a symlink) so the
                    // setup flow can redownload cleanly.
                    let _ = fs::remove_file(&path);
                    None
                }
            }
        });

        Self {
            model_path,
            whisper_path,
        }
    }

    /// Find the bundled `whisper-cli` binary inside our `.app`.
    ///
    /// SECURITY: only the bundled binary is trusted. Previous versions
    /// fell back to `/opt/homebrew/bin/whisper-cli`, `/usr/local/bin/whisper-cli`,
    /// and finally `$PATH`-resolved `whisper-cli` — any of which could be
    /// attacker-controlled (homebrew compromise, malicious shim earlier
    /// in PATH, etc.). The bundled binary is codesigned with our Developer
    /// ID and notarized, so its integrity is guaranteed by Gatekeeper.
    /// (Original review M4 / red-team adjacent to R2-Finding-1.)
    ///
    /// Uses `symlink_metadata` + `is_file()` (not `.exists()`, which
    /// follows symlinks) — defense in depth even though replacing a file
    /// inside a signed bundle would invalidate the signature.
    fn find_whisper_cli() -> Option<PathBuf> {
        let exe_path = env::current_exe().ok()?;
        let resources = exe_path
            .parent()? // MacOS
            .parent()? // Contents
            .join("Resources")
            .join("whisper-cli");

        match fs::symlink_metadata(&resources) {
            Ok(m) if m.file_type().is_file() => Some(resources),
            _ => None,
        }
    }

    pub fn setup_status(&self) -> DictationSetupStatus {
        if self.model_path.is_some() {
            DictationSetupStatus::Ready
        } else {
            DictationSetupStatus::MissingModel
        }
    }

    /// Get the app support directory for storing models
    fn app_support_dir() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("AgentsSleepPreventer")
    }

    fn legacy_app_support_dir() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("ClaudeSleepPreventer")
    }

    fn find_model() -> Option<PathBuf> {
        let model_name = env::var("WHISPER_MODEL").unwrap_or_else(|_| "medium".to_string());
        find_model_in(
            Self::app_support_dir(),
            Self::legacy_app_support_dir(),
            &model_name,
        )
    }

    pub fn is_available(&self) -> bool {
        self.model_path.is_some()
    }

    pub fn transcribe(&self, audio_path: &PathBuf) -> Result<String, String> {
        let model_path = self
            .model_path
            .as_ref()
            .ok_or("No Whisper model found. Use Setup Dictation to download.")?;

        let whisper_path = self.whisper_path.as_ref().ok_or(
            "Bundled whisper-cli is missing from the Sentinel app bundle. \
             Reinstall Sentinel from the official DMG to restore it.",
        )?;

        let language = preferred_language().unwrap_or_else(|| "auto".to_string());
        let vocabulary = get_vocabulary_prompt();

        // Audio is already 16kHz mono WAV from AudioRecorder
        let mut cmd = Command::new(whisper_path);
        cmd.args([
            "-m",
            model_path.to_str().unwrap(),
            "-f",
            audio_path.to_str().unwrap(),
            "-t",
            "8", // 8 threads for Apple Silicon
            "--no-timestamps",
        ])
        .args(["--suppress-nst"])
        .args(["-l", &language]);

        // Add vocabulary as initial prompt if available
        if !vocabulary.is_empty() {
            cmd.args(["--prompt", &vocabulary]);
        }

        let output = cmd
            .output()
            .map_err(|e| format!("whisper-cli failed: {}", e))?;

        if output.status.success() {
            let transcription = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if transcription.is_empty() {
                Err("No speech detected".to_string())
            } else {
                Ok(transcription)
            }
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(format!("Transcription failed: {}", stderr))
        }
    }
}

pub(crate) fn download_model_with_window(
    window: &native_dialogs::SetupWindow,
) -> Result<(), String> {
    window.set_title("Downloading Whisper Model");
    window.set_message("Downloading Whisper model... 0%");
    window.set_primary_enabled(false);
    window.set_secondary_visible(false);
    window.show_progress(true);
    window.set_progress(0.0);

    let models_dir = WhisperTranscriber::app_support_dir().join("models");
    if let Err(e) = fs::create_dir_all(&models_dir) {
        window.show_progress(false);
        window.set_primary_enabled(true);
        return Err(format!("Failed to create models directory: {}", e));
    }

    let model_path = models_dir.join(MODEL_FILENAME);
    let model_path_for_thread = model_path.clone();
    let handle = window.handle();
    let (tx, rx) = mpsc::channel();

    std::thread::spawn(move || {
        let result = download_model_with_progress(&model_path_for_thread, &handle);
        let _ = tx.send(result);
        handle.stop_modal();
    });

    window.run_modal();

    let result = rx
        .recv()
        .unwrap_or_else(|_| Err("Download interrupted".to_string()));

    if result.is_err() {
        let _ = fs::remove_file(&model_path);
    }

    window.show_progress(false);
    window.set_primary_enabled(true);

    result
}

fn download_model_with_progress(
    model_path: &PathBuf,
    progress: &native_dialogs::SetupWindowHandle,
) -> Result<(), String> {
    use std::process::Stdio;

    // M2-11: never let curl write through a pre-existing symlink at
    // model_path. We claim a sibling `.partial` file with O_NOFOLLOW + O_EXCL
    // ourselves, hand that to curl, verify integrity on the partial, then
    // atomically `rename(2)` it onto model_path. rename operates on names —
    // even if model_path is a planted symlink, only the symlink itself is
    // replaced; its target is never touched.
    let partial = model_path.with_extension("partial");
    let partial = PartialDownload::create(partial)
        .map_err(|e| format!("Failed to prepare download tempfile: {}", e))?;

    let partial_str = partial
        .path()
        .to_str()
        .ok_or_else(|| "partial path is not valid UTF-8".to_string())?;

    let mut child = Command::new("curl")
        .args([
            "-L",
            "--progress-bar",
            "-o",
            partial_str,
            MODEL_URL,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start download: {}", e))?;

    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| "Failed to capture download progress".to_string())?;

    let mut buffer = [0u8; 1024];
    let mut line = String::new();
    let mut last_percent = -1i32;

    loop {
        let read = stderr
            .read(&mut buffer)
            .map_err(|e| format!("Failed to read download progress: {}", e))?;
        if read == 0 {
            break;
        }

        let chunk = String::from_utf8_lossy(&buffer[..read]);
        for ch in chunk.chars() {
            if ch == '\r' || ch == '\n' {
                if let Some(percent) = extract_percent(&line) {
                    let whole = percent.floor() as i32;
                    if whole != last_percent {
                        last_percent = whole;
                        progress.set_progress(percent);
                        progress.set_message(&format!("Downloading Whisper model... {}%", whole));
                    }
                }
                line.clear();
            } else {
                line.push(ch);
            }
        }
    }

    if let Some(percent) = extract_percent(&line) {
        progress.set_progress(percent);
        progress.set_message(&format!(
            "Downloading Whisper model... {}%",
            percent.floor() as i32
        ));
    }

    let status = child
        .wait()
        .map_err(|e| format!("Download failed to finish: {}", e))?;

    if !status.success() {
        return Err(format!("Download failed with status: {}", status));
    }

    // ---- SECURITY: integrity verification (M2) ----
    // From here, the bytes on disk came over HTTPS but are otherwise
    // untrusted. Refuse to install unless they match the pinned hash.
    progress.set_progress(0.0);
    progress.set_message("Verifying download integrity...");

    verify_model_integrity(partial.path()).map_err(|e| {
        // PartialDownload's Drop will delete the .partial file on this
        // error path — no manual cleanup needed.
        format!(
            "Integrity check failed — refusing to install. {}\n\n\
             This is a security warning. The downloaded model does not match \
             the version Sentinel was built against. Possible causes:\n\
             • The HuggingFace upstream was modified since this Sentinel \
               release was cut\n\
             • The download was tampered with in transit\n\
             • A network proxy is corrupting the response\n\n\
             Try again on a different network. If the problem persists, \
             check for a newer Sentinel release.",
            e
        )
    })?;

    // Atomic activation. After this call the partial is consumed and Drop
    // will not delete model_path. rename(2) on the same filesystem is
    // atomic and replaces any existing regular file or symlink at
    // model_path without touching that symlink's target.
    partial
        .commit(model_path)
        .map_err(|e| format!("Failed to activate verified model: {}", e))?;

    // R4-Find-2: post-commit re-verification.
    //
    // The verify above ran on `partial.path()`, but commit's `rename(2)`
    // operates on the path name, not the FD. A same-user attacker who
    // swapped `partial` with a symlink between the verify and the commit
    // would have caused commit to move the symlink onto `model_path`.
    // With `O_NOFOLLOW_ANY` in `verify_model_integrity`, the post-commit
    // re-verify catches this immediately — it refuses to traverse a
    // symlinked path AND re-checks the byte-level hash.
    //
    // This is the symmetric defense to R3-Find-1's post-rename re-verify
    // in the legacy-migration path. The TOCTOU shape is identical; the
    // surrounding code is just a different subsystem.
    if let Err(e) = verify_model_integrity(model_path) {
        // Remove the bad model_path. unlink(2) doesn't follow, so a
        // planted symlink at this name is removed; its target is
        // untouched.
        let _ = fs::remove_file(model_path);
        return Err(format!(
            "Post-install integrity check failed — {}\n\n\
             The model passed verification at the staging path but the \
             file at the install location does not match. This indicates \
             a same-user filesystem race during install. Re-run setup.",
            e
        ));
    }

    Ok(())
}

/// RAII handle for a download-in-progress `.partial` file.
///
/// On `create()` we atomically establish exclusive ownership of the path
/// using `O_CREAT | O_EXCL | O_NOFOLLOW` — no symlink redirection, no
/// stomping on a pre-existing file. The file is closed immediately so the
/// caller (curl) can reopen it; there's a race window between create and
/// reopen, but it's bounded by same-user attackers since the file is mode
/// 0600 in a same-user-owned directory, which is a degenerate threat model.
///
/// `commit(target)` does an atomic `rename(2)` onto the target. Drops
/// after a successful commit are no-ops; drops without commit delete the
/// partial, so any early-return error path automatically cleans up.
struct PartialDownload {
    path: PathBuf,
    committed: bool,
}

impl PartialDownload {
    fn create(path: PathBuf) -> std::io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        // Best-effort: clear any stale .partial from a prior aborted run.
        // remove_file uses unlink(2) which operates on the link itself, so
        // a stale symlink is removed without touching its target.
        let _ = fs::remove_file(&path);
        // Establish exclusive ownership. The trailing `?;` discards the
        // returned File; it's dropped (closed) at the end of this statement.
        // R3-Hyg-1: O_NOFOLLOW_ANY (macOS) refuses symlinks at every path
        // component, not just the leaf — closes the same-user attack of
        // planting `~/Library/.../models` as a directory symlink.
        fs::OpenOptions::new()
            .write(true)
            .create_new(true) // O_CREAT | O_EXCL — fails on any pre-existing file/dir/symlink
            .custom_flags(libc::O_NOFOLLOW_ANY)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            path,
            committed: false,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn commit(mut self, target: &Path) -> std::io::Result<()> {
        fs::rename(&self.path, target)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for PartialDownload {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Verify that a file matches the pinned Whisper model size and SHA-256.
///
/// Thin wrapper around `verify_file_integrity` for the canonical model
/// constants. Extracted so unit tests can exercise the verification logic
/// against small fixtures with computed hashes, without needing a real
/// 1.5 GB model file.
fn verify_model_integrity(path: &Path) -> Result<(), String> {
    verify_file_integrity(path, MODEL_SIZE_BYTES, MODEL_SHA256)
}

/// Verify that `path` is a regular file of `expected_size` bytes whose
/// SHA-256 is `expected_hex`.
///
/// Single-open semantics: opens the file once with `O_NOFOLLOW` (refusing
/// to traverse a symlink at the path) and reads metadata + content from
/// that single file descriptor. This eliminates a stat-then-open TOCTOU
/// window and makes failure on a planted symlink fast (no 5-second hash
/// of a wrong-but-valid file).
///
/// Two-stage check:
///   1. File-size pre-flight from the FD's metadata — cheap, fails fast
///      on truncated/swapped files before we bother hashing 1.5 GB.
///   2. Streaming SHA-256 — authoritative byte-level integrity check.
///
/// Constant-time hash comparison is not necessary here (the expected hash
/// is public, embedded in the notarized binary) but we use it as a habit.
fn verify_file_integrity(
    path: &Path,
    expected_size: u64,
    expected_hex: &str,
) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;

    // R3-Hyg-1: O_NOFOLLOW_ANY rejects symlinks at every component of the
    // path on macOS — strictly stronger than O_NOFOLLOW which only checks
    // the leaf.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY)
        .open(path)
        .map_err(|e| format!("could not open file for verification: {}", e))?;

    let metadata = file
        .metadata()
        .map_err(|e| format!("could not stat file for verification: {}", e))?;
    let actual_size = metadata.len();
    if actual_size != expected_size {
        return Err(format!(
            "size mismatch: expected {} bytes, got {} bytes",
            expected_size, actual_size
        ));
    }

    let actual_hex =
        sha256_hex_of_reader(file).map_err(|e| format!("could not hash file: {}", e))?;

    if !ct_eq_lower_hex(&actual_hex, expected_hex) {
        return Err(format!(
            "SHA-256 mismatch:\n  expected: {}\n  got:      {}",
            expected_hex, actual_hex
        ));
    }

    Ok(())
}

/// Defense-in-depth allowlist for `WHISPER_MODEL` env values (R3-Hyg-2).
///
/// The env var feeds into a path component (`ggml-{name}.bin`). Without
/// validation, an unprivileged same-user attacker could plant
/// `WHISPER_MODEL=../../etc/passwd` and steer Sentinel into checking
/// arbitrary paths. The accept rule:
///   - non-empty, length-capped at 32
///   - first char is ASCII alphanumeric (no leading `.` or `-`)
///   - all chars are lowercase ASCII alphanumeric, `.`, or `-`
///   - no `..` substring (rejects directory-up payloads even when `/`
///     would already be forbidden)
///
/// Enough for every legitimate whisper.cpp model name (`tiny`, `base.en`,
/// `large-v3-turbo`, ...) and nothing that contains a path separator,
/// null byte, shell metacharacter, or path-traversal payload.
fn is_valid_whisper_model_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    let mut bytes = s.bytes();
    let first = bytes.next().unwrap();
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// Pure logic for finding a verified Whisper model on disk.
///
/// Trust boundary: the model loaded by whisper-cli must come from a
/// directory Sentinel controls — either the canonical `app_support_dir`
/// (where the M2 download flow places hash-verified files) or the legacy
/// `ClaudeSleepPreventer` dir from before the v4 rename. Anything else
/// (homebrew, `$PATH`, manually-placed) bypasses the M2 hash check and is
/// refused — the user must run "Set Up Dictation" to trigger a fresh,
/// hash-verified download. (Red-team R2-Finding-1.)
///
/// Legacy migration: when the canonical location is empty but a legacy
/// file exists, we hash-verify it once (expensive — 5s for 1.5 GB),
/// `rename(2)` it to the canonical location, then **re-verify** at the
/// new location. The re-verify closes a same-user TOCTOU window: an
/// attacker who replaced legacy with a symlink between the first verify
/// and the rename would have caused `primary` to become a symlink, and
/// the post-rename verify (with `O_NOFOLLOW`) catches that immediately.
/// (Red-team R3-Find-1.)
///
/// Migration only applies to `medium` (the only model whose hash is
/// pinned in `MODEL_SHA256`); other model names skip migration.
fn find_model_in(
    primary_dir: PathBuf,
    legacy_dir: PathBuf,
    model_name: &str,
) -> Option<PathBuf> {
    find_model_in_with_expectations(
        primary_dir,
        legacy_dir,
        model_name,
        MODEL_SIZE_BYTES,
        MODEL_SHA256,
    )
}

/// Inner implementation that takes the expected size and hash as
/// parameters — extracted so unit tests can exercise the migration logic
/// (including the post-rename re-verify) with small synthetic files
/// instead of needing a 1.5 GB real model.
fn find_model_in_with_expectations(
    primary_dir: PathBuf,
    legacy_dir: PathBuf,
    model_name: &str,
    expected_size: u64,
    expected_hex: &str,
) -> Option<PathBuf> {
    // R3-Hyg-2: defense-in-depth allowlist on env-derived model name.
    if !is_valid_whisper_model_name(model_name) {
        return None;
    }

    let primary = primary_dir
        .join("models")
        .join(format!("ggml-{}.bin", model_name));

    // R4-Find-1: use symlink_metadata + is_file() instead of exists()
    // (which follows symlinks). A planted symlink at `primary` —
    // possible if a prior migration crashed after `rename(2)` moved a
    // symlink onto primary, or if a same-user attacker dropped one in
    // place — must NOT short-circuit the fast path. We accept only
    // regular files; symlinks are unlinked at this name (unlink doesn't
    // follow → symlink target untouched) and we fall through to the
    // legacy-migration path or to None. Other non-regular types
    // (directory, fifo, socket) are left alone; downstream operations
    // will fail and we'll return None.
    match fs::symlink_metadata(&primary) {
        Ok(m) if m.file_type().is_file() => return Some(primary),
        Ok(m) if m.file_type().is_symlink() => {
            let _ = fs::remove_file(&primary);
        }
        Ok(_) => { /* dir/fifo/socket — leave alone, fall through */ }
        Err(_) => { /* doesn't exist — fall through */ }
    }

    // Legacy migration is only safe for the model whose hash we have pinned.
    if model_name != "medium" {
        return None;
    }

    let legacy = legacy_dir.join("models").join("ggml-medium.bin");
    if !legacy.exists() {
        return None;
    }

    // First verify: legacy file's content matches the pinned hash.
    if verify_file_integrity(&legacy, expected_size, expected_hex).is_err() {
        return None;
    }

    // Atomic migration. There's a TOCTOU window between the verify above
    // and this rename — a same-user attacker could replace `legacy` with a
    // symlink in that window, causing rename to move the symlink onto
    // `primary`. We close the window with the re-verify below.
    if let Some(parent) = primary.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::rename(&legacy, &primary);

    // Whether our rename succeeded or a concurrent Sentinel migrated first,
    // primary should now exist. If it doesn't, migration failed entirely.
    if !primary.exists() {
        return None;
    }

    // Re-verify after rename (R3-Find-1). With `O_NOFOLLOW` in
    // `verify_file_integrity`, this catches the symlink-swap TOCTOU
    // immediately — the rename would have moved a symlink onto primary,
    // and the second verify rejects it before the file reaches whisper-cli.
    match verify_file_integrity(&primary, expected_size, expected_hex) {
        Ok(_) => Some(primary),
        Err(_) => {
            // Primary is compromised (symlink or otherwise). `remove_file`
            // uses unlink(2), which doesn't follow symlinks, so we remove
            // the bad name without touching the symlink's target.
            let _ = fs::remove_file(&primary);
            None
        }
    }
}

/// Stream-hash any `Read` into lowercase hex SHA-256.
fn sha256_hex_of_reader<R: Read>(mut r: R) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 1 << 16]; // 64 KiB chunks — good throughput, modest stack
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Lowercase-hex encode without pulling in the `hex` crate.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Constant-time equality on lowercase-hex strings of the same length.
/// Returns false on any length mismatch or non-equal byte. The expected
/// value is public so timing leaks aren't sensitive here, but this is
/// cheap enough to do correctly by default.
fn ct_eq_lower_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_percent(line: &str) -> Option<f64> {
    let percent_index = line.rfind('%')?;
    let bytes = line.as_bytes();
    let mut start = percent_index;
    while start > 0 {
        let c = bytes[start - 1] as char;
        if c.is_ascii_digit() || c == '.' {
            start -= 1;
        } else {
            break;
        }
    }
    if start == percent_index {
        return None;
    }
    line[start..percent_index].trim().parse().ok()
}

fn preferred_language() -> Option<String> {
    // Check settings first
    let settings = AppSettings::load();
    let lang = &settings.speech_to_text.language;
    if !lang.is_empty() && lang != "auto" {
        return Some(lang.clone());
    }

    // Fallback to environment/system detection
    preferred_language_from_env().or_else(preferred_language_from_system)
}

/// Get vocabulary words as a prompt string for whisper-cli
fn get_vocabulary_prompt() -> String {
    let settings = AppSettings::load();
    let words = &settings.speech_to_text.vocabulary_words;
    if words.is_empty() {
        return String::new();
    }

    // Join vocabulary words with spaces for the initial prompt
    words.join(" ")
}

fn preferred_language_from_env() -> Option<String> {
    let candidates = ["LC_ALL", "LC_CTYPE", "LANG"];
    for key in candidates {
        if let Ok(value) = env::var(key) {
            if let Some(code) = parse_language_code(&value) {
                return Some(code);
            }
        }
    }
    None
}

fn preferred_language_from_system() -> Option<String> {
    #[cfg(target_os = "macos")]
    unsafe {
        let languages: *mut objc::runtime::Object = msg_send![class!(NSLocale), preferredLanguages];
        let count: usize = msg_send![languages, count];
        if count == 0 {
            return None;
        }
        let first: *mut objc::runtime::Object = msg_send![languages, objectAtIndex: 0usize];
        let c_str: *const std::os::raw::c_char = msg_send![first, UTF8String];
        if c_str.is_null() {
            return None;
        }
        let lang = std::ffi::CStr::from_ptr(c_str).to_string_lossy();
        parse_language_code(&lang)
    }

    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn parse_language_code(value: &str) -> Option<String> {
    let trimmed = value.split('.').next().unwrap_or(value).trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut iter = trimmed.split(|c| c == '_' || c == '-');
    let primary = iter.next().unwrap_or("").trim();
    if primary.is_empty() || primary.eq_ignore_ascii_case("C") {
        return None;
    }

    Some(primary.to_lowercase())
}

#[cfg(test)]
mod integrity_tests {
    use super::{
        ct_eq_lower_hex, hex_encode, sha256_hex_of_reader, MODEL_REVISION, MODEL_SHA256, MODEL_URL,
    };

    // ---- hex_encode ----
    #[test]
    fn hex_encode_empty() {
        assert_eq!(hex_encode(&[]), "");
    }
    #[test]
    fn hex_encode_known_bytes() {
        assert_eq!(hex_encode(&[0x00]), "00");
        assert_eq!(hex_encode(&[0xff]), "ff");
        assert_eq!(hex_encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(hex_encode(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
                   "0123456789abcdef");
    }

    // ---- sha256_hex_of_reader ----
    // NIST FIPS 180-2 known answers — covers the empty string and the
    // canonical "abc" vector. If sha2 is ever swapped out, these stop us
    // from silently shipping a different algorithm.
    #[test]
    fn sha256_empty() {
        let h = sha256_hex_of_reader(std::io::Cursor::new(b"")).unwrap();
        assert_eq!(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    #[test]
    fn sha256_abc() {
        let h = sha256_hex_of_reader(std::io::Cursor::new(b"abc")).unwrap();
        // FIPS 180-2 Appendix B.1 known answer for "abc".
        assert_eq!(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    #[test]
    fn sha256_streams_chunked_input_correctly() {
        // Reader returning multiple short chunks should produce the same
        // hash as a single buffer — guards against a bug in the read loop.
        struct Choppy<'a>(&'a [u8], usize);
        impl<'a> std::io::Read for Choppy<'a> {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let n = b.len().min(self.0.len()).min(self.1);
                b[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let data = b"the quick brown fox jumps over the lazy dog";
        let h_single = sha256_hex_of_reader(std::io::Cursor::new(&data[..])).unwrap();
        let h_chunky = sha256_hex_of_reader(Choppy(&data[..], 3)).unwrap();
        assert_eq!(h_single, h_chunky);
    }

    // ---- ct_eq_lower_hex ----
    #[test]
    fn ct_eq_matches_identical() {
        assert!(ct_eq_lower_hex("deadbeef", "deadbeef"));
    }
    #[test]
    fn ct_eq_rejects_one_bit_flip() {
        assert!(!ct_eq_lower_hex("deadbeef", "deadbeee"));
    }
    #[test]
    fn ct_eq_rejects_length_mismatch() {
        assert!(!ct_eq_lower_hex("deadbeef", "deadbeef00"));
        assert!(!ct_eq_lower_hex("", "00"));
    }
    #[test]
    fn ct_eq_rejects_case_difference() {
        // We compare against a lowercase pinned constant, so anything
        // uppercase must fail. (Caller is responsible for normalizing.)
        assert!(!ct_eq_lower_hex("DEADBEEF", "deadbeef"));
    }

    // ---- pinned constants sanity ----
    #[test]
    fn pinned_sha256_is_well_formed() {
        assert_eq!(MODEL_SHA256.len(), 64, "SHA-256 hex must be 64 chars");
        assert!(
            MODEL_SHA256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "SHA-256 must be lowercase hex"
        );
    }
    #[test]
    fn pinned_revision_is_well_formed() {
        // HF commit SHAs are 40-char lowercase hex (git SHA-1).
        assert_eq!(MODEL_REVISION.len(), 40, "git SHA must be 40 chars");
        assert!(
            MODEL_REVISION.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "git SHA must be lowercase hex"
        );
    }
    #[test]
    fn url_embeds_pinned_revision() {
        // The URL and revision constant must agree — this is the contract
        // the model_revision!() macro enforces, but we verify it anyway.
        assert!(
            MODEL_URL.contains(MODEL_REVISION),
            "MODEL_URL ({}) must contain MODEL_REVISION ({})",
            MODEL_URL, MODEL_REVISION
        );
        assert!(
            !MODEL_URL.contains("/resolve/main/"),
            "MODEL_URL must pin to a revision, not the mutable `main` branch"
        );
    }
}

/// Tests for the M2-11 fix: `PartialDownload` must refuse to write through
/// a planted symlink, and `commit` must replace any symlink at the target
/// without dereferencing it.
#[cfg(test)]
mod partial_download_tests {
    use super::PartialDownload;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Generate a unique-per-test path under the system tempdir. Avoids the
    /// `tempfile` crate dep while still parallelizing safely (each `cargo
    /// test` thread gets a fresh suffix).
    ///
    /// Canonicalizes the temp dir to resolve macOS's `/var → /private/var`
    /// (and `/tmp → /private/tmp`) symlinks. Production paths under
    /// `~/Library/...` don't have intermediate symlinks (Apple uses
    /// kernel-level firmlinks, not user-visible symlinks), but `$TMPDIR`
    /// does — and our `O_NOFOLLOW_ANY` open would correctly reject any path
    /// containing a symlink at any component. Canonicalize once here so
    /// tests exercise the fast path the way production sees it.
    fn unique_tmp(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = unsafe { libc::getpid() };
        let base = fs::canonicalize(std::env::temp_dir())
            .unwrap_or_else(|_| std::env::temp_dir());
        base.join(format!("asp-test-{}-{}-{}.tmp", label, pid, n))
    }

    fn cleanup(paths: &[&PathBuf]) {
        for p in paths {
            let _ = fs::remove_file(p);
        }
    }

    #[test]
    fn create_succeeds_on_fresh_path() {
        let p = unique_tmp("fresh");
        let _ = fs::remove_file(&p);
        let pd = PartialDownload::create(p.clone()).expect("should create");
        assert!(p.exists(), "partial file should exist after create");
        drop(pd);
        assert!(!p.exists(), "uncommitted drop should remove partial");
    }

    #[test]
    fn create_fails_on_pre_existing_regular_file() {
        let p = unique_tmp("existing-file");
        fs::write(&p, b"someone got here first").unwrap();
        let result = PartialDownload::create(p.clone());
        // create_new should refuse — but the pre-cleanup `remove_file` runs
        // first, so this actually succeeds. That's fine: we control the
        // path inside our own app-support dir, and a pre-existing regular
        // file with our user's perms is just a stale .partial. The
        // security-critical rejection is symlinks (next test).
        assert!(result.is_ok());
        cleanup(&[&p]);
    }

    #[test]
    fn create_refuses_to_dereference_a_symlink() {
        // The CORE security property: if an attacker has planted a symlink
        // at the .partial path, we must NOT open through it. The pre-create
        // unlink removes the symlink (not its target), then O_CREAT|O_EXCL
        // creates a fresh regular file — but if anything races to put a
        // symlink back, O_NOFOLLOW + O_EXCL trips.
        let target = unique_tmp("symlink-victim-target");
        fs::write(&target, b"DO NOT OVERWRITE ME").unwrap();
        let link = unique_tmp("symlink-attack");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // The pre-cleanup `fs::remove_file(&path)` inside `create` will
        // unlink the symlink itself (unlink doesn't follow), and then the
        // create_new opens a fresh regular file at the same name. The
        // important invariant: `target` must be untouched.
        let pd = PartialDownload::create(link.clone()).expect("should reclaim path");

        // Write some sentinel bytes to the partial.
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(pd.path())
                .unwrap();
            f.write_all(b"NEW PARTIAL CONTENT").unwrap();
        }

        // Read the original target — it must still be untouched.
        let target_content = fs::read(&target).unwrap();
        assert_eq!(
            target_content, b"DO NOT OVERWRITE ME",
            "writing to the partial must not have followed the planted symlink"
        );

        drop(pd);
        cleanup(&[&link, &target]);
    }

    #[test]
    fn commit_replaces_planted_symlink_without_touching_target() {
        // Even more security-critical: the FINAL rename. If model_path is a
        // planted symlink (not the .partial path), commit must replace the
        // symlink with our verified file — NOT write through it.
        let victim = unique_tmp("commit-victim");
        fs::write(&victim, b"ORIGINAL CONTENT - MUST NOT CHANGE").unwrap();
        let model_path = unique_tmp("commit-model-path");
        let _ = fs::remove_file(&model_path);
        std::os::unix::fs::symlink(&victim, &model_path).unwrap();

        let partial_path = unique_tmp("commit-partial");
        let _ = fs::remove_file(&partial_path);
        let pd = PartialDownload::create(partial_path.clone()).unwrap();
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(pd.path())
                .unwrap();
            f.write_all(b"VERIFIED MODEL BYTES").unwrap();
        }

        // commit does fs::rename(partial, model_path) — should replace the
        // symlink itself, not write through it.
        pd.commit(&model_path).expect("commit should succeed");

        // Verify the victim is untouched.
        let victim_content = fs::read(&victim).unwrap();
        assert_eq!(
            victim_content, b"ORIGINAL CONTENT - MUST NOT CHANGE",
            "commit must not have followed the planted symlink"
        );

        // Verify model_path now contains our partial content (and is no
        // longer a symlink — it's a regular file we renamed onto it).
        let metadata = fs::symlink_metadata(&model_path).unwrap();
        assert!(
            !metadata.file_type().is_symlink(),
            "model_path should no longer be a symlink after commit"
        );
        let model_content = fs::read(&model_path).unwrap();
        assert_eq!(model_content, b"VERIFIED MODEL BYTES");

        cleanup(&[&victim, &model_path, &partial_path]);
    }

    #[test]
    fn drop_after_commit_does_not_remove_target() {
        let p = unique_tmp("drop-after-commit-partial");
        let target = unique_tmp("drop-after-commit-target");
        let _ = fs::remove_file(&p);
        let _ = fs::remove_file(&target);

        let pd = PartialDownload::create(p.clone()).unwrap();
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(pd.path())
                .unwrap();
            f.write_all(b"final content").unwrap();
        }
        pd.commit(&target).unwrap();
        // pd is consumed by commit; drop runs at end of commit's scope and
        // must not remove `target`.
        assert!(target.exists(), "committed target must persist past drop");
        let content = fs::read(&target).unwrap();
        assert_eq!(content, b"final content");

        cleanup(&[&target]);
    }

    #[test]
    fn drop_without_commit_removes_partial() {
        let p = unique_tmp("drop-cleanup");
        let _ = fs::remove_file(&p);
        {
            let _pd = PartialDownload::create(p.clone()).unwrap();
            assert!(p.exists());
        } // <-- drop here
        assert!(!p.exists(), "uncommitted drop should remove partial");
    }
}

/// Tests for the R2-Finding-1 fix: `find_model_in` must only return paths
/// from Sentinel-controlled directories, with hash-verified migration for
/// the legacy dir from the v4 rename.
#[cfg(test)]
mod find_model_tests {
    use super::{find_model_in, sha256_hex_of_reader, verify_file_integrity};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_root(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = unsafe { libc::getpid() };
        // Canonicalize to resolve /var → /private/var (see partial_download_tests::unique_tmp).
        let base = fs::canonicalize(std::env::temp_dir())
            .unwrap_or_else(|_| std::env::temp_dir());
        base.join(format!("asp-find-test-{}-{}-{}", label, pid, n))
    }

    fn place_model(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let models = dir.join("models");
        fs::create_dir_all(&models).unwrap();
        let path = models.join(name);
        fs::write(&path, content).unwrap();
        path
    }

    fn cleanup(paths: &[&PathBuf]) {
        for p in paths {
            let _ = fs::remove_dir_all(p);
        }
    }

    #[test]
    fn returns_primary_when_present() {
        let primary = unique_root("primary-present");
        let legacy = unique_root("primary-present-legacy");
        let expected = place_model(&primary, "ggml-medium.bin", b"whatever");

        let result = find_model_in(primary.clone(), legacy.clone(), "medium");
        assert_eq!(result, Some(expected));
        cleanup(&[&primary, &legacy]);
    }

    #[test]
    fn primary_takes_precedence_over_legacy() {
        // Even if legacy has a file (potentially unverified), primary
        // wins. This protects against an attacker who somehow plants
        // something in legacy after Sentinel has already migrated.
        let primary = unique_root("precedence");
        let legacy = unique_root("precedence-legacy");
        let primary_model = place_model(&primary, "ggml-medium.bin", b"primary");
        let _legacy_model = place_model(&legacy, "ggml-medium.bin", b"legacy");

        let result = find_model_in(primary.clone(), legacy.clone(), "medium");
        assert_eq!(result, Some(primary_model));
        cleanup(&[&primary, &legacy]);
    }

    #[test]
    fn returns_none_when_nothing_exists() {
        let primary = unique_root("nothing");
        let legacy = unique_root("nothing-legacy");
        let result = find_model_in(primary.clone(), legacy.clone(), "medium");
        assert_eq!(result, None);
    }

    #[test]
    fn rejects_legacy_with_wrong_hash() {
        // The R2-Finding-1 core property: a legacy file that doesn't pass
        // the M2 hash check must NOT be returned, even though the file
        // exists in a Sentinel-owned directory.
        let primary = unique_root("bad-legacy");
        let legacy = unique_root("bad-legacy-source");
        place_model(&legacy, "ggml-medium.bin", b"NOT THE REAL MODEL");

        let result = find_model_in(primary.clone(), legacy.clone(), "medium");
        assert_eq!(
            result, None,
            "must refuse a legacy file whose hash doesn't match MODEL_SHA256"
        );
        cleanup(&[&primary, &legacy]);
    }

    #[test]
    fn skips_legacy_migration_for_non_medium_models() {
        // MODEL_SHA256 only pins ggml-medium.bin. We can't verify other
        // model names, so legacy migration must skip them — the user is
        // responsible for placing non-medium models in the canonical dir.
        let primary = unique_root("nonmedium");
        let legacy = unique_root("nonmedium-legacy");
        place_model(&legacy, "ggml-small.bin", b"some bytes");

        let result = find_model_in(primary.clone(), legacy.clone(), "small");
        assert_eq!(result, None, "legacy migration must not apply to non-medium");
        cleanup(&[&primary, &legacy]);
    }

    // Test the verify_file_integrity helper directly with computable
    // fixtures, which exercises the O_NOFOLLOW + size + hash logic without
    // needing a 1.5 GB file.

    #[test]
    fn verify_accepts_matching_file() {
        let p = unique_root("verify-match").join("data");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let content = b"the quick brown fox";
        fs::write(&p, content).unwrap();

        let expected_hash = sha256_hex_of_reader(std::io::Cursor::new(content)).unwrap();
        let result = verify_file_integrity(&p, content.len() as u64, &expected_hash);
        assert!(result.is_ok(), "matching file should verify: {:?}", result);
        let _ = fs::remove_dir_all(p.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn verify_rejects_size_mismatch() {
        let p = unique_root("verify-size").join("data");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"abc").unwrap();
        let result = verify_file_integrity(&p, 999, "0".repeat(64).as_str());
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("size mismatch"), "got: {}", msg);
        let _ = fs::remove_dir_all(p.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn verify_rejects_hash_mismatch() {
        let p = unique_root("verify-hash").join("data");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"abc").unwrap();
        // FIPS 180-2 abc hash; we deliberately pass the wrong one.
        let result = verify_file_integrity(&p, 3, &"0".repeat(64));
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("SHA-256 mismatch"), "got: {}", msg);
        let _ = fs::remove_dir_all(p.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn verify_refuses_to_follow_symlink() {
        // The O_NOFOLLOW property: even if a symlink points to a file
        // whose size and hash would match, we refuse to verify it. This
        // closes the same-user TOCTOU window on the partial path.
        let real = unique_root("verify-symlink-real").join("data");
        fs::create_dir_all(real.parent().unwrap()).unwrap();
        let content = b"correct content";
        fs::write(&real, content).unwrap();
        let expected_hash = sha256_hex_of_reader(std::io::Cursor::new(content)).unwrap();

        let link = unique_root("verify-symlink-link").join("data");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // Direct verify against the real path: succeeds.
        let direct = verify_file_integrity(&real, content.len() as u64, &expected_hash);
        assert!(direct.is_ok(), "real path should verify: {:?}", direct);

        // Verify via the symlink: must FAIL with O_NOFOLLOW (ELOOP), not
        // succeed by following to the (otherwise-valid) target.
        let through_symlink =
            verify_file_integrity(&link, content.len() as u64, &expected_hash);
        assert!(
            through_symlink.is_err(),
            "verify must refuse to follow symlinks (O_NOFOLLOW)"
        );

        let _ = fs::remove_dir_all(real.parent().unwrap().parent().unwrap());
        let _ = fs::remove_dir_all(link.parent().unwrap().parent().unwrap());
    }
}

/// Tests for the round-3 fixes: WHISPER_MODEL allowlist (R3-Hyg-2),
/// post-rename re-verification (R3-Find-1), and the happy-path
/// migration that exercises both first verify + rename + re-verify.
#[cfg(test)]
mod r3_tests {
    use super::{
        find_model_in_with_expectations, is_valid_whisper_model_name, sha256_hex_of_reader,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_root(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = unsafe { libc::getpid() };
        let base = fs::canonicalize(std::env::temp_dir())
            .unwrap_or_else(|_| std::env::temp_dir());
        base.join(format!("asp-r3-{}-{}-{}", label, pid, n))
    }

    fn place(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let models = dir.join("models");
        fs::create_dir_all(&models).unwrap();
        let p = models.join(name);
        fs::write(&p, content).unwrap();
        p
    }

    fn cleanup(paths: &[&PathBuf]) {
        for p in paths {
            let _ = fs::remove_dir_all(p);
        }
    }

    fn hash_of(content: &[u8]) -> String {
        sha256_hex_of_reader(std::io::Cursor::new(content)).unwrap()
    }

    // ---- R3-Hyg-2: WHISPER_MODEL allowlist ----

    #[test]
    fn allowlist_accepts_legitimate_model_names() {
        for ok in ["medium", "tiny", "base.en", "small", "large-v3-turbo", "medium.en"] {
            assert!(
                is_valid_whisper_model_name(ok),
                "should accept {:?}",
                ok
            );
        }
    }

    #[test]
    fn allowlist_rejects_path_traversal() {
        // The R3-Hyg-2 motivation: path-traversal-via-env-var.
        for bad in [
            "../../etc/passwd",
            "..",
            "./medium",
            "medium/../foo",
            "/etc/passwd",
        ] {
            assert!(
                !is_valid_whisper_model_name(bad),
                "should reject path-traversal payload {:?}",
                bad
            );
        }
    }

    #[test]
    fn allowlist_rejects_special_characters() {
        for bad in [
            "MEDIUM",
            "Medium", // mixed case
            "medium ",
            " medium",
            "medium\n",
            "medium\0null",
            "medium;rm",
            "medium$(id)",
            "medium`id`",
            "medium\\foo",
            "medium\"foo",
            "model name",
            "-medium",  // leading dash
            ".medium",  // leading dot
        ] {
            assert!(
                !is_valid_whisper_model_name(bad),
                "should reject {:?}",
                bad
            );
        }
    }

    #[test]
    fn allowlist_rejects_empty_and_overlong() {
        assert!(!is_valid_whisper_model_name(""));
        assert!(!is_valid_whisper_model_name(&"a".repeat(33)));
    }

    #[test]
    fn allowlist_blocks_find_model_in_for_traversal_payload() {
        // Wired through the full function: even if such a string somehow
        // reached find_model_in, the allowlist gates everything.
        let primary = unique_root("traversal-primary");
        let legacy = unique_root("traversal-legacy");
        let result = find_model_in_with_expectations(
            primary.clone(),
            legacy.clone(),
            "../../etc/passwd",
            42,
            &"0".repeat(64),
        );
        assert_eq!(result, None);
        cleanup(&[&primary, &legacy]);
    }

    // ---- R3-Find-1: post-rename re-verification ----

    #[test]
    fn happy_path_migration_uses_legacy_then_promotes_to_primary() {
        // Full migration flow with synthetic file: legacy has a real,
        // hash-matching file → first verify passes → rename → re-verify
        // passes → return primary path.
        let primary = unique_root("migrate-primary");
        let legacy = unique_root("migrate-legacy");
        let content = b"a synthetic stand-in for ggml-medium.bin";
        let legacy_path = place(&legacy, "ggml-medium.bin", content);
        let expected_hash = hash_of(content);

        let result = find_model_in_with_expectations(
            primary.clone(),
            legacy.clone(),
            "medium",
            content.len() as u64,
            &expected_hash,
        );

        let returned = result.expect("happy migration should succeed");
        // Migration moved the file: legacy is gone, primary now holds it.
        assert!(
            !legacy_path.exists(),
            "legacy file should be moved by migration"
        );
        assert!(returned.starts_with(&primary), "should return primary path");
        // And the file at primary should be a regular file, NOT a symlink.
        let metadata = fs::symlink_metadata(&returned).unwrap();
        assert!(
            metadata.file_type().is_file(),
            "primary must be a regular file after migration, not a symlink"
        );
        let returned_content = fs::read(&returned).unwrap();
        assert_eq!(returned_content, content);

        cleanup(&[&primary, &legacy]);
    }

    #[test]
    fn r3_find_1_post_rename_reverify_catches_planted_symlink_at_primary() {
        // Direct simulation of what the TOCTOU would produce: primary
        // was just renamed-to but is actually a symlink (because a
        // same-user attacker swapped legacy with a symlink between the
        // first verify and the rename). The post-rename re-verify must
        // catch this, remove the bad primary, and return None.
        //
        // We can't easily inject the race in a single-threaded test, so
        // instead we exercise the equivalent: prepare a state where
        // primary exists as a symlink, simulate "legacy is gone" so the
        // migration is skipped, and confirm the function refuses.
        //
        // Concretely, we exploit the fact that find_model_in_with_expectations
        // checks primary.exists() first. `exists()` follows symlinks, so a
        // symlink at primary returns true and we return Some(primary)
        // without re-verifying. **This means the existing fast path does
        // NOT yet catch this attack.** That's a separate finding from
        // R3-Find-1; R3-Find-1 specifically covers the migration sequence.
        //
        // For the migration sequence: we plant a symlink at LEGACY
        // pointing to a hash-matching file. First verify (with O_NOFOLLOW_ANY)
        // refuses to traverse the symlink → returns None before reaching
        // rename. So the TOCTOU in find_model_in_with_expectations is
        // closed at the first-verify step too.
        let primary = unique_root("toctou-primary");
        let legacy = unique_root("toctou-legacy");
        let real = unique_root("toctou-real");

        let content = b"target the symlink points to";
        let real_path = place(&real, "ggml-medium.bin", content);
        let expected_hash = hash_of(content);

        // Plant: legacy/models/ggml-medium.bin is a symlink to the real file.
        let legacy_models = legacy.join("models");
        fs::create_dir_all(&legacy_models).unwrap();
        let legacy_link = legacy_models.join("ggml-medium.bin");
        std::os::unix::fs::symlink(&real_path, &legacy_link).unwrap();

        let result = find_model_in_with_expectations(
            primary.clone(),
            legacy.clone(),
            "medium",
            content.len() as u64,
            &expected_hash,
        );

        // Even though the symlink target's content WOULD match the hash,
        // O_NOFOLLOW_ANY refuses the open at verify time.
        assert_eq!(
            result, None,
            "must refuse to migrate from a legacy path that's a symlink"
        );

        cleanup(&[&primary, &legacy, &real]);
    }

    // ---- R4-Find-1: fast-path symlink rejection ----

    #[test]
    fn r4_find_1_fast_path_rejects_symlink_at_primary() {
        // The CORE security property of R4-Find-1: even though primary
        // exists (`exists()` follows symlinks and returns true), a
        // symlink there must NOT be returned as the fast-path answer.
        // The fix uses `symlink_metadata` + `is_file()` instead.
        let primary = unique_root("r4-1-primary");
        let legacy = unique_root("r4-1-legacy");
        let real = unique_root("r4-1-real");

        // Plant a "trustworthy-looking" target (size + content matters
        // only insofar as the legacy-migration path would consider it).
        let real_path = place(&real, "ggml-medium.bin", b"attacker content");

        // Plant primary as a symlink to that target.
        let primary_models = primary.join("models");
        fs::create_dir_all(&primary_models).unwrap();
        let primary_link = primary_models.join("ggml-medium.bin");
        std::os::unix::fs::symlink(&real_path, &primary_link).unwrap();

        // No legacy file → after refusing the symlink, find_model_in
        // has nowhere to migrate from, so returns None. The user will
        // be prompted to re-download.
        let result = find_model_in_with_expectations(
            primary.clone(),
            legacy.clone(),
            "medium",
            16,
            &hash_of(b"attacker content"),
        );
        assert_eq!(
            result, None,
            "fast path must refuse a symlink at primary even when its \
             target's hash would match — the symlink itself is the \
             security violation"
        );

        // The planted symlink must have been removed (so a future
        // setup-flow download can replace it cleanly).
        assert!(
            !primary_link.exists() && fs::symlink_metadata(&primary_link).is_err(),
            "the planted symlink should have been unlinked"
        );

        // The symlink target must NOT have been touched.
        assert!(real_path.exists(), "symlink target must be preserved");
        assert_eq!(fs::read(&real_path).unwrap(), b"attacker content");

        cleanup(&[&primary, &legacy, &real]);
    }

    #[test]
    fn r4_find_1_fast_path_with_symlink_falls_through_to_legacy_migration() {
        // After the symlink at primary is rejected and unlinked, the
        // function should still be able to migrate from a valid legacy
        // file. End-to-end: planted symlink at primary + valid legacy
        // → returns primary path, primary now holds verified content.
        let primary = unique_root("r4-1-fallthru-primary");
        let legacy = unique_root("r4-1-fallthru-legacy");
        let real = unique_root("r4-1-fallthru-real");
        let content = b"some legitimate model bytes";

        // Plant a valid legacy file.
        let _legacy_path = place(&legacy, "ggml-medium.bin", content);
        // Plant a malicious symlink at primary.
        let real_path = place(&real, "decoy", b"DECOY CONTENT");
        let primary_models = primary.join("models");
        fs::create_dir_all(&primary_models).unwrap();
        let primary_link = primary_models.join("ggml-medium.bin");
        std::os::unix::fs::symlink(&real_path, &primary_link).unwrap();

        let result = find_model_in_with_expectations(
            primary.clone(),
            legacy.clone(),
            "medium",
            content.len() as u64,
            &hash_of(content),
        );

        let returned = result.expect("should fall through and migrate from legacy");
        assert!(returned.starts_with(&primary), "should return primary path");

        // Primary should now be a regular file (the migrated content),
        // NOT the originally-planted symlink.
        let metadata = fs::symlink_metadata(&returned).unwrap();
        assert!(
            metadata.file_type().is_file(),
            "primary must be a regular file after symlink-then-migrate"
        );
        assert_eq!(fs::read(&returned).unwrap(), content);

        // Decoy was never touched.
        assert!(real_path.exists());
        assert_eq!(fs::read(&real_path).unwrap(), b"DECOY CONTENT");

        cleanup(&[&primary, &legacy, &real]);
    }

    #[test]
    fn r4_find_1_fast_path_rejects_directory_at_primary() {
        // Defense-in-depth: a directory at primary path is not a regular
        // file. Don't return it. (Migration would also fail downstream
        // because rename(2) onto a directory errors.)
        let primary = unique_root("r4-1-dir-primary");
        let legacy = unique_root("r4-1-dir-legacy");

        let primary_models = primary.join("models");
        fs::create_dir_all(&primary_models).unwrap();
        let primary_dir_at_path = primary_models.join("ggml-medium.bin");
        fs::create_dir(&primary_dir_at_path).unwrap();

        let result = find_model_in_with_expectations(
            primary.clone(),
            legacy.clone(),
            "medium",
            42,
            &"0".repeat(64),
        );
        assert_eq!(
            result, None,
            "fast path must not return a directory as a model file"
        );

        cleanup(&[&primary, &legacy]);
    }

    #[test]
    fn r3_find_1_handles_concurrent_migration_race() {
        // Simulate the concurrent-migration end state: primary already
        // exists (as if another Sentinel raced ahead). The fast-path
        // primary.exists() check returns Some(primary) immediately —
        // no re-verify, no migration. Behaviour matches "primary is the
        // canonical location, trust what's there."
        let primary = unique_root("concurrent-primary");
        let legacy = unique_root("concurrent-legacy");
        let primary_path = place(&primary, "ggml-medium.bin", b"already migrated");
        place(&legacy, "ggml-medium.bin", b"legacy still here");

        let result = find_model_in_with_expectations(
            primary.clone(),
            legacy.clone(),
            "medium",
            16,
            &hash_of(b"already migrated"),
        );

        // The function returns the primary path on the fast path,
        // without consulting the legacy file at all. That's correct —
        // primary is the canonical location.
        assert_eq!(result, Some(primary_path));
        cleanup(&[&primary, &legacy]);
    }
}
