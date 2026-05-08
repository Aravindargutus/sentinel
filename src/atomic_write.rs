//! Atomic file write helpers with symlink defenses.
//!
//! Two flavors:
//!
//! - [`safe_atomic_write_under`]: full privileged-write defense. Validates
//!   that the canonicalized parent of `target` is under `user_home`, then
//!   writes via O_CREAT | O_EXCL | O_NOFOLLOW + atomic rename. Used by
//!   the install path that runs as root via osascript-admin — a same-user
//!   attacker pre-placing a symlink at the target name (or substituting a
//!   directory in the path) cannot redirect a root write outside the user's
//!   tree. (M6 from the security review.)
//!
//! - [`atomic_write`]: user-context version. No `user_home` check, since
//!   the calling code already runs as the user — there's no privilege
//!   boundary to defend. Still uses O_NOFOLLOW + rename(2) for partial-
//!   write protection and symlink hygiene.
//!
//! Both use the same staging-tempfile + rename(2) pattern. rename operates
//! on names, so any pre-existing symlink at `target` is replaced — its
//! target is never followed or written to.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMPFILE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// User-context atomic write. Does NOT validate that `target` is under
/// any particular root — for that, use `safe_atomic_write_under`.
///
/// Suitable for: writing config files, marker files, or anything else the
/// calling code is authorized to write to in its own user context.
///
/// Provides:
///   - `O_CREAT | O_EXCL | O_NOFOLLOW` on the staging tempfile (no symlink
///     redirection on the tempfile itself, no race against a planted file)
///   - mode set at create time (no chmod-race window)
///   - atomic rename(2) onto target (replaces any existing file/symlink)
pub fn atomic_write(target: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("target {} has no parent dir", target.display()),
        )
    })?;
    fs::create_dir_all(parent)?;
    write_to_validated_parent(target, content, mode, parent)
}

/// Privileged-write atomic write. Refuses to proceed if `target`'s
/// canonicalized parent escapes `user_home` — closes the whole-directory
/// redirection vector (e.g., `~/.claude → /etc/`).
///
/// Suitable for: code that runs as root via osascript-admin, sudo, or
/// .pkg postinstall and writes into the calling user's home directory.
pub fn safe_atomic_write_under(
    target: &Path,
    content: &[u8],
    mode: u32,
    user_home: &Path,
) -> std::io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("target {} has no parent dir", target.display()),
        )
    })?;
    fs::create_dir_all(parent)?;

    // Reject if the canonicalized parent escapes user_home — this is the
    // whole-directory-redirection defense (e.g., ~/.claude → /etc/ symlink).
    let canonical_parent = fs::canonicalize(parent)?;
    let canonical_home = fs::canonicalize(user_home)?;
    if !canonical_parent.starts_with(&canonical_home) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing privileged write of {}: parent {} resolves outside user home {}",
                target.display(),
                canonical_parent.display(),
                canonical_home.display()
            ),
        ));
    }

    write_to_validated_parent(target, content, mode, parent)
}

/// Internal: actually write the content. Caller has already validated/
/// created the parent directory.
fn write_to_validated_parent(
    target: &Path,
    content: &[u8],
    mode: u32,
    parent: &Path,
) -> std::io::Result<()> {
    let pid = unsafe { libc::getpid() };
    let nonce = TMPFILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let target_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_name = format!(".asp-write-{}.{}.{}.tmp", target_name, pid, nonce);
    let tmp = parent.join(tmp_name);
    let _ = fs::remove_file(&tmp); // best-effort cleanup of stale tempfile

    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true) // O_CREAT | O_EXCL
            .custom_flags(libc::O_NOFOLLOW)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
    }

    fs::rename(&tmp, target).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_tmp(label: &str) -> std::path::PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = unsafe { libc::getpid() };
        let base = fs::canonicalize(std::env::temp_dir())
            .unwrap_or_else(|_| std::env::temp_dir());
        base.join(format!("asp-aw-{}-{}-{}.tmp", label, pid, n))
    }

    #[test]
    fn atomic_write_creates_and_writes() {
        let target = unique_tmp("create");
        atomic_write(&target, b"hello", 0o600).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"hello");
        let _ = fs::remove_file(&target);
    }

    #[test]
    fn atomic_write_replaces_existing() {
        let target = unique_tmp("replace");
        fs::write(&target, b"old content").unwrap();
        atomic_write(&target, b"new content", 0o600).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new content");
        let _ = fs::remove_file(&target);
    }

    #[test]
    fn atomic_write_replaces_symlink_without_following() {
        // Same property as PartialDownload::commit's test: a planted
        // symlink at the target gets replaced; its target is untouched.
        let victim = unique_tmp("aw-victim");
        fs::write(&victim, b"DO NOT TOUCH").unwrap();
        let link = unique_tmp("aw-link");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        atomic_write(&link, b"replacement", 0o600).unwrap();

        // Symlink replaced by regular file with our content.
        let metadata = fs::symlink_metadata(&link).unwrap();
        assert!(
            !metadata.file_type().is_symlink(),
            "target should be replaced (not a symlink anymore)"
        );
        assert_eq!(fs::read(&link).unwrap(), b"replacement");

        // Victim is untouched.
        assert_eq!(fs::read(&victim).unwrap(), b"DO NOT TOUCH");

        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&victim);
    }

    #[test]
    fn safe_atomic_write_under_rejects_outside_user_home() {
        // user_home is one tempdir; target's parent is a different one
        // (no shared ancestor). Function should refuse.
        let user_home = unique_tmp("uh");
        fs::create_dir_all(&user_home).unwrap();
        let outside = unique_tmp("outside");
        fs::create_dir_all(&outside).unwrap();
        let target = outside.join("evil.txt");

        let result = safe_atomic_write_under(&target, b"x", 0o600, &user_home);
        assert!(result.is_err(), "must reject writes outside user_home");
        let _ = fs::remove_dir_all(&user_home);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn safe_atomic_write_under_accepts_inside_user_home() {
        let user_home = unique_tmp("uh-ok");
        fs::create_dir_all(&user_home).unwrap();
        let target = user_home.join("subdir").join("ok.txt");

        safe_atomic_write_under(&target, b"good", 0o600, &user_home).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"good");
        let _ = fs::remove_dir_all(&user_home);
    }
}
