use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

static LOG_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Initialize logging to ~/Library/Logs/AgentsSleepPreventer/asp.log
pub fn init() {
    let log_dir = dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("Library/Logs/AgentsSleepPreventer");

    if fs::create_dir_all(&log_dir).is_ok() {
        let log_path = log_dir.join("asp.log");
        *LOG_FILE.lock().unwrap() = Some(log_path.clone());

        // Write startup message
        log_internal(&format!(
            "=== ASP {} started ===",
            env!("CARGO_PKG_VERSION")
        ));
        log_internal(&format!("Executable: {:?}", std::env::current_exe().ok()));
    }
}

/// Log a message with timestamp
pub fn log(message: &str) {
    log_internal(message);
    eprintln!("{}", message);
}

fn log_internal(message: &str) {
    let log_path = LOG_FILE.lock().unwrap();
    if let Some(path) = log_path.as_ref() {
        // L5: open with O_NOFOLLOW so a planted symlink at the log path
        // (e.g., `~/Library/Logs/.../asp.log → /tmp/something-secret`)
        // can't redirect log output to an attacker target. Failing to
        // log is preferable to writing internal state into an attacker
        // file. Note: append mode means we never truncate even if the
        // file gets large — symlink rejection is purely directional.
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            let timestamp = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = writeln!(file, "[{}] {}", timestamp, message);
        }
    }
}
