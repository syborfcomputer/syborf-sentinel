//! Containment Engine for Syborf Sentinel™.
//!
//! # Safety Precautions
//! * **Default mode is [`EnforcementMode::Simulation`]** so developer testing,
//!   CI runs, and false-positive audits never terminate processes or move user
//!   files unexpectedly.
//! * **Active enforcement** requires **both** compiling with the
//!   `real-enforcement` Cargo feature flag **and** explicitly configuring
//!   [`EnforcementMode::Enforce`].
//! * **Protected PIDs:** System-critical PIDs (`0`, `4`) and the current
//!   sentinel process PID are unconditionally refused even in `Enforce` mode.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Active containment mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnforcementMode {
    /// Logs and records intended containment actions without modifying files or processes.
    #[default]
    Simulation,
    /// Executes live containment actions (only active when built with `real-enforcement`).
    Enforce,
}

/// Type of containment action performed or simulated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    QuarantineFile,
    RestoreFile,
    BlockHash,
    TerminateProcess,
    SuspendProcess,
}

/// Recorded audit log entry for any containment decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentAction {
    pub timestamp: u64,
    pub kind: ActionKind,
    pub executed: bool,
    pub target: String,
    pub detail: String,
}

/// Coordinates file quarantine, hash blocking, and process containment.
pub struct ContainmentEngine {
    mode: EnforcementMode,
    blocked_hashes: HashSet<String>,
    audit_log: Vec<ContainmentAction>,
}

impl ContainmentEngine {
    /// Creates a new engine defaulting to [`EnforcementMode::Simulation`].
    pub fn new(mode: EnforcementMode) -> Self {
        Self {
            mode,
            blocked_hashes: HashSet::new(),
            audit_log: Vec::new(),
        }
    }

    /// Returns the configured [`EnforcementMode`].
    pub fn mode(&self) -> EnforcementMode {
        self.mode
    }

    /// Returns `true` if `sha256_hex` has been added to the local blocklist.
    pub fn is_hash_blocked(&self, sha256_hex: &str) -> bool {
        self.blocked_hashes
            .contains(&sha256_hex.to_ascii_lowercase())
    }

    /// Returns all recorded containment actions.
    pub fn audit_log(&self) -> &[ContainmentAction] {
        &self.audit_log
    }

    /// Returns `true` if this binary was compiled with the `real-enforcement` feature flag.
    pub fn is_real_enforcement_compiled() -> bool {
        cfg!(feature = "real-enforcement")
    }

    /// Computes the deterministic vault path for a quarantined artifact.
    pub fn quarantine_dest_path(path: &Path, vault_dir: &Path, sha256_hex: &str) -> PathBuf {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        vault_dir.join(format!(
            "{}_{}.quarantine",
            &sha256_hex[..sha256_hex.len().min(12)],
            name
        ))
    }

    /// Quarantines `path` into `vault_dir` (simulated unless `real-enforcement` + `Enforce`).
    pub fn quarantine_file(
        &mut self,
        path: &Path,
        vault_dir: &Path,
        sha256_hex: &str,
        reason: &str,
    ) -> io::Result<ContainmentAction> {
        let dest = Self::quarantine_dest_path(path, vault_dir, sha256_hex);

        let executed = self.should_enforce();
        if executed {
            fs::create_dir_all(vault_dir)?;
            move_file_safe(path, &dest)?;
        }

        let action = ContainmentAction {
            timestamp: now_secs(),
            kind: ActionKind::QuarantineFile,
            executed,
            target: path.display().to_string(),
            detail: format!(
                "{} -> {} (reason: {reason})",
                if executed {
                    "QUARANTINED"
                } else {
                    "SIMULATED_QUARANTINE"
                },
                dest.display()
            ),
        };
        self.audit_log.push(action.clone());
        Ok(action)
    }

    /// Restores a quarantined file from `vault_path` back to `original_path`.
    pub fn restore_file(
        &mut self,
        vault_path: &Path,
        original_path: &Path,
        reason: &str,
    ) -> io::Result<ContainmentAction> {
        if original_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "refusing to overwrite existing path '{}'",
                    original_path.display()
                ),
            ));
        }

        let executed = self.should_enforce();
        if executed {
            if let Some(parent) = original_path.parent() {
                fs::create_dir_all(parent)?;
            }
            move_file_safe(vault_path, original_path)?;
        }

        let action = ContainmentAction {
            timestamp: now_secs(),
            kind: ActionKind::RestoreFile,
            executed,
            target: original_path.display().to_string(),
            detail: format!(
                "{} <- {} (reason: {reason})",
                if executed {
                    "RESTORED"
                } else {
                    "SIMULATED_RESTORE"
                },
                vault_path.display()
            ),
        };
        self.audit_log.push(action.clone());
        Ok(action)
    }

    /// Adds `sha256_hex` to the active local hash blocklist.
    pub fn block_hash(&mut self, sha256_hex: &str, reason: &str) -> ContainmentAction {
        let normalized = sha256_hex.trim().to_ascii_lowercase();
        self.blocked_hashes.insert(normalized.clone());
        let action = ContainmentAction {
            timestamp: now_secs(),
            kind: ActionKind::BlockHash,
            executed: true,
            target: normalized,
            detail: format!("Hash blocked locally (reason: {reason})"),
        };
        self.audit_log.push(action.clone());
        action
    }

    /// Terminates `pid` (simulated unless `real-enforcement` + `Enforce`; blocks PID 0/4/self).
    pub fn terminate_process(&mut self, pid: u32, reason: &str) -> io::Result<ContainmentAction> {
        guard_critical_pid(pid)?;
        let executed = self.should_enforce();
        if executed {
            enforce_terminate_pid(pid)?;
        }
        let action = ContainmentAction {
            timestamp: now_secs(),
            kind: ActionKind::TerminateProcess,
            executed,
            target: format!("pid:{pid}"),
            detail: format!(
                "{} (reason: {reason})",
                if executed {
                    "TERMINATED"
                } else {
                    "SIMULATED_TERMINATE"
                }
            ),
        };
        self.audit_log.push(action.clone());
        Ok(action)
    }

    /// Suspends `pid` (simulated unless `real-enforcement` + `Enforce`; blocks PID 0/4/self).
    pub fn suspend_process(&mut self, pid: u32, reason: &str) -> io::Result<ContainmentAction> {
        guard_critical_pid(pid)?;
        let executed = self.should_enforce();
        if executed {
            enforce_suspend_pid(pid)?;
        }
        let action = ContainmentAction {
            timestamp: now_secs(),
            kind: ActionKind::SuspendProcess,
            executed,
            target: format!("pid:{pid}"),
            detail: format!(
                "{} (reason: {reason})",
                if executed {
                    "SUSPENDED"
                } else {
                    "SIMULATED_SUSPEND"
                }
            ),
        };
        self.audit_log.push(action.clone());
        Ok(action)
    }

    /// Default per-user vault directory (`%LOCALAPPDATA%\SyborfSentinel\quarantine`).
    pub fn default_vault_dir() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("SyborfSentinel").join("quarantine")
    }

    fn should_enforce(&self) -> bool {
        cfg!(feature = "real-enforcement") && self.mode == EnforcementMode::Enforce
    }
}

fn move_file_safe(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(src, dst)?;
            fs::remove_file(src)?;
            Ok(())
        }
    }
}

fn guard_critical_pid(pid: u32) -> io::Result<()> {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing containment on protected PID {pid}"),
        ));
    }
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(all(feature = "real-enforcement", windows))]
fn enforce_terminate_pid(pid: u32) -> io::Result<()> {
    const PROCESS_TERMINATE: u32 = 0x0001;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut core::ffi::c_void;
        fn TerminateProcess(h_process: *mut core::ffi::c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }
    let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    let ok = unsafe { TerminateProcess(h, 1) };
    unsafe {
        CloseHandle(h);
    }
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(all(feature = "real-enforcement", windows)))]
fn enforce_terminate_pid(_pid: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "real process termination requires real-enforcement feature on supported OS",
    ))
}

#[cfg(all(feature = "real-enforcement", windows))]
fn enforce_suspend_pid(pid: u32) -> io::Result<()> {
    const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut core::ffi::c_void;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(process_handle: *mut core::ffi::c_void) -> i32;
    }
    let h = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    let status = unsafe { NtSuspendProcess(h) };
    unsafe {
        CloseHandle(h);
    }
    if status < 0 {
        return Err(io::Error::other(format!(
            "NtSuspendProcess NTSTATUS={status:#x}"
        )));
    }
    Ok(())
}

#[cfg(not(all(feature = "real-enforcement", windows)))]
fn enforce_suspend_pid(_pid: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "real process suspension requires real-enforcement feature on supported OS",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_simulation_and_protects_critical_pids() {
        let mut engine = ContainmentEngine::new(EnforcementMode::default());
        assert_eq!(engine.mode(), EnforcementMode::Simulation);

        let block = engine.block_hash("ABCD1234", "test-hash");
        assert!(block.executed);
        assert!(engine.is_hash_blocked("abcd1234"));

        let q = engine
            .quarantine_file(
                Path::new("C:\\Temp\\sample.exe"),
                Path::new("C:\\Vault"),
                "deadbeef",
                "test",
            )
            .unwrap();
        assert!(!q.executed);

        let term = engine.terminate_process(999_999, "test").unwrap();
        assert!(!term.executed);

        assert!(engine.terminate_process(4, "system").is_err());
        assert!(engine.suspend_process(std::process::id(), "self").is_err());

        let sim_restore = engine
            .restore_file(
                Path::new("C:\\Vault\\deadbeef_nonexistent.quarantine"),
                Path::new("C:\\Temp\\nonexistent_restore_target.exe"),
                "unit-test",
            )
            .unwrap();
        assert!(!sim_restore.executed);
    }

    #[cfg(feature = "real-enforcement")]
    #[test]
    fn real_enforcement_quarantines_and_restores_file() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("sentinel_vault_rt_{nanos}"));
        let vault = root.join("vault");
        let sample = root.join("drop.ps1");
        fs::create_dir_all(&root).unwrap();
        fs::write(&sample, "Write-Output 'test'").unwrap();

        let mut engine = ContainmentEngine::new(EnforcementMode::Enforce);
        let q = engine
            .quarantine_file(&sample, &vault, "abcdef0123456789", "test-enforce")
            .unwrap();
        assert!(q.executed);
        assert!(!sample.exists());

        let q_path = ContainmentEngine::quarantine_dest_path(&sample, &vault, "abcdef0123456789");
        assert!(q_path.exists());

        let r = engine
            .restore_file(&q_path, &sample, "false-positive")
            .unwrap();
        assert!(r.executed);
        assert!(sample.exists());
        assert!(!q_path.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
