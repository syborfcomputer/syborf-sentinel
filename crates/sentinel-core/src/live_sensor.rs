//! Live User-Mode Windows & Cross-Platform Telemetry Sensor.
//!
//! Captures real running-process creation/exit transitions via Windows
//! `CreateToolhelp32Snapshot` / `QueryFullProcessImageNameW` (with `/proc`
//! fallback on Linux) and monitors configured user/temp/startup directories
//! for newly dropped or modified scripts, executables, archives, and
//! ransomware-encrypted artifacts.

use crate::sensor::{RawSensorKind, RawSensorPacket, TelemetrySource};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_WATCH_FILES: usize = 8192;
const MAX_WATCH_DEPTH: usize = 2;

/// Metadata snapshot of an active OS process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileMetaStamp {
    len: u64,
    modified_secs: u64,
}

/// Real-time OS process + filesystem change telemetry source implementing [`TelemetrySource`].
pub struct LiveEndpointSensor {
    watch_dirs: Vec<PathBuf>,
    known_processes: HashMap<u32, LiveProcessInfo>,
    known_files: HashMap<PathBuf, FileMetaStamp>,
    seeded: bool,
    pending_scan_paths: Vec<PathBuf>,
}

impl LiveEndpointSensor {
    /// Creates a sensor watching `watch_dirs` (seeded quietly on the first `poll_packets`).
    pub fn new(watch_dirs: Vec<PathBuf>) -> Self {
        Self {
            watch_dirs,
            known_processes: HashMap::new(),
            known_files: HashMap::new(),
            seeded: false,
            pending_scan_paths: Vec::new(),
        }
    }

    /// Default high-risk endpoint watch directories (`Downloads`, `Desktop`, `TEMP`, `Startup`).
    pub fn default_watch_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            let h = PathBuf::from(home);
            for sub in ["Downloads", "Desktop"] {
                let candidate = h.join(sub);
                if candidate.is_dir() {
                    dirs.push(candidate);
                }
            }
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let startup =
                PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if startup.is_dir() {
                dirs.push(startup);
            }
        }
        dirs.push(std::env::temp_dir());
        dirs
    }

    /// Returns watched directories currently configured on this sensor.
    pub fn watch_dirs(&self) -> &[PathBuf] {
        &self.watch_dirs
    }

    /// Returns the number of currently tracked processes and files.
    pub fn tracked_counts(&self) -> (usize, usize) {
        (self.known_processes.len(), self.known_files.len())
    }

    /// Drains newly created/modified file paths detected in the last poll for scanner inspection.
    pub fn take_changed_files(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.pending_scan_paths)
    }

    /// Captures an immediate point-in-time snapshot of live OS processes.
    pub fn snapshot_now() -> io::Result<Vec<LiveProcessInfo>> {
        enumerate_os_processes()
    }

    fn collect_watch_snapshot(&self) -> HashMap<PathBuf, FileMetaStamp> {
        let mut out = HashMap::new();
        for dir in &self.watch_dirs {
            if out.len() >= MAX_WATCH_FILES {
                break;
            }
            if dir.is_dir() {
                walk_watch_dir(dir, 0, &mut out);
            }
        }
        out
    }
}

impl TelemetrySource for LiveEndpointSensor {
    fn source_name(&self) -> &'static str {
        "live-os-process-and-fs-sensor"
    }

    fn poll_packets(&mut self) -> io::Result<Vec<RawSensorPacket>> {
        let ts = now_secs();
        let mut packets = Vec::new();

        let current_procs = enumerate_os_processes()?;
        let mut next_procs = HashMap::with_capacity(current_procs.len());
        for p in current_procs {
            next_procs.insert(p.pid, p);
        }

        let next_files = self.collect_watch_snapshot();

        if !self.seeded {
            self.known_processes = next_procs;
            self.known_files = next_files;
            self.seeded = true;
            return Ok(packets);
        }

        for (pid, proc_info) in &next_procs {
            let is_new = match self.known_processes.get(pid) {
                None => true,
                Some(prev) => prev.image_path != proc_info.image_path,
            };
            if is_new {
                packets.push(RawSensorPacket {
                    protocol_version: 1,
                    kind: RawSensorKind::ProcessCreate,
                    process_id: proc_info.pid,
                    parent_process_id: proc_info.parent_pid,
                    timestamp: ts,
                    image_or_path: proc_info.image_path.clone(),
                    command_line: proc_info.image_path.clone(),
                });
            }
        }

        for (pid, prev_info) in &self.known_processes {
            if !next_procs.contains_key(pid) {
                packets.push(RawSensorPacket {
                    protocol_version: 1,
                    kind: RawSensorKind::ProcessExit,
                    process_id: prev_info.pid,
                    parent_process_id: prev_info.parent_pid,
                    timestamp: ts,
                    image_or_path: prev_info.image_path.clone(),
                    command_line: String::new(),
                });
            }
        }

        for (path, stamp) in &next_files {
            match self.known_files.get(path) {
                None => {
                    self.pending_scan_paths.push(path.clone());
                    packets.push(RawSensorPacket {
                        protocol_version: 1,
                        kind: RawSensorKind::FileCreate,
                        process_id: std::process::id(),
                        parent_process_id: 0,
                        timestamp: ts,
                        image_or_path: path.display().to_string(),
                        command_line: String::new(),
                    });
                }
                Some(prev) if prev != stamp => {
                    self.pending_scan_paths.push(path.clone());
                    packets.push(RawSensorPacket {
                        protocol_version: 1,
                        kind: RawSensorKind::FileRename,
                        process_id: std::process::id(),
                        parent_process_id: 0,
                        timestamp: ts,
                        image_or_path: path.display().to_string(),
                        command_line: String::new(),
                    });
                }
                Some(_) => {}
            }
        }

        self.known_processes = next_procs;
        self.known_files = next_files;
        Ok(packets)
    }
}

fn is_monitored_extension(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(
        ext.as_deref(),
        Some(
            "exe"
                | "dll"
                | "sys"
                | "ps1"
                | "bat"
                | "cmd"
                | "vbs"
                | "js"
                | "hta"
                | "zip"
                | "locked"
                | "crypt"
                | "enc"
        )
    )
}

fn walk_watch_dir(dir: &Path, depth: usize, out: &mut HashMap<PathBuf, FileMetaStamp>) {
    if depth > MAX_WATCH_DEPTH || out.len() >= MAX_WATCH_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_WATCH_FILES {
            break;
        }
        let path = entry.path();
        let Ok(sym) = fs::symlink_metadata(&path) else {
            continue;
        };
        if sym.file_type().is_symlink() {
            continue;
        }
        if sym.is_file() {
            if is_monitored_extension(&path) {
                let modified_secs = sym
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                out.insert(
                    path,
                    FileMetaStamp {
                        len: sym.len(),
                        modified_secs,
                    },
                );
            }
        } else if sym.is_dir() && depth < MAX_WATCH_DEPTH {
            walk_watch_dir(&path, depth + 1, out);
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(windows)]
fn enumerate_os_processes() -> io::Result<Vec<LiveProcessInfo>> {
    use core::ffi::c_void;
    use std::mem::{size_of, zeroed};

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const MAX_PATH: usize = 260;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct PROCESSENTRY32W {
        dwSize: u32,
        cntUsage: u32,
        th32ProcessID: u32,
        th32DefaultHeapID: usize,
        th32ModuleID: u32,
        cntThreads: u32,
        th32ParentProcessID: u32,
        pcPriClassBase: i32,
        dwFlags: u32,
        szExeFile: [u16; MAX_PATH],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut PROCESSENTRY32W) -> i32;
        fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut PROCESSENTRY32W) -> i32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 as isize != -1 {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    let _snap_guard = HandleGuard(snap);

    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut list = Vec::new();
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let exe_end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let fallback_name = String::from_utf16_lossy(&entry.szExeFile[..exe_end]);

        let mut full_path = fallback_name;
        if entry.th32ProcessID > 4 {
            let proc_h =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID) };
            if !proc_h.is_null() {
                let _proc_guard = HandleGuard(proc_h);
                let mut buf = [0u16; 1024];
                let mut len = buf.len() as u32;
                if unsafe { QueryFullProcessImageNameW(proc_h, 0, buf.as_mut_ptr(), &mut len) } != 0
                    && (len as usize) <= buf.len()
                {
                    full_path = String::from_utf16_lossy(&buf[..len as usize]);
                }
            }
        }

        list.push(LiveProcessInfo {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            image_path: full_path,
        });

        ok = unsafe { Process32NextW(snap, &mut entry) };
    }

    Ok(list)
}

#[cfg(all(not(windows), target_os = "linux"))]
fn enumerate_os_processes() -> io::Result<Vec<LiveProcessInfo>> {
    let mut list = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Ok(list);
    };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let exe = fs::read_link(entry.path().join("exe"))
            .map(|p| p.display().to_string())
            .or_else(|_| fs::read_to_string(entry.path().join("comm")).map(|s| s.trim().to_owned()))
            .unwrap_or_else(|_| name);
        list.push(LiveProcessInfo {
            pid,
            parent_pid: 0,
            image_path: exe,
        });
    }
    Ok(list)
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn enumerate_os_processes() -> io::Result<Vec<LiveProcessInfo>> {
    Ok(vec![LiveProcessInfo {
        pid: std::process::id(),
        parent_pid: 0,
        image_path: std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "sentinel".to_owned()),
    }])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_sensor_observes_current_process_and_newly_created_script_file() {
        let snap = LiveEndpointSensor::snapshot_now().expect("enumerate OS processes");
        let self_pid = std::process::id();
        assert!(
            snap.iter().any(|p| p.pid == self_pid),
            "live process snapshot must include current PID {self_pid}"
        );

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sentinel_live_watch_{self_pid}_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp watch dir");

        let mut sensor = LiveEndpointSensor::new(vec![dir.clone()]);
        let first = sensor.poll_packets().expect("seed poll");
        assert!(first.is_empty(), "initial seed poll should be quiet");

        let dropped = dir.join("evil_drop.ps1");
        fs::write(&dropped, "powershell -w hidden -Command Invoke-WebRequest").expect("drop ps1");

        let second = sensor.poll_packets().expect("delta poll");
        assert!(
            second.iter().any(|p| {
                p.kind == RawSensorKind::FileCreate && p.image_or_path.ends_with("evil_drop.ps1")
            }),
            "sensor must emit FileCreate packet for newly dropped .ps1"
        );
        let changed = sensor.take_changed_files();
        assert!(changed.contains(&dropped));

        let _ = fs::remove_dir_all(&dir);
    }
}
