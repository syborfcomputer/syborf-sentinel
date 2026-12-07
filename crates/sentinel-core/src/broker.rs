//! Isolated worker process broker for Syborf Sentinel™.
//!
//! Spawns `sentinel-worker.exe` under a restricted Windows Job Object
//! (`256 MiB` memory limit, `ACTIVE_PROCESS_LIMIT = 1`, `KILL_ON_JOB_CLOSE`),
//! while `sentinel-worker` applies process-level exploit mitigations (ACG,
//! strict handle checks, image-load restrictions, child-process block) at startup.

use sentinel_ipc::{
    decode_response, encode_request, ScanRequest, ScanResponse, MAX_RESPONSE_BYTES,
};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

#[cfg(windows)]
const WORKER_MEMORY_LIMIT_BYTES: usize = 256 * 1024 * 1024;

/// Security isolation profile active on a spawned worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxProfile {
    pub job_object: bool,
    pub acg_and_mitigations: bool,
    pub child_process_blocked: bool,
    pub appcontainer: bool,
}

/// Manages a persistent, crash-recoverable `sentinel-worker` child process.
pub struct WorkerBroker {
    worker_path: PathBuf,
    active: Option<ActiveWorker>,
    last_profile: Option<SandboxProfile>,
}

struct ActiveWorker {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: ChildStdout,
    #[cfg(windows)]
    _job: WinJobHandle,
    profile: SandboxProfile,
}

impl WorkerBroker {
    /// Creates a broker targeting `worker_path` (spawns lazily on first scan).
    pub fn new(worker_path: PathBuf) -> Self {
        Self {
            worker_path,
            active: None,
            last_profile: None,
        }
    }

    /// Searches next to the current executable for `sentinel-worker.exe` (or `sentinel-worker`).
    pub fn discover_adjacent() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        let name = if cfg!(windows) {
            "sentinel-worker.exe"
        } else {
            "sentinel-worker"
        };
        let candidate = dir.join(name);
        if candidate.is_file() {
            Some(candidate)
        } else {
            None
        }
    }

    /// Returns the path of the configured worker binary.
    pub fn worker_path(&self) -> &Path {
        &self.worker_path
    }

    /// Returns the active or most recently applied sandbox profile.
    pub fn sandbox_profile(&self) -> Option<SandboxProfile> {
        self.active
            .as_ref()
            .map(|w| w.profile)
            .or(self.last_profile)
    }

    /// Sends a [`ScanRequest`] to the isolated worker, respawning once if the
    /// worker crashed or exited unexpectedly.
    pub fn scan(&mut self, req: &ScanRequest) -> io::Result<ScanResponse> {
        let encoded = encode_request(req)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        for attempt in 0..2 {
            if self.active.is_none() {
                let spawned = spawn_worker(&self.worker_path)?;
                self.last_profile = Some(spawned.profile);
                self.active = Some(spawned);
            }
            let worker = self.active.as_mut().expect("worker initialized");
            match roundtrip_frame(worker, &encoded) {
                Ok(resp) => return Ok(resp),
                Err(err) if attempt == 0 => {
                    let _ = err;
                    self.shutdown();
                }
                Err(err) => {
                    self.shutdown();
                    return Err(err);
                }
            }
        }
        unreachable!()
    }

    /// Terminates the worker process cleanly if running.
    pub fn shutdown(&mut self) {
        if let Some(mut w) = self.active.take() {
            drop(w.stdin);
            let _ = w.child.kill();
            let _ = w.child.wait();
        }
    }
}

impl Drop for WorkerBroker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn roundtrip_frame(worker: &mut ActiveWorker, encoded_req: &[u8]) -> io::Result<ScanResponse> {
    let len_bytes = (encoded_req.len() as u32).to_le_bytes();
    worker.stdin.write_all(&len_bytes)?;
    worker.stdin.write_all(encoded_req)?;
    worker.stdin.flush()?;

    let mut resp_len_buf = [0u8; 4];
    worker.stdout.read_exact(&mut resp_len_buf)?;
    let resp_len = u32::from_le_bytes(resp_len_buf) as usize;
    if resp_len > MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "worker response exceeded MAX_RESPONSE_BYTES",
        ));
    }

    let mut resp_buf = vec![0u8; resp_len];
    worker.stdout.read_exact(&mut resp_buf)?;
    decode_response(&resp_buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

fn spawn_worker(worker_path: &Path) -> io::Result<ActiveWorker> {
    let mut cmd = Command::new(worker_path);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn()?;

    #[cfg(windows)]
    let job = {
        use std::os::windows::io::AsRawHandle;
        attach_restricted_job(child.as_raw_handle(), WORKER_MEMORY_LIMIT_BYTES)?
    };

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing worker stdin pipe"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing worker stdout pipe"))?;

    Ok(ActiveWorker {
        child,
        stdin: BufWriter::new(stdin),
        stdout,
        #[cfg(windows)]
        _job: job,
        profile: SandboxProfile {
            job_object: cfg!(windows),
            acg_and_mitigations: cfg!(windows),
            child_process_blocked: cfg!(windows),
            appcontainer: false,
        },
    })
}

#[cfg(windows)]
struct WinJobHandle(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for WinJobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                win_job::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn attach_restricted_job(
    proc_handle: *mut core::ffi::c_void,
    memory_limit_bytes: usize,
) -> io::Result<WinJobHandle> {
    let job = unsafe { win_job::CreateJobObjectW(core::ptr::null_mut(), core::ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = WinJobHandle(job);

    let mut limits = win_job::JobObjectExtendedLimitInformation::default();
    limits.basic_limit_information.limit_flags = win_job::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | win_job::JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | win_job::JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    limits.basic_limit_information.active_process_limit = 1;
    limits.process_memory_limit = memory_limit_bytes;

    let ok = unsafe {
        win_job::SetInformationJobObject(
            handle.0,
            win_job::JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            (&mut limits as *mut win_job::JobObjectExtendedLimitInformation).cast(),
            core::mem::size_of::<win_job::JobObjectExtendedLimitInformation>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let assigned = unsafe { win_job::AssignProcessToJobObject(handle.0, proc_handle) };
    if assigned == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(handle)
}

#[cfg(windows)]
mod win_job {
    pub const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    pub const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
    pub const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Default)]
    pub struct JobObjectBasicLimitInformation {
        pub per_process_user_time_limit: i64,
        pub per_job_user_time_limit: i64,
        pub limit_flags: u32,
        pub minimum_working_set_size: usize,
        pub maximum_working_set_size: usize,
        pub active_process_limit: u32,
        pub affinity: usize,
        pub priority_class: u32,
        pub scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct IoCounters {
        pub read_operation_count: u64,
        pub write_operation_count: u64,
        pub other_operation_count: u64,
        pub read_transfer_count: u64,
        pub write_transfer_count: u64,
        pub other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct JobObjectExtendedLimitInformation {
        pub basic_limit_information: JobObjectBasicLimitInformation,
        pub io_info: IoCounters,
        pub process_memory_limit: usize,
        pub job_memory_limit: usize,
        pub peak_process_memory_used: usize,
        pub peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateJobObjectW(
            lp_job_attributes: *mut core::ffi::c_void,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        pub fn SetInformationJobObject(
            h_job: *mut core::ffi::c_void,
            job_object_information_class: u32,
            lp_job_object_information: *mut core::ffi::c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        pub fn AssignProcessToJobObject(
            h_job: *mut core::ffi::c_void,
            h_process: *mut core::ffi::c_void,
        ) -> i32;
        pub fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(windows, target_pointer_width = "64"))]
    #[test]
    fn job_limit_struct_matches_win64_abi() {
        assert_eq!(
            core::mem::size_of::<super::win_job::JobObjectExtendedLimitInformation>(),
            144
        );
    }
}
