//! Entrypoint for the sandboxed `sentinel-worker` process.
//!
//! Applies process-level Windows exploit mitigations (ACG, strict handle checks,
//! extension-point disable, no remote image loads, Prefer System32, child-process
//! block) before reading untrusted IPC frames from stdin.

use sentinel_ipc::{decode_request, encode_response, MAX_SCAN_PAYLOAD_BYTES};
use sentinel_worker::scanner;
use std::io::{self, Read, Write};

fn main() {
    let mitigations = apply_process_hardening();

    if std::env::args().any(|a| a == "--self-test") {
        let resp = scanner::analyze_bytes(0, "self-test.bin", b"syborf-sentinel-self-test");
        println!(
            "sentinel-worker OK: verdict={} sha256={} mitigations={}",
            resp.verdict.as_str(),
            resp.sha256_hex,
            mitigations
        );
        return;
    }

    if let Err(err) = run_stdio_loop() {
        eprintln!("sentinel-worker fatal IPC error: {err}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn apply_process_hardening() -> String {
    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;

    const PROCESS_DYNAMIC_CODE_POLICY: u32 = 2;
    const PROCESS_STRICT_HANDLE_CHECK_POLICY: u32 = 3;
    const PROCESS_EXTENSION_POINT_DISABLE_POLICY: u32 = 6;
    const PROCESS_IMAGE_LOAD_POLICY: u32 = 10;
    const PROCESS_CHILD_PROCESS_POLICY: u32 = 13;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetErrorMode(u_mode: u32) -> u32;
        fn SetProcessMitigationPolicy(
            mitigation_policy: u32,
            lp_buffer: *mut core::ffi::c_void,
            dw_length: usize,
        ) -> i32;
    }

    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    }

    let mut applied = Vec::new();
    let policies: &[(u32, u32, &str)] = &[
        (PROCESS_DYNAMIC_CODE_POLICY, 0x01, "acg"),
        (PROCESS_STRICT_HANDLE_CHECK_POLICY, 0x03, "strict_handles"),
        (PROCESS_EXTENSION_POINT_DISABLE_POLICY, 0x01, "ext_disable"),
        // NoRemoteImages (0x01) | PreferSystem32Images (0x04)
        (PROCESS_IMAGE_LOAD_POLICY, 0x05, "image_load"),
        (PROCESS_CHILD_PROCESS_POLICY, 0x01, "no_child"),
    ];

    for &(policy_id, mut flags, label) in policies {
        let ok = unsafe {
            SetProcessMitigationPolicy(
                policy_id,
                (&mut flags as *mut u32).cast(),
                core::mem::size_of::<u32>(),
            )
        };
        if ok != 0 {
            applied.push(label);
        }
    }

    if applied.is_empty() {
        "none".into()
    } else {
        applied.join(",")
    }
}

#[cfg(not(windows))]
fn apply_process_hardening() -> String {
    "non-windows".into()
}

fn run_stdio_loop() -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    loop {
        let mut len_buf = [0u8; 4];
        match stdin.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }

        let frame_len = u32::from_le_bytes(len_buf) as usize;
        if frame_len > MAX_SCAN_PAYLOAD_BYTES + 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC frame exceeds worker limit",
            ));
        }

        let mut frame = vec![0u8; frame_len];
        stdin.read_exact(&mut frame)?;

        let req = decode_request(&frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let resp = scanner::analyze_bytes(req.request_id, &req.path, &req.data);
        let out = encode_response(&resp)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        stdout.write_all(&(out.len() as u32).to_le_bytes())?;
        stdout.write_all(&out)?;
        stdout.flush()?;
    }
}
