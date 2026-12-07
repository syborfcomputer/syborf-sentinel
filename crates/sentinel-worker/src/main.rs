//! Entrypoint for the sandboxed `sentinel-worker` process.
//!
//! Reads length-prefixed `ScanRequest` frames from stdin and writes
//! length-prefixed `ScanResponse` frames to stdout.

use sentinel_ipc::{decode_request, encode_response, MAX_SCAN_PAYLOAD_BYTES};
use sentinel_worker::scanner;
use std::io::{self, Read, Write};

fn main() {
    if std::env::args().any(|a| a == "--self-test") {
        let resp = scanner::analyze_bytes(0, "self-test.bin", b"syborf-sentinel-self-test");
        println!(
            "sentinel-worker OK: verdict={} sha256={}",
            resp.verdict.as_str(),
            resp.sha256_hex
        );
        return;
    }

    if let Err(err) = run_stdio_loop() {
        eprintln!("sentinel-worker fatal IPC error: {err}");
        std::process::exit(1);
    }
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
