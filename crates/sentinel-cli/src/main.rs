//! Operator and developer CLI for Syborf Sentinel™ (Milestone 1.1).

use sentinel_ipc::{ScanResponse, Verdict, MAX_SCAN_PAYLOAD_BYTES};
use sentinel_worker::scanner;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return;
    }

    match args[0].as_str() {
        "--version" | "version" => {
            println!("Syborf Sentinel™ CLI v{}", env!("CARGO_PKG_VERSION"));
        }
        "status" => print_status(),
        "scan" => {
            let code = run_scan(&args[1..]);
            if code != 0 {
                process::exit(code);
            }
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_usage();
            process::exit(1);
        }
    }
}

fn print_usage() {
    println!(
        "Syborf Sentinel™ CLI v{}\n\
         Usage:\n\
         \tsentinel status\n\
         \tsentinel scan <path> [--recursive] [--json]\n\
         \tsentinel version",
        env!("CARGO_PKG_VERSION")
    );
}

fn print_status() {
    println!("Syborf Sentinel™ — Milestone 1.1 (Static Scanner & IPC Ready)");
    println!("  Kernel Sensor : Not loaded (Phase 1 Milestone 1.3)");
    println!("  Core Service  : Standalone CLI mode (Milestone 1.2 pending)");
    println!("  Worker Engine : Static PE/Entropy/Pattern inspector ready");
}

fn run_scan(args: &[String]) -> i32 {
    let mut target: Option<PathBuf> = None;
    let mut recursive = false;
    let mut json_out = false;

    for arg in args {
        match arg.as_str() {
            "--recursive" | "-r" => recursive = true,
            "--json" => json_out = true,
            flag if flag.starts_with('-') => {
                eprintln!("Unknown flag: {flag}");
                return 1;
            }
            path => {
                if target.is_some() {
                    eprintln!("Multiple target paths are not supported yet.");
                    return 1;
                }
                target = Some(PathBuf::from(path));
            }
        }
    }

    let Some(root) = target else {
        eprintln!("Missing target path. Usage: sentinel scan <path> [--recursive] [--json]");
        return 1;
    };

    let mut files = Vec::new();
    if let Err(err) = collect_files(&root, recursive, &mut files) {
        eprintln!("Failed to enumerate '{}': {err}", root.display());
        return 1;
    }

    let mut flagged = false;
    let mut results = Vec::new();

    for (idx, file_path) in files.iter().enumerate() {
        let display = file_path.display().to_string();
        match read_bounded(file_path, MAX_SCAN_PAYLOAD_BYTES) {
            Ok(bytes) => {
                let resp = scanner::analyze_bytes((idx + 1) as u64, &display, &bytes);
                if matches!(resp.verdict, Verdict::Malicious | Verdict::Suspicious) {
                    flagged = true;
                }
                if json_out {
                    results.push(response_to_json(&display, &resp));
                } else {
                    print_text_result(&display, &resp);
                }
            }
            Err(err) => {
                eprintln!("[SKIP] {display}: {err}");
            }
        }
    }

    if json_out {
        println!("[{}]", results.join(","));
    }

    if flagged {
        2
    } else {
        0
    }
}

fn collect_files(path: &Path, recursive: bool, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let meta = fs::metadata(path)?;
    if meta.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            let m = fs::symlink_metadata(&p)?;
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                out.push(p);
            } else if recursive && m.is_dir() {
                collect_files(&p, true, out)?;
            }
        }
    }
    Ok(())
}

fn read_bounded(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if meta.len() as usize > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes} byte scan limit"),
        ));
    }
    let mut f = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn print_text_result(path: &str, resp: &ScanResponse) {
    println!(
        "[{}] score={}/100 entropy={:.2} pe={} sha256={} path={}",
        resp.verdict.as_str(),
        resp.risk_score,
        resp.entropy,
        resp.is_pe,
        &resp.sha256_hex[..16],
        path
    );
    for finding in &resp.findings {
        println!(
            "  - {} (+{}): {}",
            finding.code, finding.severity, finding.detail
        );
    }
}

fn response_to_json(path: &str, resp: &ScanResponse) -> String {
    let findings_json: Vec<String> = resp
        .findings
        .iter()
        .map(|f| {
            format!(
                "{{\"code\":\"{}\",\"severity\":{},\"detail\":\"{}\"}}",
                json_escape(&f.code),
                f.severity,
                json_escape(&f.detail)
            )
        })
        .collect();

    format!(
        "{{\"path\":\"{}\",\"verdict\":\"{}\",\"risk_score\":{},\"is_pe\":{},\"entropy\":{:.4},\"sha256\":\"{}\",\"findings\":[{}]}}",
        json_escape(path),
        resp.verdict.as_str(),
        resp.risk_score,
        resp.is_pe,
        resp.entropy,
        resp.sha256_hex,
        findings_json.join(",")
    )
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_windows_paths() {
        assert_eq!(json_escape("C:\\Windows\\a\"b"), "C:\\\\Windows\\\\a\\\"b");
    }
}
