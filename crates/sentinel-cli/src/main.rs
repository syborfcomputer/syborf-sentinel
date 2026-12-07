//! Operator and developer CLI for Syborf Sentinel™ (Milestone 1.2).

use sentinel_cli::{commands, dashboard, monitor, service};

use sentinel_core::broker::WorkerBroker;
use sentinel_core::cache::CleanFileCache;
use sentinel_core::correlator::ProcessCorrelator;
use sentinel_core::engine::{CoreEngine, ScanOutcome};
use sentinel_ipc::Verdict;
use std::fs;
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
        "status" => {
            print_status();
            commands::print_engine_status();
        }
        "scan" => {
            let code = if commands::should_use_parallel_scanner(&args[1..]) {
                commands::run_scanner_cmd(&args[1..])
            } else {
                run_scan(&args[1..])
            };
            if code != 0 {
                process::exit(code);
            }
        }
        "cache" => {
            let code = run_cache(&args[1..]);
            if code != 0 {
                process::exit(code);
            }
        }
        "events" => {
            let code = if args.get(1).map(String::as_str) == Some("check-chain") {
                run_events(&args[1..])
            } else {
                commands::run_events_cmd(&args[1..])
            };
            if code != 0 {
                process::exit(code);
            }
        }
        "quarantine" => {
            let code = commands::run_quarantine_cmd(&args[1..]);
            if code != 0 {
                process::exit(code);
            }
        }
        "policy" => {
            let code = commands::run_policy_cmd(&args[1..]);
            if code != 0 {
                process::exit(code);
            }
        }
        "monitor" => {
            let code = monitor::run_monitor_cmd(&args[1..]);
            if code != 0 {
                process::exit(code);
            }
        }
        "service" => {
            let code = service::run_service_cmd(&args[1..]);
            if code != 0 {
                process::exit(code);
            }
        }
        "dashboard" => {
            let code = dashboard::run_dashboard_cmd(&args[1..]);
            if code != 0 {
                process::exit(code);
            }
        }
        "health" => {
            let code = commands::run_health_cmd();
            if code != 0 {
                process::exit(code);
            }
        }
        "update" => {
            let code = commands::run_update_cmd(&args[1..]);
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
         \tsentinel scan <path> [--recursive] [--parallel <jobs>] [--json] [--no-cache] [--worker <path>]\n\
         \tsentinel cache <stats|clear> [--json]\n\
         \tsentinel events [check-chain <parent> <child> [cmdline] | history [--limit N] | simulate]\n\
         \tsentinel quarantine [list [--limit N] | file <path> [--enforce] [--reason R] | restore <id> [--enforce] | block-hash <sha256>]\n\
         \tsentinel policy [show | validate <file.json> | apply <file.json>]\n\
         \tsentinel monitor [--watch <dir>] [--enforce] [--interval-ms <ms>] [--cycles <n>]\n\
         \tsentinel service [install | uninstall | status | run]\n\
         \tsentinel dashboard [--port 7845] [--with-monitor] [--open]\n\
         \tsentinel health\n\
         \tsentinel update [--verify <bundle> <sha256> | --verify-signed <bundle> <manifest.json>]\n\
         \tsentinel version",
        env!("CARGO_PKG_VERSION")
    );
}

fn print_status() {
    let cache_path = CleanFileCache::default_path();
    let cache_entries = CleanFileCache::load_or_create(cache_path.clone())
        .map(|c| c.stats().entries)
        .unwrap_or(0);
    let worker = WorkerBroker::discover_adjacent();

    println!("Syborf Sentinel™ — Milestone 1.2 (Core Cache, Job-Isolated Worker & Correlator)");
    println!("  Kernel Sensor : Not loaded (Phase 1 Milestone 1.3)");
    println!(
        "  Core Cache    : {} ({} entries)",
        cache_path.display(),
        cache_entries
    );
    match worker {
        Some(p) => println!("  Worker Broker : Isolated mode ({})", p.display()),
        None => println!("  Worker Broker : In-process fallback (sentinel-worker not adjacent)"),
    }
}

fn run_scan(args: &[String]) -> i32 {
    let mut target: Option<PathBuf> = None;
    let mut recursive = false;
    let mut json_out = false;
    let mut use_cache = true;
    let mut explicit_worker: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--recursive" | "-r" => recursive = true,
            "--json" => json_out = true,
            "--no-cache" => use_cache = false,
            "--worker" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--worker requires a path argument");
                    return 1;
                }
                explicit_worker = Some(PathBuf::from(&args[i]));
            }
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
        i += 1;
    }

    let Some(root) = target else {
        eprintln!(
            "Missing target path. Usage: sentinel scan <path> [--recursive] [--json] [--no-cache]"
        );
        return 1;
    };

    let mut files = Vec::new();
    if let Err(err) = collect_files(&root, recursive, &mut files) {
        eprintln!("Failed to enumerate '{}': {err}", root.display());
        return 1;
    }

    let cache = if use_cache {
        match CleanFileCache::load_or_create(CleanFileCache::default_path()) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("Warning: could not load clean-file cache ({err}); using memory cache");
                CleanFileCache::in_memory()
            }
        }
    } else {
        CleanFileCache::in_memory()
    };

    let broker = explicit_worker
        .or_else(WorkerBroker::discover_adjacent)
        .map(WorkerBroker::new);

    let mut engine = CoreEngine::new(cache, broker);
    let mut flagged = false;
    let mut results = Vec::new();

    for file_path in &files {
        let display = file_path.display().to_string();
        match engine.scan_file(file_path, use_cache) {
            Ok(outcome) => {
                if matches!(
                    outcome.response.verdict,
                    Verdict::Malicious | Verdict::Suspicious
                ) {
                    flagged = true;
                }
                if json_out {
                    results.push(outcome_to_json(&display, &outcome));
                } else {
                    print_text_result(&display, &outcome);
                }
            }
            Err(err) => {
                eprintln!("[SKIP] {display}: {err}");
            }
        }
    }

    if use_cache {
        if let Err(err) = engine.flush_cache() {
            eprintln!("Warning: failed to save clean-file cache: {err}");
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

fn run_cache(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("Usage: sentinel cache <stats|clear> [--json]");
        return 1;
    }
    let json_out = args.iter().any(|a| a == "--json");
    let path = CleanFileCache::default_path();

    match args[0].as_str() {
        "stats" => match CleanFileCache::load_or_create(path.clone()) {
            Ok(cache) => {
                let stats = cache.stats();
                if json_out {
                    println!(
                        "{{\"path\":\"{}\",\"entries\":{}}}",
                        json_escape(&path.display().to_string()),
                        stats.entries
                    );
                } else {
                    println!("Clean-file cache: {}", path.display());
                    println!("  Entries: {}", stats.entries);
                }
                0
            }
            Err(err) => {
                eprintln!("Failed to read cache: {err}");
                1
            }
        },
        "clear" => match CleanFileCache::load_or_create(path.clone()).and_then(|mut c| c.clear()) {
            Ok(()) => {
                if json_out {
                    println!("{{\"cleared\":true}}");
                } else {
                    println!("Cleared clean-file cache at {}", path.display());
                }
                0
            }
            Err(err) => {
                eprintln!("Failed to clear cache: {err}");
                1
            }
        },
        other => {
            eprintln!("Unknown cache subcommand: {other}");
            1
        }
    }
}

fn run_events(args: &[String]) -> i32 {
    if args.len() < 3 || args[0] != "check-chain" {
        eprintln!("Usage: sentinel events check-chain <parent> <child> [cmdline]");
        return 1;
    }
    let parent = &args[1];
    let child = &args[2];
    let cmdline = if args.len() > 3 {
        args[3..].join(" ")
    } else {
        String::new()
    };

    let alerts = ProcessCorrelator::evaluate_pair(parent, child, &cmdline);
    if alerts.is_empty() {
        println!("[CLEAN] No suspicious parent-child/LOLBin behavior detected.");
        return 0;
    }

    for alert in &alerts {
        println!(
            "[ALERT] {} (severity={}) chain={} — {}",
            alert.rule_id,
            alert.severity,
            alert.chain.join(" -> "),
            alert.detail
        );
    }
    2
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

fn print_text_result(path: &str, outcome: &ScanOutcome) {
    let resp = &outcome.response;
    let source = if outcome.cache_hit {
        "cache"
    } else if let Some(p) = outcome.sandbox_profile {
        if p.appcontainer {
            "worker-appcontainer"
        } else if p.acg_and_mitigations {
            "worker-acg-job"
        } else {
            "worker-job"
        }
    } else if outcome.isolated_worker {
        "worker-job"
    } else {
        "in-proc"
    };
    println!(
        "[{}] score={}/100 entropy={:.2} pe={} via={} sha256={} path={}",
        resp.verdict.as_str(),
        resp.risk_score,
        resp.entropy,
        resp.is_pe,
        source,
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

fn outcome_to_json(path: &str, outcome: &ScanOutcome) -> String {
    let resp = &outcome.response;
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

    let (acg, child_blocked, appcontainer) = outcome
        .sandbox_profile
        .map(|p| {
            (
                p.acg_and_mitigations,
                p.child_process_blocked,
                p.appcontainer,
            )
        })
        .unwrap_or((false, false, false));

    format!(
        "{{\"path\":\"{}\",\"verdict\":\"{}\",\"risk_score\":{},\"is_pe\":{},\"cache_hit\":{},\"isolated_worker\":{},\"acg_mitigations\":{},\"child_process_blocked\":{},\"appcontainer\":{},\"entropy\":{:.4},\"sha256\":\"{}\",\"findings\":[{}]}}",
        json_escape(path),
        resp.verdict.as_str(),
        resp.risk_score,
        resp.is_pe,
        outcome.cache_hit,
        outcome.isolated_worker,
        acg,
        child_blocked,
        appcontainer,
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
