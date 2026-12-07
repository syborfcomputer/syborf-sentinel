use sentinel_containment::{ContainmentEngine, EnforcementMode};
use sentinel_core::broker::WorkerBroker;
use sentinel_core::bundle_verify::SignedBundleManifest;
use sentinel_core::cache::CleanFileCache;
use sentinel_core::etw_consumer::probe_etw_capability;
use sentinel_core::live_sensor::LiveEndpointSensor;
use sentinel_core::sensor::{
    collect_and_dispatch, MockEtwProvider, MockKernelSensor, RawSensorKind, RawSensorPacket,
};
use sentinel_events::{trace_event, EventBus, LogLevel};
use sentinel_ipc::Verdict;
use sentinel_policy::{PolicyConfig, PolicyManager};
use sentinel_rules::{RuleLoader, RuleRegistry};
use sentinel_scanner::{collect_targets, scan_parallel, scan_single_file};
use sentinel_storage::{QuarantineRecord, SqliteRepository, StorageRepository};
use std::fs;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub fn load_all_rules() -> RuleRegistry {
    let mut registry = RuleLoader::load_default_rules();
    let custom_path = SqliteRepository::default_path()
        .parent()
        .map(|d| d.join("custom_rules.txt"));
    if let Some(p) = custom_path {
        if let Ok(spec) = fs::read_to_string(&p) {
            let _ = RuleLoader::load_custom_lines(&mut registry, &spec);
        }
    }
    registry
}

pub fn print_engine_status() {
    let registry = load_all_rules();
    let containment = ContainmentEngine::new(EnforcementMode::Simulation);
    let db_path = SqliteRepository::default_path();
    let live_proc_count = LiveEndpointSensor::snapshot_now()
        .map(|v| v.len())
        .unwrap_or(0);

    let (backend, events_count, detections_count, quarantine_count, policy) =
        match SqliteRepository::open(db_path.clone()) {
            Ok(repo) => {
                let ev = repo.query_events(1000).map(|v| v.len()).unwrap_or(0);
                let det = repo.query_detections(1000).map(|v| v.len()).unwrap_or(0);
                let quar = repo.query_quarantine(1000).map(|v| v.len()).unwrap_or(0);
                let pol = repo
                    .load_latest_policy()
                    .ok()
                    .flatten()
                    .and_then(|s| PolicyConfig::from_json(&s).ok())
                    .unwrap_or_default();
                (repo.backend_name(), ev, det, quar, pol)
            }
            Err(_) => ("unavailable", 0, 0, 0, PolicyConfig::default()),
        };

    println!("\n--- Syborf Sentinel™ Engine Subsystems ---");
    println!("Detection Rules   : {} active", registry.len());
    println!("Storage Backend   : {} ({})", backend, db_path.display());
    println!(
        "Telemetry Counts  : {} event(s), {} detection(s), {} quarantine record(s)",
        events_count, detections_count, quarantine_count
    );
    println!(
        "Containment Mode  : {:?} (real-enforcement compiled={})",
        containment.mode(),
        ContainmentEngine::is_real_enforcement_compiled()
    );
    println!("Live OS Processes : {} visible", live_proc_count);
    println!("ETW Trace Status  : {}", probe_etw_capability().detail);
    println!(
        "Active Policy     : powershell={}, scripts={}, network={}",
        policy.powershell.as_str(),
        policy.scripts.as_str(),
        policy.network.as_str()
    );
    println!("Sensor ETW GUID   : {{B4A8E210-7C4F-4E31-9B12-5A8D7F10C3E1}}");
}

pub fn should_use_parallel_scanner(args: &[String]) -> bool {
    for arg in args {
        if matches!(arg.as_str(), "--parallel" | "--scanner" | "--archive") {
            return true;
        }
        let lower = arg.to_ascii_lowercase();
        if lower.ends_with(".ps1")
            || lower.ends_with(".bat")
            || lower.ends_with(".cmd")
            || lower.ends_with(".zip")
        {
            return true;
        }
    }
    false
}

pub fn run_scanner_cmd(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("Usage: sentinel scan <path> [--recursive] [--parallel <jobs>] [--json]");
        return 2;
    }

    let mut target: Option<PathBuf> = None;
    let mut recursive = false;
    let mut jobs: usize = 4;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--recursive" | "-r" => recursive = true,
            "--json" => json_output = true,
            "--scanner" | "--archive" | "--no-cache" => {}
            "--parallel" => {
                if i + 1 < args.len() {
                    if let Ok(parsed) = args[i + 1].parse::<usize>() {
                        jobs = parsed.max(1);
                    }
                    i += 1;
                }
            }
            "--worker" => {
                if i + 1 < args.len() {
                    i += 1;
                }
            }
            flag if flag.starts_with('-') => {
                eprintln!("Unknown scan option: {flag}");
                return 2;
            }
            path_arg => {
                if target.is_none() {
                    target = Some(PathBuf::from(path_arg));
                }
            }
        }
        i += 1;
    }

    let Some(root) = target else {
        eprintln!("Error: missing scan target path");
        return 2;
    };

    let targets = match collect_targets(&root, recursive) {
        Ok(list) => list,
        Err(e) => {
            eprintln!("Failed to enumerate targets at {}: {e}", root.display());
            return 2;
        }
    };

    if targets.is_empty() {
        println!("No scannable files found at {}", root.display());
        return 0;
    }

    let started = Instant::now();
    let reports = scan_parallel(&targets, jobs);
    let elapsed_ms = started.elapsed().as_millis();

    let mut worst_code = 0;
    for (idx, res) in reports.iter().enumerate() {
        match res {
            Ok(report) => {
                let code = match report.verdict {
                    Verdict::Clean => 0,
                    Verdict::Suspicious => 1,
                    Verdict::Malicious => 2,
                    Verdict::Unparseable => 3,
                };
                if code > worst_code {
                    worst_code = code;
                }

                if json_output {
                    println!(
                        "{{\"path\":\"{}\",\"kind\":\"{}\",\"verdict\":\"{}\",\"risk_score\":{},\"sha256\":\"{}\",\"archive_entries\":{},\"findings\":{}}}",
                        report.path.display().to_string().replace('\\', "\\\\").replace('"', "\\\""),
                        report.kind.as_str(),
                        report.verdict.as_str(),
                        report.risk_score,
                        report.sha256_hex,
                        report.archive_entries.len(),
                        report.findings.len()
                    );
                } else {
                    println!(
                        "[{:<11}] {:<4} score={:>3}/100 sha256={}.. file={}",
                        report.verdict.as_str(),
                        report.kind.as_str(),
                        report.risk_score,
                        &report.sha256_hex[..report.sha256_hex.len().min(16)],
                        report.path.display()
                    );
                    if !report.archive_entries.is_empty() {
                        println!(
                            "              archive_entries({}): {:?}",
                            report.archive_entries.len(),
                            report.archive_entries
                        );
                    }
                    for f in &report.findings {
                        println!(
                            "              - {} (sev={}): {}",
                            f.code, f.severity, f.detail
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("[ERROR] {}: {e}", targets[idx].display());
                if worst_code < 3 {
                    worst_code = 3;
                }
            }
        }
    }

    if !json_output {
        println!(
            "Scanned {} file(s) with {} thread(s) in {} ms.",
            targets.len(),
            jobs,
            elapsed_ms
        );
    }

    worst_code
}

pub fn run_events_cmd(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("history");
    match sub {
        "history" => {
            let mut limit = 20usize;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--limit" && i + 1 < args.len() {
                    if let Ok(n) = args[i + 1].parse::<usize>() {
                        limit = n.clamp(1, 500);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let Ok(repo) = SqliteRepository::open(SqliteRepository::default_path()) else {
                eprintln!("Failed to open Sentinel storage repository");
                return 1;
            };
            let events = repo.query_events(limit).unwrap_or_default();
            let detections = repo.query_detections(limit).unwrap_or_default();

            println!(
                "=== Stored Events (backend={}, showing up to {}) ===",
                repo.backend_name(),
                limit
            );
            if events.is_empty() {
                println!("  (no stored events yet; run `sentinel events simulate` to generate sample telemetry)");
            } else {
                println!(
                    "{:<5} {:<12} {:<15} {:<7} {:<18} PATH",
                    "ID", "TIMESTAMP", "TYPE", "PID", "PROCESS"
                );
                for row in &events {
                    println!(
                        "{:<5} {:<12} {:<15} {:<7} {:<18} {}",
                        row.id,
                        row.event.timestamp,
                        row.event.event_type.as_str(),
                        row.event.process_id,
                        row.event.process_name,
                        row.event.path
                    );
                }
            }

            println!("\n=== Stored Detections ===");
            if detections.is_empty() {
                println!("  (no stored detections yet)");
            } else {
                println!(
                    "{:<5} {:<9} {:<5} {:<26} {:<18} DETAIL",
                    "ID", "SEVERITY", "SCORE", "RULE", "PROCESS"
                );
                for d in &detections {
                    println!(
                        "{:<5} {:<9} {:<5} {:<26} {:<18} {}",
                        d.id, d.severity, d.score, d.rule_id, d.process_name, d.detail
                    );
                }
            }
            0
        }
        "simulate" => {
            let packets = vec![
                RawSensorPacket {
                    protocol_version: 1,
                    kind: RawSensorKind::ProcessCreate,
                    process_id: 4242,
                    parent_process_id: 1024,
                    timestamp: now_secs(),
                    image_or_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
                        .into(),
                    command_line: "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA".into(),
                },
                RawSensorPacket {
                    protocol_version: 1,
                    kind: RawSensorKind::FileCreate,
                    process_id: 5150,
                    parent_process_id: 4242,
                    timestamp: now_secs(),
                    image_or_path: r"C:\Users\Public\budget.locked".into(),
                    command_line: String::new(),
                },
            ];
            let mut sensor = MockKernelSensor::with_packets(packets);
            let etw = MockEtwProvider {
                enabled: true,
                ..Default::default()
            };
            let bus = EventBus::new();
            let rx = bus.subscribe();

            let count = match collect_and_dispatch(&mut sensor, &bus, &etw) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("Sensor dispatch failed: {e}");
                    return 1;
                }
            };

            let registry = RuleLoader::load_default_rules();
            let repo = SqliteRepository::open(SqliteRepository::default_path()).ok();

            println!(
                "Dispatched {count} simulated telemetry packet(s) through EventBus & RuleRegistry ({} rules):",
                registry.len()
            );

            for _ in 0..count {
                if let Ok(ev) = rx.recv() {
                    trace_event(
                        LogLevel::Info,
                        "cli.simulate",
                        "dispatched event",
                        Some(&ev),
                    );
                    if let Some(ref r) = repo {
                        let _ = r.save_event(&ev);
                    }
                    let hits = registry.evaluate_event(&ev);
                    let (max_sev, total_score) = sentinel_rules::RuleRegistry::summarize(&hits);
                    println!(
                        "  Event [{}] pid={} proc={} -> {} match(es), severity={}, score={}/100",
                        ev.event_type.as_str(),
                        ev.process_id,
                        ev.process_name,
                        hits.len(),
                        max_sev.as_str(),
                        total_score
                    );
                    for hit in &hits {
                        if let Some(ref r) = repo {
                            let _ = r.save_detection(&ev, hit);
                        }
                        println!(
                            "    * {} [{} | {}]: {}",
                            hit.rule_id,
                            hit.severity.as_str(),
                            hit.classification.as_str(),
                            hit.detail
                        );
                    }
                }
            }
            0
        }
        other => {
            eprintln!("Unknown `events` subcommand '{other}'. Try `check-chain`, `history`, or `simulate`.");
            2
        }
    }
}

pub fn run_quarantine_cmd(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let Ok(repo) = SqliteRepository::open(SqliteRepository::default_path()) else {
        eprintln!("Failed to open Sentinel storage repository");
        return 1;
    };

    match sub {
        "list" => {
            let mut limit = 25usize;
            if args.get(1).map(String::as_str) == Some("--limit") {
                if let Some(n) = args.get(2).and_then(|s| s.parse::<usize>().ok()) {
                    limit = n.clamp(1, 500);
                }
            }
            let records = repo.query_quarantine(limit).unwrap_or_default();
            println!(
                "=== Quarantine Vault Records (mode=Simulation default, backend={}) ===",
                repo.backend_name()
            );
            if records.is_empty() {
                println!("  (vault is empty)");
            } else {
                println!(
                    "{:<5} {:<12} {:<12} {:<16} PATH",
                    "ID", "TIMESTAMP", "MODE", "SHA256"
                );
                for r in &records {
                    let short_hash = &r.sha256_hex[..r.sha256_hex.len().min(14)];
                    println!(
                        "{:<5} {:<12} {:<12} {:<16} {} (reason: {})",
                        r.id, r.timestamp, r.mode, short_hash, r.original_path, r.reason
                    );
                }
            }
            0
        }
        "file" => {
            let Some(file_str) = args.get(1) else {
                eprintln!("Usage: sentinel quarantine file <path> [--enforce] [--reason <text>]");
                return 2;
            };
            let enforce = args.iter().any(|a| a == "--enforce");
            let reason = extract_flag_value(args, "--reason").unwrap_or("operator-request");
            let target = PathBuf::from(file_str);
            let sha256 = match scan_single_file(&target) {
                Ok(rep) => rep.sha256_hex,
                Err(e) => {
                    eprintln!("Unable to inspect {}: {e}", target.display());
                    return 2;
                }
            };

            let mode = if enforce {
                EnforcementMode::Enforce
            } else {
                EnforcementMode::Simulation
            };
            let mut engine = ContainmentEngine::new(mode);
            let vault_dir = ContainmentEngine::default_vault_dir();
            let vault_dest = ContainmentEngine::quarantine_dest_path(&target, &vault_dir, &sha256);
            match engine.quarantine_file(&target, &vault_dir, &sha256, reason) {
                Ok(action) => {
                    let rec = QuarantineRecord {
                        id: 0,
                        timestamp: action.timestamp,
                        original_path: target.display().to_string(),
                        vault_path: vault_dest.display().to_string(),
                        sha256_hex: sha256.clone(),
                        mode: if action.executed {
                            "Enforce".into()
                        } else {
                            "Simulation".into()
                        },
                        reason: reason.to_owned(),
                    };
                    let _ = repo.save_quarantine_record(&rec);
                    println!("Containment Decision : {}", action.detail);
                    println!("Vault Artifact       : {}", vault_dest.display());
                    println!("SHA-256              : {sha256}");
                    if !action.executed {
                        println!("Safety Note          : Simulation mode (use `--enforce` on a `real-enforcement` build for live moves).");
                    }
                    0
                }
                Err(e) => {
                    eprintln!("Quarantine action failed: {e}");
                    1
                }
            }
        }
        "restore" => {
            let Some(id) = args.get(1).and_then(|s| s.parse::<i64>().ok()) else {
                eprintln!("Usage: sentinel quarantine restore <id> [--enforce] [--reason <text>]");
                return 2;
            };
            let enforce = args.iter().any(|a| a == "--enforce");
            let reason = extract_flag_value(args, "--reason").unwrap_or("operator-restore");
            let records = repo.query_quarantine(500).unwrap_or_default();
            let Some(rec) = records.into_iter().find(|r| r.id == id) else {
                eprintln!("Quarantine record #{id} not found");
                return 2;
            };
            let vault_path = PathBuf::from(&rec.vault_path);
            if !vault_path.is_file() {
                eprintln!(
                    "Vault artifact '{}' does not exist on disk (simulated entry or already moved)",
                    rec.vault_path
                );
                return 1;
            }
            match scan_single_file(&vault_path) {
                Ok(rep) if !rec.sha256_hex.is_empty() && rep.sha256_hex != rec.sha256_hex => {
                    eprintln!(
                        "SHA-256 verification failed on vault artifact (expected {}, got {})",
                        rec.sha256_hex, rep.sha256_hex
                    );
                    return 1;
                }
                Err(e) => {
                    eprintln!("Unable to verify vault artifact: {e}");
                    return 1;
                }
                _ => {}
            }
            let mode = if enforce {
                EnforcementMode::Enforce
            } else {
                EnforcementMode::Simulation
            };
            let mut engine = ContainmentEngine::new(mode);
            match engine.restore_file(&vault_path, &PathBuf::from(&rec.original_path), reason) {
                Ok(action) => {
                    let _ = repo.save_quarantine_record(&QuarantineRecord {
                        id: 0,
                        timestamp: action.timestamp,
                        original_path: rec.original_path,
                        vault_path: rec.vault_path,
                        sha256_hex: rec.sha256_hex,
                        mode: if action.executed {
                            "Restored".into()
                        } else {
                            "SimulatedRestore".into()
                        },
                        reason: reason.to_owned(),
                    });
                    println!("Restore Decision     : {}", action.detail);
                    0
                }
                Err(e) => {
                    eprintln!("Restore failed: {e}");
                    1
                }
            }
        }
        "block-hash" => {
            let Some(sha256) = args.get(1) else {
                eprintln!("Usage: sentinel quarantine block-hash <sha256> [--reason <text>]");
                return 2;
            };
            let reason = extract_flag_value(args, "--reason").unwrap_or("operator-blocklist");
            let mut engine = ContainmentEngine::new(EnforcementMode::Simulation);
            let action = engine.block_hash(sha256, reason);
            let rec = QuarantineRecord {
                id: 0,
                timestamp: action.timestamp,
                original_path: "<hash-blocklist>".into(),
                vault_path: "blocklist".into(),
                sha256_hex: action.target.clone(),
                mode: "BlockHash".into(),
                reason: reason.to_owned(),
            };
            let _ = repo.save_quarantine_record(&rec);
            println!("Blocked Hash         : {}", action.target);
            println!("Detail               : {}", action.detail);
            0
        }
        other => {
            eprintln!(
                "Unknown `quarantine` subcommand '{other}'. Try `list`, `file`, or `block-hash`."
            );
            2
        }
    }
}

pub fn run_policy_cmd(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("show");
    let mut mgr = PolicyManager::new();
    let repo = SqliteRepository::open(SqliteRepository::default_path()).ok();

    match sub {
        "show" => {
            let policy = repo
                .as_ref()
                .and_then(|r| r.load_latest_policy().ok().flatten())
                .and_then(|json| PolicyConfig::from_json(&json).ok())
                .unwrap_or_else(|| mgr.active_policy().clone());
            println!("=== Active Syborf Sentinel™ Security Policy ===");
            println!("{}", policy.to_json());
            0
        }
        "validate" => {
            let Some(file_str) = args.get(1) else {
                eprintln!("Usage: sentinel policy validate <policy.json>");
                return 2;
            };
            let path = PathBuf::from(file_str);
            match mgr.load_policy(&path) {
                Ok(cfg) => match mgr.validate_policy(&cfg) {
                    Ok(()) => {
                        println!("Policy '{}' is VALID:", path.display());
                        println!("{}", cfg.to_json());
                        0
                    }
                    Err(e) => {
                        eprintln!("Policy validation error: {e}");
                        1
                    }
                },
                Err(e) => {
                    eprintln!("Failed to load policy '{}': {e}", path.display());
                    2
                }
            }
        }
        "apply" => {
            let Some(file_str) = args.get(1) else {
                eprintln!("Usage: sentinel policy apply <policy.json>");
                return 2;
            };
            let path = PathBuf::from(file_str);
            let cfg = match mgr.load_policy(&path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Failed to load policy '{}': {e}", path.display());
                    return 2;
                }
            };
            match mgr.apply_policy(cfg.clone()) {
                Ok(summary) => {
                    if let Some(ref r) = repo {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("custom-policy");
                        let _ = r.save_policy(name, &cfg.to_json(), now_secs());
                    }
                    println!("Policy applied successfully:");
                    println!(
                        "  encoded_powershell_blocked : {}",
                        summary.encoded_powershell_blocked
                    );
                    println!(
                        "  script_containment_active  : {}",
                        summary.script_containment_active
                    );
                    println!(
                        "  network_blocking_active    : {}",
                        summary.network_blocking_active
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Failed to apply policy: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("Unknown `policy` subcommand '{other}'. Try `show`, `validate`, or `apply`.");
            2
        }
    }
}

pub fn run_health_cmd() -> i32 {
    let t0 = Instant::now();
    let registry = RuleLoader::load_default_rules();
    let rules_us = t0.elapsed().as_micros();

    let t_db = Instant::now();
    let db_path = SqliteRepository::default_path();
    let db_status = match SqliteRepository::open(db_path.clone()) {
        Ok(repo) => format!("OK ({})", repo.backend_name()),
        Err(e) => format!("ERROR ({e})"),
    };
    let db_ms = t_db.elapsed().as_millis();

    let cache_entries = CleanFileCache::load_or_create(CleanFileCache::default_path())
        .map(|c| c.stats().entries)
        .unwrap_or(0);
    let total_startup_ms = t0.elapsed().as_millis();

    let t_pipe = Instant::now();
    let sample = sentinel_events::SecurityEvent::now(
        sentinel_events::EventType::ScriptExecute,
        1234,
        "powershell.exe",
        "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
    );
    let mut matched = 0usize;
    for _ in 0..1000 {
        matched += registry.evaluate_event(&sample).len();
    }
    let pipe_ms = t_pipe.elapsed().as_millis();

    let worker_status = match WorkerBroker::discover_adjacent() {
        Some(p) => format!("READY ({})", p.display()),
        None => "STANDBY (worker binary not adjacent yet; build workspace to stage)".to_owned(),
    };

    println!("=== Syborf Sentinel™ Engine Health & Target Check ===");
    println!(
        "Startup Latency     : {} ms (Target: < 2000 ms)",
        total_startup_ms
    );
    println!(
        "Rule Registry       : {} rule(s) loaded in {} us",
        registry.len(),
        rules_us
    );
    println!(
        "1000-Event Eval     : {} ms ({} rule match(es))",
        pipe_ms, matched
    );
    println!(
        "Storage Repository  : {} in {} ms [{}]",
        db_status,
        db_ms,
        db_path.display()
    );
    println!("Clean-File Cache    : {} entry/entries", cache_entries);
    println!("Worker Sandbox      : {}", worker_status);
    println!("Idle CPU Budget     : < 1% target (event-driven bus; zero busy-wait loops)");
    println!("Containment Default : Simulation (safe default)");
    0
}

pub fn run_update_cmd(args: &[String]) -> i32 {
    if args.first().map(String::as_str) == Some("--verify-signed") {
        let (Some(bundle), Some(manifest)) = (args.get(1), args.get(2)) else {
            eprintln!("Usage: sentinel update --verify-signed <bundle_path> <manifest.json> [expected_pubkey_hex]");
            return 2;
        };
        let pinned_pk = args.get(3).map(String::as_str);
        let bundle_path = PathBuf::from(bundle);
        let manifest_path = PathBuf::from(manifest);
        let actual_hash = match scan_single_file(&bundle_path) {
            Ok(rep) => rep.sha256_hex,
            Err(e) => {
                eprintln!(
                    "Unable to hash update bundle '{}': {e}",
                    bundle_path.display()
                );
                return 2;
            }
        };
        return match SignedBundleManifest::load_and_verify(
            &manifest_path,
            &bundle_path,
            &actual_hash,
            pinned_pk,
        ) {
            Ok(m) => {
                println!(
                    "Signed Update Check : VALID (version={}, channel={})",
                    m.version, m.channel
                );
                println!("SHA-256             : {}", m.sha256_hex);
                println!("Ed25519 PubKey      : {}", m.public_key_hex);
                0
            }
            Err(e) => {
                eprintln!("Signed Update Check : FAILED ({e})");
                1
            }
        };
    }
    if args.first().map(String::as_str) == Some("--verify") {
        let Some(bundle) = args.get(1) else {
            eprintln!("Usage: sentinel update --verify <bundle_path> <expected_sha256>");
            return 2;
        };
        let Some(expected) = args.get(2) else {
            eprintln!("Usage: sentinel update --verify <bundle_path> <expected_sha256>");
            return 2;
        };
        let path = PathBuf::from(bundle);
        return match scan_single_file(&path) {
            Ok(rep) => {
                if rep.sha256_hex.eq_ignore_ascii_case(expected.trim()) {
                    println!("Bundle Verification : OK ({})", path.display());
                    println!("SHA-256             : {}", rep.sha256_hex);
                    0
                } else {
                    eprintln!(
                        "Bundle Verification : MISMATCH (expected {}, got {})",
                        expected.trim(),
                        rep.sha256_hex
                    );
                    1
                }
            }
            Err(e) => {
                eprintln!("Unable to inspect update bundle '{}': {e}", path.display());
                2
            }
        };
    }

    println!("=== Syborf Sentinel™ Update Status ===");
    println!("Product             : Syborf Sentinel™ (Syborf Computer)");
    println!("Chief Architect     : Festus Wemwen Isibor");
    println!(
        "Installed Version   : v{} (Milestone v0.1.0-prealpha)",
        env!("CARGO_PKG_VERSION")
    );
    println!("Operating Mode      : Offline-First / Zero Cloud Telemetry");
    println!("Bundle Verification : Run `sentinel update --verify <bundle> <sha256>` before staging offline updates");
    println!("Release Channel     : https://github.com/syborfcomputer/syborf-sentinel/releases");
    0
}

pub fn extract_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            return Some(args[i + 1].as_str());
        }
        i += 1;
    }
    None
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
