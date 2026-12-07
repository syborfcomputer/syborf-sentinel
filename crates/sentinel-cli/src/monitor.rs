use crate::commands::{extract_flag_value, load_all_rules, now_secs};
use sentinel_containment::{ContainmentEngine, EnforcementMode};
use sentinel_core::etw_consumer::AdaptiveEndpointSensor;
use sentinel_core::live_sensor::LiveEndpointSensor;
use sentinel_core::sensor::{collect_and_dispatch, MockEtwProvider};
use sentinel_events::{trace_event, EventBus, LogLevel};
use sentinel_ipc::Verdict;
use sentinel_rules::{DetectionResult, RuleRegistry, ThreatClassification, ThreatSeverity};
use sentinel_scanner::scan_parallel;
use sentinel_storage::{QuarantineRecord, SqliteRepository, StorageRepository};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Runtime options for live user-mode endpoint monitoring.
pub struct MonitorOptions {
    pub watch_dirs: Vec<PathBuf>,
    pub enforce: bool,
    pub interval_ms: u64,
    pub cycles: usize,
    pub quiet: bool,
}

impl Default for MonitorOptions {
    fn default() -> Self {
        Self {
            watch_dirs: LiveEndpointSensor::default_watch_dirs(),
            enforce: false,
            interval_ms: 1000,
            cycles: 0,
            quiet: false,
        }
    }
}

pub fn run_monitor_cmd(args: &[String]) -> i32 {
    let mut watch_dirs = Vec::new();
    let mut enforce = false;
    let mut interval_ms = 1000u64;
    let mut cycles = 0usize;
    let mut quiet = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--watch" => {
                if i + 1 < args.len() {
                    watch_dirs.push(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else {
                    eprintln!("Error: --watch requires a directory path");
                    return 2;
                }
            }
            "--enforce" => {
                enforce = true;
                i += 1;
            }
            "--quiet" | "-q" => {
                quiet = true;
                i += 1;
            }
            "--once" => {
                cycles = 2; // cycle 1 seeds baseline, cycle 2 inspects live changes
                i += 1;
            }
            "--interval-ms" => {
                if let Some(val) = extract_flag_value(&args[i..], "--interval-ms")
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    interval_ms = val.clamp(100, 60_000);
                }
                i += 2;
            }
            "--cycles" => {
                if let Some(val) =
                    extract_flag_value(&args[i..], "--cycles").and_then(|s| s.parse::<usize>().ok())
                {
                    cycles = val;
                }
                i += 2;
            }
            other => {
                eprintln!(
                    "Unknown monitor option '{other}'. Supported: --watch <dir> --enforce --interval-ms <ms> --cycles <n> --once --quiet"
                );
                return 2;
            }
        }
    }

    if watch_dirs.is_empty() {
        watch_dirs = LiveEndpointSensor::default_watch_dirs();
    }

    let opts = MonitorOptions {
        watch_dirs,
        enforce,
        interval_ms,
        cycles,
        quiet,
    };

    let stop = Arc::new(AtomicBool::new(false));
    run_monitor_loop(opts, stop)
}

pub fn run_monitor_loop(opts: MonitorOptions, stop: Arc<AtomicBool>) -> i32 {
    let registry = load_all_rules();
    let repo = match SqliteRepository::open(SqliteRepository::default_path()) {
        Ok(r) => Some(r),
        Err(e) => {
            eprintln!("Warning: storage repository unavailable ({e})");
            None
        }
    };

    let mode = if opts.enforce {
        EnforcementMode::Enforce
    } else {
        EnforcementMode::Simulation
    };
    let mut containment = ContainmentEngine::new(mode);
    let vault_dir = ContainmentEngine::default_vault_dir();

    let mut sensor = AdaptiveEndpointSensor::new(opts.watch_dirs.clone());
    let etw = MockEtwProvider {
        enabled: true,
        ..Default::default()
    };
    let bus = EventBus::new();
    let rx = bus.subscribe();

    if !opts.quiet {
        println!("=== Syborf Sentinel™ Live Endpoint Monitor ===");
        println!(
            "Mode              : {:?} (compiled real-enforcement={})",
            mode,
            ContainmentEngine::is_real_enforcement_compiled()
        );
        println!("ETW Telemetry     : {}", sensor.etw_capability().detail);
        println!("Rules Loaded      : {}", registry.len());
        println!("Poll Interval     : {} ms", opts.interval_ms);
        println!("Watched Paths     :");
        for d in sensor.inner_mut().watch_dirs() {
            println!("  - {}", d.display());
        }
        if opts.enforce && !ContainmentEngine::is_real_enforcement_compiled() {
            println!("NOTE: Rebuild with `--features real-enforcement` to execute live moves/terminations.");
        }
        println!("Monitoring active (press Ctrl+C to stop)...\n");
    }

    let mut iteration = 0usize;
    while !stop.load(Ordering::Relaxed) {
        iteration += 1;

        match collect_and_dispatch(&mut sensor, &bus, &etw) {
            Ok(dispatched) => {
                for _ in 0..dispatched {
                    if let Ok(ev) = rx.recv() {
                        if let Some(ref r) = repo {
                            let _ = r.save_event(&ev);
                        }
                        let hits = registry.evaluate_event(&ev);
                        if !hits.is_empty() {
                            let (sev, score) = RuleRegistry::summarize(&hits);
                            trace_event(LogLevel::Warn, "monitor.rule", "rule matched", Some(&ev));
                            if !opts.quiet {
                                println!(
                                    "[ALERT] {:?} (score={}/100) pid={} proc={} path={}",
                                    sev, score, ev.process_id, ev.process_name, ev.path
                                );
                            }
                            for h in &hits {
                                if let Some(ref r) = repo {
                                    let _ = r.save_detection(&ev, h);
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                if !opts.quiet {
                    eprintln!("[MONITOR ERROR] sensor poll failed: {e}");
                }
            }
        }

        let dropped = sensor.inner_mut().take_changed_files();
        if !dropped.is_empty() {
            let reports = scan_parallel(&dropped, 2);
            for (idx, res) in reports.into_iter().enumerate() {
                if let Ok(rep) = res {
                    if matches!(rep.verdict, Verdict::Suspicious | Verdict::Malicious) {
                        let ev = sentinel_events::SecurityEvent::now(
                            sentinel_events::EventType::FileCreate,
                            std::process::id(),
                            rep.path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("file"),
                            rep.path.display().to_string(),
                        );
                        let sev = if rep.verdict == Verdict::Malicious {
                            ThreatSeverity::Critical
                        } else {
                            ThreatSeverity::High
                        };
                        let det = DetectionResult {
                            matched: true,
                            rule_id: "SCANNER.LIVE_DROP".into(),
                            severity: sev,
                            score: rep.risk_score,
                            classification: ThreatClassification::Impact,
                            detail: format!(
                                "Live scanner flagged {} as {} (score={})",
                                rep.kind.as_str(),
                                rep.verdict.as_str(),
                                rep.risk_score
                            ),
                        };
                        if let Some(ref r) = repo {
                            let _ = r.save_event(&ev);
                            let _ = r.save_detection(&ev, &det);
                        }
                        if !opts.quiet {
                            println!(
                                "[SCAN {}] score={}/100 sha256={}.. file={}",
                                rep.verdict.as_str(),
                                rep.risk_score,
                                &rep.sha256_hex[..rep.sha256_hex.len().min(12)],
                                dropped[idx].display()
                            );
                        }

                        if rep.verdict == Verdict::Malicious {
                            let _ = containment.block_hash(&rep.sha256_hex, "SCANNER.LIVE_DROP");
                            let q_dest = ContainmentEngine::quarantine_dest_path(
                                &dropped[idx],
                                &vault_dir,
                                &rep.sha256_hex,
                            );
                            if let Ok(action) = containment.quarantine_file(
                                &dropped[idx],
                                &vault_dir,
                                &rep.sha256_hex,
                                "SCANNER.LIVE_DROP",
                            ) {
                                if let Some(ref r) = repo {
                                    let _ = r.save_quarantine_record(&QuarantineRecord {
                                        id: 0,
                                        timestamp: now_secs(),
                                        original_path: dropped[idx].display().to_string(),
                                        vault_path: q_dest.display().to_string(),
                                        sha256_hex: rep.sha256_hex.clone(),
                                        mode: if action.executed {
                                            "Enforce".into()
                                        } else {
                                            "Simulation".into()
                                        },
                                        reason: "SCANNER.LIVE_DROP".into(),
                                    });
                                }
                                if !opts.quiet {
                                    println!("  -> Containment: {}", action.detail);
                                }
                            }
                        }
                    }
                }
            }
        }

        if opts.cycles > 0 && iteration >= opts.cycles {
            break;
        }
        std::thread::sleep(Duration::from_millis(opts.interval_ms));
    }

    0
}
