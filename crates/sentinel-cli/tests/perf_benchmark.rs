use sentinel_events::{EventBus, EventQueue, EventType, SecurityEvent};
use sentinel_policy::PolicyManager;
use sentinel_rules::RuleLoader;
use sentinel_scanner::{scan_parallel, FileKind};
use sentinel_storage::SqliteRepository;
use std::fs;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[test]
fn benchmark_startup_and_high_throughput_event_pipeline() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work = std::env::temp_dir().join(format!("syborf_bench_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&work).expect("create bench dir");

    // 1. Measure engine cold startup (Rules + PolicyManager + Repository open)
    let startup_t0 = Instant::now();
    let registry = RuleLoader::load_default_rules();
    let _policy = PolicyManager::new();
    let _repo = SqliteRepository::open(work.join("bench.db")).expect("open bench db");
    let startup_ms = startup_t0.elapsed().as_millis();
    assert!(
        startup_ms < 2000,
        "startup exceeded 2000 ms budget: {startup_ms} ms"
    );

    // 2. Measure 10,000-event queue -> bus -> detection pipeline throughput
    let events_count = 10_000usize;
    let queue = EventQueue::new(events_count + 16);
    let bus = EventBus::new();
    let rx = bus.subscribe();

    let pipe_t0 = Instant::now();
    for i in 0..events_count {
        let ev = if i % 10 == 0 {
            SecurityEvent {
                timestamp: 1700000000 + i as u64,
                event_type: EventType::ScriptExecute,
                process_id: 2000 + (i as u32 % 100),
                process_name: "powershell.exe".into(),
                path: "powershell.exe -EncodedCommand ZQBjAGgAbwA=".into(),
            }
        } else {
            SecurityEvent {
                timestamp: 1700000000 + i as u64,
                event_type: EventType::FileCreate,
                process_id: 3000 + (i as u32 % 100),
                process_name: "notepad.exe".into(),
                path: r"C:\Users\Public\notes.txt".into(),
            }
        };
        assert!(!queue.push(ev), "enqueue bench event without eviction");
    }

    let mut matched_rules = 0usize;
    while let Some(ev) = queue.try_pop() {
        assert_eq!(bus.publish(ev), 1, "publish bench event");
        let recv_ev = rx.recv().expect("recv bench event");
        matched_rules += registry.evaluate_event(&recv_ev).len();
    }
    let pipe_elapsed = pipe_t0.elapsed();
    let secs = pipe_elapsed.as_secs_f64().max(0.000_001);
    let eps = events_count as f64 / secs;
    println!(
        "BENCHMARK startup={}ms | 10k_event_pipeline={:.2}ms ({:.0} events/sec, {} matches)",
        startup_ms,
        secs * 1000.0,
        eps,
        matched_rules
    );
    assert_eq!(matched_rules, events_count / 10);
    assert!(eps > 1000.0, "event throughput below minimum threshold");

    // 3. Parallel file scanner throughput across 24 files
    let mut files = Vec::new();
    for idx in 0..24 {
        let p = work.join(format!("sample_{idx}.ps1"));
        fs::write(&p, "Write-Output 'Syborf Sentinel benchmark'\n").expect("write bench file");
        files.push(p);
    }
    let scan_t0 = Instant::now();
    let reports = scan_parallel(&files, 4);
    let scan_ms = scan_t0.elapsed().as_millis();
    assert_eq!(reports.len(), 24);
    assert_eq!(
        reports[0].as_ref().expect("scan report").kind,
        FileKind::Ps1
    );
    println!("BENCHMARK parallel_scan_24_files_4_threads={}ms", scan_ms);

    let _ = fs::remove_dir_all(&work);
}
