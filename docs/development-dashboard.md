> **Docs Navigation:** [Architecture](Architecture.md) | [Engine Architecture](EngineArchitecture.md) | [Development Dashboard](development-dashboard.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Development Dashboard

**Project Owner:** Syborf Computer  
**Founder & Chief Architect:** Festus Wemwen Isibor  
**License:** Apache-2.0  

---

## Current Milestone

| Field | Value |
| --- | --- |
| **Milestone** | **1.3 — Buildable Rust Security Engine (`v0.1.0-prealpha`)** |
| **Build Status** | Buildable Workspace (`cargo fmt`, `cargo check`, `cargo clippy`, `cargo test`) |
| **Default Containment Mode** | `Simulation` (safe-by-default; `real-enforcement` feature gated) |
| **Zero-Dependency Local Core** | Pure Rust `std` + OS-native `winsqlite3.dll` / `libsqlite3` (offline-buildable) |

---

## Completed Work & Progress Tracking

| Track | Deliverable | Completion | Status |
| --- | --- | --- | --- |
| **Phase 1 — Core Event Pipeline** | `crates/sentinel-events` (`EventType`, `SecurityEvent`, `EventQueue`, `EventBus`, JSON + logging) | **100%** | Complete |
| **Phase 2 — Detection Engine** | `crates/sentinel-rules` (`DetectionRule`, 5 behavioral rules, `RuleRegistry`, `RuleLoader`) | **100%** | Complete |
| **Phase 3 — Storage Engine** | `crates/sentinel-storage` (`StorageRepository`, `SqliteRepository` parameterized FFI + fallback) | **100%** | Complete |
| **Phase 4 — Containment Engine** | `crates/sentinel-containment` (`quarantine_file`, `block_hash`, `terminate_process`, `suspend_process`) | **100%** | Complete |
| **Phase 5 — Windows Sensor** | `driver/sentinel-sensor` (`etw_provider.h`, `event_collector.h`) + `sentinel_core::sensor` | **85%** | Interfaces & Mocks Ready |
| **Phase 6 — File Scanner** | `crates/sentinel-scanner` (recursive, parallel, SHA-256, EXE/DLL/PS1/BAT/ZIP inspection) | **100%** | Complete |
| **Phase 7 — Policy Engine** | `crates/sentinel-policy` (`PolicyManager`, JSON validation & enforcement state) | **100%** | Complete |
| **Phase 8 — Command Line Interface** | `crates/sentinel-cli` (`status`, `events`, `scan`, `quarantine`, `policy`, `health`, `update`) | **100%** | Complete |
| **Phase 9 — Development Dashboard** | `docs/development-dashboard.md` | **100%** | Complete |
| **Phase 10 — Testing & Benchmarks** | Workspace unit tests + `engine_integration.rs` + `perf_benchmark.rs` | **100%** | Complete |
| **Phase 11 — GitHub Actions CI/CD** | `.github/workflows/{build,lint,security,release}.yml` | **100%** | Complete |
| **Phase 12 — Engine Documentation** | `docs/EngineArchitecture.md` | **100%** | Complete |

**Overall Milestone 1.3 Completion:** **~98%** (remaining 2% is live kernel-mode WDK compilation & test-signing in WDK CI runner).

---

## Performance & Resource Targets

| Metric | Target | Enforcement Mechanism |
| --- | --- | --- |
| **Idle CPU Usage** | `< 1%` | Condition-variable blocking queue & OS-event wait (no polling spin-loops) |
| **Cold Engine Startup** | `< 2 seconds` | Verified automatically in `perf_benchmark.rs` (`< 2000 ms` assertion) & `sentinel-cli health` |
| **Memory Footprint** | Minimal bounded buffers | Bounded `EventQueue`, `MAX_SCAN_PAYLOAD_BYTES` (64 MiB), streaming SHA-256 & zip header caps |
| **Event Pipeline Throughput** | High-throughput async/queued dispatch | Benchmarked over 10,000 events (`EventQueue` + `EventBus` + `RuleRegistry`) |

---

## Open Tasks

1. **Kernel Driver Build & WHQL/Test-Signing Pipeline:** Compile `driver/sentinel-sensor/sentinel_sensor.c` inside a Windows Driver Kit (WDK) runner and validate minifilter callback registration in a Windows VM.
2. **Real-Time ETW Consumer Event Callback (`OpenTraceW` / `ProcessTrace`):** Extend `etw_consumer.rs` trace session controller (`StartTraceW` / `EnableTraceEx2` already implemented) with live `ProcessTrace` callback parsing alongside the active `LiveEndpointSensor`.
3. **Phase 2 Copy-on-Write Rollback Engine:** Integrate VSS / transactional filesystem snapshots prior to destructive write operations.

---

## Technical Debt

- **Offline / Pure-`std` JSON & SQLite FFI Layer:** To remain buildable in zero-network or restricted TLS environments without external crates, `sentinel-events`, `sentinel-policy`, and `sentinel-storage` implement lightweight internal JSON helpers and direct `winsqlite3.dll` / `libsqlite3` FFI bindings. Future online enterprise builds may optionally replace these adapters behind feature flags with `serde`, `tokio`, `tracing`, and `rusqlite` without changing public crate traits.
- **WDK Header Compilation:** `driver/sentinel-sensor/etw_provider.h` and `event_collector.h` define production C structures alongside `mock` adapters and await WDK compiler verification in a dedicated VM pipeline.

---

## Next Sprint — Milestone 1.4 (`v0.2.0-alpha` Preparation)

1. ~~Live Windows Service wrapper (`SERVICE_WIN32_OWN_PROCESS`)~~ *(Done in `sentinel-cli service run|install|uninstall|status`)*.
2. ~~Detached Ed25519 update manifest verification~~ *(Done in `sentinel-core::bundle_verify` & `sentinel-cli update --verify-signed`)*.
3. Full `OpenTraceW` / `ProcessTrace` ETW kernel-event callback decoding (building on `StartTraceW` / `EnableTraceEx2` controller).
4. WDK minifilter CI build job & signed `.sys` test-harness smoke tests.
5. Ransomware pre-encryption canary files & volume rollback prototype (Phase 2 kickoff).
