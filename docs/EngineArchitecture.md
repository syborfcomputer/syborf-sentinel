> **Docs Navigation:** [Architecture](Architecture.md) | [Engine Architecture](EngineArchitecture.md) | [Development Dashboard](development-dashboard.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Engine Architecture (Milestone 1.3)

**Project Owner:** Syborf Computer  
**Founder & Chief Architect:** Festus Wemwen Isibor  
**Status:** Buildable Rust Security Engine (`v0.1.0-prealpha`)  

---

## 1. Workspace Crate Topology & Responsibilities

```mermaid
flowchart LR
    CLI["sentinel-cli\n(Operator CLI & Diagnostics)"] --> CORE["sentinel-core\n(Broker, Cache, Correlator, Sensor)"]
    CLI --> EV["sentinel-events\n(EventType, SecurityEvent, Queue, Bus)"]
    CLI --> RULES["sentinel-rules\n(DetectionRule, RuleRegistry, Loader)"]
    CLI --> STORE["sentinel-storage\n(Repository + winsqlite3 / Fallback)"]
    CLI --> CONT["sentinel-containment\n(Simulation & Gated Enforcement)"]
    CLI --> SCAN["sentinel-scanner\n(Parallel EXE/DLL/PS1/BAT/ZIP)"]
    CLI --> POL["sentinel-policy\n(JSON PolicyManager & Validator)"]

    CORE --> IPC["sentinel-ipc\n(Strict Framed Wire Protocol)"]
    CORE --> EV
    SCAN --> WORK["sentinel-worker\n(Sandboxed Static & PE Analyzer)"]
    SCAN --> IPC
    WORK --> IPC
    RULES --> EV
    STORE --> EV
    STORE --> RULES
```

| Crate / Component | Responsibility |
| --- | --- |
| `crates/sentinel-events` | Canonical `EventType` enum, `SecurityEvent` struct + path/process normalization, JSON serialization, bounded thread-safe `EventQueue`, multi-subscriber `EventBus`, and structured diagnostic logging (`trace_event`). |
| `crates/sentinel-rules` | `DetectionRule` trait, severity levels (`Low`, `Medium`, `High`, `Critical`), MITRE-aligned `ThreatClassification`, `RuleRegistry`, `RuleLoader`, and 5 built-in behavioral rules (Encoded PowerShell, Suspicious Scripts, LOLBins, Ransomware Indicators, Credential Dumping). |
| `crates/sentinel-storage` | Repository pattern (`StorageRepository` trait) backed by OS-native SQLite (`winsqlite3.dll` on Windows / `libsqlite3` on Unix) via parameterized prepared statements (`sqlite3_prepare_v2`), with automatic JSONL fallback when SQLite shared libraries are absent. |
| `crates/sentinel-containment` | `ContainmentEngine` providing `quarantine_file()`, `block_hash()`, `terminate_process()`, and `suspend_process()`. Defaults unconditionally to `EnforcementMode::Simulation`; real execution requires **both** the `real-enforcement` Cargo feature and explicit `EnforcementMode::Enforce`, while protecting critical PIDs (`0`, `4`, self). |
| `crates/sentinel-scanner` | Extension-aware scanner across `EXE`, `DLL`, `PS1`, `BAT`, and `ZIP` artifacts: recursive directory traversal (symlink-safe), bounded reads (`MAX_SCAN_PAYLOAD_BYTES`), SHA-256 hashing, PE/script heuristics, central/local ZIP header inspection, and scoped worker thread pool (`scan_parallel`). |
| `crates/sentinel-policy` | `PolicyManager` supporting JSON policies (`powershell`, `scripts`, `network` levels across `monitor`, `restricted`, `strict`, `block`) with `load_policy()`, `validate_policy()`, and `apply_policy()`. |
| `crates/sentinel-core` | Privileged orchestration layer: `CleanFileCache` (VolumeSerial + FileId + USN), `ProcessCorrelator`, job-isolated `WorkerBroker`, and `sensor` telemetry adapters (`TelemetrySource`, `EtwProvider`, `SecureTelemetryAdapter`, `MockKernelSensor`). |
| `crates/sentinel-ipc` | Shared verdict types (`Clean`, `Suspicious`, `Malicious`, `Unparseable`), findings, limits (`MAX_SCAN_PAYLOAD_BYTES`), and framing helpers with zero heavy parsing dependencies. |
| `crates/sentinel-worker` | Depersonalized sandboxed PE analyzer and SHA-256 digest engine running inside hardened Windows Job Object / Linux `seccomp` boundaries. |
| `crates/sentinel-cli` | Unified operator CLI exposing `status`, `events`, `scan`, `quarantine`, `policy`, `health`, `update`, `cache`, and `version`. |
| `driver/sentinel-sensor` | Windows Kernel Minifilter & ETW interface contracts (`sentinel_sensor.c`, `sentinel_sensor_shared.h`, `etw_provider.h`, `event_collector.h`). |

---

## 2. End-to-End Event & Data Flow

```mermaid
sequenceDiagram
    participant Sensor as Kernel / ETW Sensor
    participant Adapter as SecureTelemetryAdapter
    participant Bus as EventBus & EventQueue
    participant Rules as RuleRegistry
    participant Store as SqliteRepository
    participant Contain as ContainmentEngine

    Sensor->>Adapter: RawSensorPacket (protocol v1, bounded fields)
    Adapter->>Adapter: Validate bounds & normalize process/path
    Adapter->>Bus: Publish normalized SecurityEvent
    Bus->>Rules: Evaluate registered DetectionRules
    Rules-->>Store: save_event() & save_detection()
    alt Score >= Policy Threshold
        Rules->>Contain: Trigger quarantine / hash block / suspend
        Contain-->>Store: save_quarantine_record() (Simulation by default)
    end
```

---

## 3. Threat Evaluation & File Scan Flow

```mermaid
flowchart TD
    IN["Target Path or Event"] --> ROUTE{"Binary PE vs Script vs Archive vs Telemetry?"}
    ROUTE -->|".exe / .dll"| CACHE{"CleanFileCache Hit?"}
    CACHE -->|"Hit"| CLEAN["Fast Clean Return"]
    CACHE -->|"Miss"| WORKER["Sandboxed Worker / sentinel-scanner"]
    ROUTE -->|".ps1 / .bat"| SCRIPT["Script Pattern & Download-Cradle Heuristic"]
    ROUTE -->|".zip"| ARCHIVE["Bounded Local ZIP Header Inspector (<= 512 entries)"]
    ROUTE -->|"Process / File / Reg / Net"| RULEENG["RuleRegistry (Encoded PS, LOLBin, Ransomware, Creds)"]

    WORKER --> VERDICT["Aggregate Score (0-100) + Verdict"]
    SCRIPT --> VERDICT
    ARCHIVE --> VERDICT
    RULEENG --> VERDICT
```

---

## 4. Containment & Safety Architecture

To prevent accidental endpoint disruption during development, auditing, or CI runs:

1. **Safe Default Mode (`EnforcementMode::Simulation`):** Calling `quarantine_file()`, `terminate_process()`, or `suspend_process()` records full audit trails and storage records without modifying live user files or killing processes unless explicitly overridden.
2. **Dual-Gate Activation:** Destructive or interrupting OS calls only execute when compiled with `--features real-enforcement` **and** instantiated with `EnforcementMode::Enforce`.
3. **Critical PID Guard:** PIDs `0`, `4`, and the current sentinel process ID are unconditionally blocked before any handle/signal call.
4. **Operator Control Integration:** `sentinel-cli policy` validates consistency (e.g., rejecting `powershell: monitor` combined with `scripts: block`) before persisting active configuration in `SqliteRepository`.

---

## 5. Offline-First & Performance Design

- **Zero External Network Requirement:** Core detection, hashing, SQLite persistence (`winsqlite3.dll` / `libsqlite3`), and policy evaluation execute 100% locally with zero outbound telemetry.
- **Minimal Overhead:** Blocking condition-variable queues eliminate idle spin-waits (`< 1%` idle CPU target), while `CleanFileCache` + bounded thread pools keep cold startup `< 2 seconds` and file/event inspection high-throughput.
