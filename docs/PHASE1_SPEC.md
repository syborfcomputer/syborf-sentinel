> **Docs Navigation:** [Architecture](Architecture.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Phase 1 Technical Specification (Windows)

**Milestone:** Phase 1 — Foundation, Open Telemetry & Sandboxed Scanner  
**Organization:** Syborf Computer  
**Status:** Draft v0.1 (RFC)  
**Target OS:** Windows 10 (22H2+) / Windows 11 (x64 & ARM64)

---

## 1. Phase 1 Objectives & Scope

Phase 1 establishes the **tamper-resistant telemetry pipeline, sandboxed parsing boundary, clean-file caching engine, and public benchmark harness** before enabling active blocking or kernel-level remediation in Phase 2.

### In Scope (Phase 1)
1. **Minimal Kernel Sensor (`sentinel-sensor.sys`):** Observe-only telemetry for process lifecycle, image loads, and file system events via an NTFS/ReFS Minifilter.
2. **Core Protection Service (`sentinel-core.exe`):** Manages driver communication, correlates events, maintains the USN Journal clean-file cache, and orchestrates worker scans.
3. **Sandboxed Parser & Scanner (`sentinel-worker.exe`):** Unprivileged, isolated worker process for safe PE inspection, entropy/packer analysis, and static rule matching.
4. **CLI & Event Inspector (`sentinel-cli.exe`):** Developer-friendly command-line tool for on-demand scans, cache metrics, and live JSON/text event streaming.
5. **Public Benchmark & Regression Harness (`bench/`):** Reproducible test runner measuring ATT&CK telemetry coverage, clean-toolchain false positives, and CPU/I/O overhead.

### Explicitly Deferred to Phase 2–4
* Active ransomware copy-on-write file rollback & automated process kill/quarantine (Phase 2)
* Inline LOLBin blocking & AMSI live script enforcement (Phase 2)
* Production EV/WHQL signing, ELAM + PPL enforcement, and BYOVD driver blocklists (Phase 3)
* WFP network filtering, GUI desktop app, cloud reputation lookups, and Linux/macOS agents (Phase 3–4)

---

## 2. Architecture & Trust Boundaries

```mermaid
flowchart TD
    FS["Windows OS / NTFS / Process Subsystem"] -->|"IRP & Notify Callbacks"| DRV["sentinel-sensor.sys (Ring 0 - Minimal C/WDK Driver)"]
    DRV -->|"FltSendMessage & Event Ring"| CORE["sentinel-core.exe (Rust Windows Service)"]
    CORE -->|"Check Volume, FileId, USN, SHA-256"| CACHE["Clean-File Cache (LMDB / SQLite)"]
    CORE -->|"Read-Only Handle / Mapped Bytes"| WORK["sentinel-worker.exe (Sandboxed Rust Worker)"]
    WORK -->|"Structured Scan Verdict"| CORE
    CORE -->|"Telemetry Stream & CLI Output"| CLI["sentinel-cli.exe / JSON Event Log"]
```

### Trust-Boundary Rules
* **No Ring 0 Parsing:** `sentinel-sensor.sys` **never** parses PE headers, ZIP archives, scripts, or detection rules.
* **Crash-Isolated Workers:** If a malformed or weaponized file triggers a panic, OOM, or infinite loop inside `sentinel-worker.exe`, `sentinel-core.exe` terminates the Job Object, recycles the worker, and records the anomaly without affecting OS stability.
* **No `NEITHER_IO` in Kernel:** All user-kernel communication uses Filter Manager Communication Ports (`FltCreateCommunicationPort`) or `METHOD_BUFFERED` IOCTLs with explicit buffer-length validation.

---

## 3. Technology Stack

| Component | Language / Framework | Rationale |
| :--- | :--- | :--- |
| **`sentinel-sensor.sys`** | **C (WDK)** with `/W4 /WX`, SAL annotations, `/analyze` | Mature WDK support for Minifilter, `PsSetCreateProcessNotifyRoutineEx`, and future ELAM/PPL certification; kept under ~3,500 LOC. |
| **`sentinel-core.exe`** | **Rust** (`windows-rs`, `tokio`) | Memory safety for IPC, concurrency, caching, and rule orchestration with minimal RAM footprint and no GC pauses. |
| **`sentinel-worker.exe`** | **Rust** (`goblin` / safe custom parsers, YARA-X) | Eliminates memory-corruption CVEs in untrusted file parsing; runs inside Windows AppContainer + Job Object limits. |
| **`sentinel-cli.exe`** | **Rust** (`clap`, `serde_json`) | Fast, single-binary CLI supporting human-readable and machine-parsable JSON output. |
| **Benchmark Harness** | **Python / PowerShell + Atomic Red Team** | Reproducible VM orchestration for ATT&CK telemetry checks, compile-speed benchmarks, and clean-corpus scans. |

---

## 4. Component Specifications

### 4.1 Kernel Sensor (`sentinel-sensor.sys`)
* **Callbacks Registered:**
  * `FltRegisterFilter`: Post-`IRP_MJ_CREATE` (executable/script/archive creation & open-for-execute), `IRP_MJ_SET_INFORMATION` (renames/deletes for future ransomware telemetry), `IRP_MJ_WRITE` (optional throttled dirty-write tracking).
  * `PsSetCreateProcessNotifyRoutineEx`: Captures PID, PPID, creator thread/process, image path, and sanitized command line.
  * `PsSetLoadImageNotifyRoutine`: Captures DLL and driver image load paths and base addresses.
* **Device Hardening:**
  * Communication port created with strict security descriptor (`SDDL_DEVOBJ_SYS_ALL_ADM_ALL`) so non-admin processes cannot connect or spoof events.
  * Context caching (`FLT_STREAMHANDLE_CONTEXT` / `FLT_STREAM_CONTEXT`) marks already-inspected file streams in-memory to avoid flooding user mode on repeated reads.

### 4.2 Core Service (`sentinel-core.exe`) & Clean-File Cache
* **USN Journal + File-Identity Caching:**
  * Cache key: `(VolumeSerialNumber, FileId_128bit, FileSize, LastWriteTime, UsnNumber)`.
  * Cached attributes: `SHA-256`, Authenticode signature status (`ValidSigned` / `Unsigned` / `Revoked`), signer subject, and `ScannedRuleSetVersion`.
  * **Fast Path:** If the file's `USN`, size, and timestamp match the cache and `ScannedRuleSetVersion` is current, `sentinel-core` skips spawning a worker scan—keeping compiler and IDE workloads near native speed.
* **Event Correlation Buffer:**
  * Maintains a short-window in-memory process tree (e.g., last 15 minutes of parent-child relationships) to flag suspicious chains (such as browser/Office -> `powershell.exe` / `cmd.exe` / `mshta.exe`) in telemetry logs.

### 4.3 Sandboxed Scanner Worker (`sentinel-worker.exe`)
* **OS Sandbox Restrictions Applied by `sentinel-core`:**
  * **Low Integrity / AppContainer** token with zero network capabilities (`InternetClient` disabled).
  * **Process Mitigations (`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`):**
    * `PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON` (or signed-only binary load)
    * `PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON` (ACG)
    * `PROCESS_CREATION_MITIGATION_POLICY_CHILD_PROCESS_CREATION_BLOCKED`
    * Strict handle checks and ASLR/DEP enforced.
  * **Job Object Quotas:** Strict per-scan wall-clock timeout (e.g., 5s default), memory cap (e.g., 256 MB), and CPU limit.
* **Phase 1 Inspection Pipeline:**
  1. Read-only mapped file slice passed over validated IPC (`sentinel-ipc`).
  2. Safe PE header & section parser (imports, suspicious section names, high-entropy packed sections, timestamp/overlay anomalies).
  3. Authenticode signer metadata check (handled safely via isolated broker without blocking on slow network CRL timeouts).
  4. Static pattern matching (YARA-X rules) returning structured match metadata + confidence score.

### 4.4 Operator CLI (`sentinel-cli.exe`)
Planned Phase 1 commands:
* `sentinel status` — Driver connection state, worker health, cache hit rate, and idle resource usage.
* `sentinel scan <path> [--recursive] [--json]` — Runs on-demand sandboxed scan leveraging the clean-file cache (`--no-cache` to force rescan).
* `sentinel events tail [--process <name>] [--json]` — Streams correlated process/file/image telemetry in real time.
* `sentinel cache stats | clear` — Displays hit/miss ratio or resets cached verdicts.

---

## 5. Proposed Repository Layout

```text
syborf-sentinel/
├── README.md
├── BLUEPRINT.md
├── SECURITY.md
├── CONTRIBUTING.md
├── LICENSE
├── docs/
│   └── PHASE1_SPEC.md
├── driver/
│   └── sentinel-sensor/       # C/WDK minimal Minifilter + notify callbacks
├── crates/
│   ├── sentinel-ipc/          # Versioned shared IPC structs & fuzz targets
│   ├── sentinel-core/         # Windows service, USN clean-file cache, process tree
│   ├── sentinel-worker/       # AppContainer sandboxed PE/entropy/YARA-X scanner
│   └── sentinel-cli/          # CLI tool for scans, status, and telemetry tailing
└── bench/
    ├── attck/                 # Atomic Red Team Phase 1 telemetry verification scripts
    ├── clean-corpus/          # False-positive regression against dev toolchains
    └── perf/                  # Idle CPU, RAM, and compiler I/O overhead harness
```

---

## 6. Phase 1 Build Milestones

1. **Milestone 1.1 — Sandboxed Scanner & IPC (`sentinel-ipc`, `sentinel-worker`, `sentinel-cli`):**  
   Build the Rust workspace, strict IPC protocol, AppContainer worker launcher, PE/entropy analyzer, and YARA-X engine. *(Developable and fuzzable immediately on standard Windows without test-signing.)*
2. **Milestone 1.2 — Core Service & USN Clean-File Cache (`sentinel-core`):**  
   Implement the Windows service, NTFS USN Journal / FileId cache, process-tree correlator, and `sentinel scan` + `sentinel cache` CLI flows.
3. **Milestone 1.3 — Minimal Kernel Sensor (`sentinel-sensor.sys`):**  
   Implement the Minifilter, process/image notify routines, and Filter Manager communication port inside a test-signed Hyper-V / VMware dev VM.
4. **Milestone 1.4 — Open Benchmark Harness & v0.1-alpha Release (`bench/`):**  
   Run the Phase 1 exit-gate benchmarks and publish reproducible telemetry, false-positive, and performance numbers publicly.

---

## 7. Phase 1 Exit Gates (Definition of Done)

Phase 1 is **not** complete until all six measurable gates pass in CI / test VMs:

| Gate | Requirement |
| :--- | :--- |
| **1. Idle Overhead** | `< 1.0%` average idle CPU and `< 80 MB` combined RAM (`sentinel-core` + idle `sentinel-worker`) on Windows 11. |
| **2. Developer I/O Impact** | `< 3.0%` build-time overhead on a reference multi-thousand-file Rust/C++ compile benchmark (with clean-file cache warm). |
| **3. Kernel Stability** | 24-hour stress test under **Driver Verifier** (special pool, pool tracking, I/O verification) with **0 BSODs** and **0 pool/handle leaks**. |
| **4. Parser & IPC Fuzzing** | Minimum **10M fuzzing executions** (`cargo-fuzz` / libFuzzer) across PE parsers and IPC decoders with **0 unhandled crashes**. |
| **5. Telemetry Accuracy** | 100% capture of process-tree, command-line, and image-load events across baseline Atomic Red Team Phase 1 test cases. |
| **6. Clean-Corpus FP Rate** | **0 false positives** across a baseline clean Windows 11 image + MSVC/Rust/Python/Node.js developer toolchains. |

---

*Feedback on this Phase 1 spec is welcome via [GitHub Discussions](https://github.com/syborfcomputer/syborf-sentinel/discussions).*
