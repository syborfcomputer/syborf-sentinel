> **Docs Navigation:** [Architecture](Architecture.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — System Architecture

**Organization:** Syborf Computer  
**Founder & Chief Architect:** Festus Wemwen Isibor  
**License:** Open-Core (Local Core under Apache 2.0)

---

## 1. Architectural Philosophy

Traditional endpoint security often fails in one of two ways: either it parses untrusted files inside Ring 0 (creating kernel privilege-escalation CVEs) or it relies on fragile user-mode `ntdll.dll` hooks that modern loaders unhook trivially.

**Syborf Sentinel™** separates **observation/enforcement** from **parsing/classification** across strict OS privilege boundaries:

```mermaid
flowchart TD
    K["Kernel Sensor (Ring 0 — sentinel-sensor.sys / eBPF / ESF)"] -->|"Bounded Event Stream (FltSendMessage)"| C["Core Service (sentinel-core — PPL Target)"]
    C -->|"VolumeSerial + FileId + USN Lookup"| CACHE["Clean-File Cache (clean_cache.tsv / LMDB)"]
    C -->|"Versioned IPC Request (sentinel-ipc)"| W["Sandboxed Worker (sentinel-worker — Job + Mitigations / AppContainer)"]
    W -->|"Verdict + Risk Score + Findings"| C
    C -->|"Process-Tree Chain Analysis"| CORR["ProcessCorrelator (LOLBin & Anomaly Engine)"]
    C -->|"Copy-on-Write Snapshot (Phase 2)"| VAULT["Quarantine & Rollback Vault"]
    C -->|"CLI / Local UI / JSON Telemetry"| CLI["sentinel-cli & Desktop UI"]
```

---

## 2. Crate & Component Breakdown

| Component | Path | Privilege Level | Responsibility |
| :--- | :--- | :--- | :--- |
| **`sentinel-ipc`** | `crates/sentinel-ipc/` | Library (shared) | Versioned, length-prefixed binary framing (`ScanRequest`, `ScanResponse`, `Verdict`, `Finding`) with strict size caps (`MAX_SCAN_PAYLOAD_BYTES = 32 MiB`, `MAX_RESPONSE_BYTES = 1 MiB`). |
| **`sentinel-worker`** | `crates/sentinel-worker/` | Unprivileged Worker | Pure-Rust FIPS 180-4 SHA-256, bounds-checked PE32/PE32+ parser, Shannon entropy analyzer, and static indicator engine. Applies `SetProcessMitigationPolicy` (ACG, strict handles, extension-point disable, image-load restrictions, child-process block) before reading IPC frames. |
| **`sentinel-core`** | `crates/sentinel-core/` | Protected Core Service | `CleanFileCache` (NTFS `FileIdInfo` + `FSCTL_READ_FILE_USN_DATA`), `WorkerBroker` (`256 MiB` Windows Job Object, `ACTIVE_PROCESS_LIMIT = 1`, crash recovery), `ProcessCorrelator` (parent-child LOLBin detection), and `CoreEngine`. |
| **`sentinel-cli`** | `crates/sentinel-cli/` | Operator CLI | `status`, `scan`, `cache stats\|clear`, and `events check-chain` with text and JSON output. |
| **`sentinel-sensor`** | `driver/sentinel-sensor/` | Kernel Mode (Ring 0) | Minimal C/WDK Minifilter (`FltRegisterFilter`, `PsSetCreateProcessNotifyRoutineEx`, `PsSetLoadImageNotifyRoutine`) with `FltBuildDefaultSecurityDescriptor` port ACLs and zero Ring 0 file parsing. |

---

## 3. Clean-File Caching Fast Path

To preserve developer build speed (`< 3%` compile overhead target) and keep idle CPU below `1%`, `CleanFileCache` hashes and tracks files using `(VolumeSerial, FileId_128bit)` combined with `(FileSize, ModifiedTime_ns, UsnNumber, CURRENT_RULE_VERSION)`. Unmodified files previously verified `CLEAN` skip redundant worker scans automatically.

---

## 4. Cross-Platform Evolution (Phase 3)

While Phase 1–2 target Windows (`Minifilter + ETW-Ti + Job/AppContainer`), the Rust `sentinel-ipc`, `sentinel-worker`, and `sentinel-core` abstractions already compile cleanly on Linux and macOS, preparing for:
* **Linux:** `eBPF` + Linux Security Modules (`LSM`) telemetry with `seccomp-bpf` worker sandboxing.
* **macOS:** Apple `Endpoint Security Framework (ESF)` client + sandboxed XPC/pipe workers.

---

*See also: [Threat Model](ThreatModel.md) · [Security Principles](SecurityPrinciples.md) · [Phase 1 Spec](PHASE1_SPEC.md)*
