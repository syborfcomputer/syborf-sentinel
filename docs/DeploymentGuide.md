> **Docs Navigation:** [Architecture](Architecture.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Deployment Guide

> **Stage Notice:** Current builds (`v0.1.0-prealpha`) are intended for developer evaluation, CLI scanning, and isolated lab testing.

---

## 1. Supported Environments

| Platform | Phase 1 Status | Notes |
| :--- | :--- | :--- |
| **Windows 10 / 11 (x64)** | Supported (CLI + Job-Isolated Worker + Clean-File Cache) | Kernel driver (`driver/sentinel-sensor/`) requires WDK + test-signing VM. |
| **Linux (x86_64)** | Compiles (`sentinel-ipc`, `sentinel-worker`, `sentinel-core`, `sentinel-cli`) | `eBPF`/`LSM` kernel sensor scheduled for Phase 3. |
| **macOS (x86_64 / arm64)** | Compiles (`sentinel-ipc`, `sentinel-worker`, `sentinel-core`, `sentinel-cli`) | Apple `ESF` sensor scheduled for Phase 3. |

---

## 2. Installing from Release Artifacts (Once Published)

1. Download the platform archive and `.sha256` file from [GitHub Releases](https://github.com/syborfcomputer/syborf-sentinel/releases).
2. Verify the SHA-256 checksum:
   ```powershell
   Get-FileHash .\syborf-sentinel-windows-x86_64.zip -Algorithm SHA256
   ```
3. Extract `sentinel-cli.exe` and `sentinel-worker.exe` into the **same directory** so `WorkerBroker::discover_adjacent()` automatically launches `sentinel-worker.exe` inside the isolated Job Object sandbox.

---

## 3. Building from Source

```powershell
git clone https://github.com/syborfcomputer/syborf-sentinel.git
cd syborf-sentinel
cargo build --release --workspace
```

Compiled binaries are placed in `target/release/`:
* `sentinel-cli.exe` (or `sentinel-cli`)
* `sentinel-worker.exe` (or `sentinel-worker`)

---

## 4. Basic Operator Commands

```powershell
# Inspect engine, cache path, and worker isolation status
.\target\release\sentinel-cli.exe status

# Scan a directory recursively with JSON output
.\target\release\sentinel-cli.exe scan C:\path\to\inspect --recursive --json

# Force rescan bypassing clean-file cache
.\target\release\sentinel-cli.exe scan C:\path\to\inspect --no-cache

# Check or clear the clean-file cache (%LOCALAPPDATA%\SyborfSentinel\clean_cache.tsv)
.\target\release\sentinel-cli.exe cache stats
.\target\release\sentinel-cli.exe cache clear

# Evaluate a parent-child LOLBin spawn chain
.\target\release\sentinel-cli.exe events check-chain WINWORD.EXE powershell.exe "powershell -EncodedCommand SQBFAFgA"
```

---

## 5. Kernel Sensor Deployment (Lab / Test-Signing VMs Only)

Refer to [driver/sentinel-sensor/README.md](../driver/sentinel-sensor/README.md) for Windows Driver Kit (WDK) compilation, test-signing (`bcdedit /set testsigning on`), and mandatory **Driver Verifier** (`verifier /flags 0x209BB /driver sentinel-sensor.sys`) validation inside an isolated VM.
