> **Docs Navigation:** [Architecture](Architecture.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Deployment Guide

> **Stage Notice (`v0.1.0-prealpha`):** Syborf Sentinel™ runs today as a **usable User-Mode Endpoint Monitor, File/Script/Archive Scanner, Reversible Quarantine Vault, and Local Web Security Console** alongside existing OS antivirus. Kernel-mode Ring-0 minifilter driver deployment (`driver/sentinel-sensor/`) remains staged separately for WDK-signed environments.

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

## 4. Installing & Launching on Windows Endpoints (User-Mode Protection)

### Option A — Build With Live Containment & Install

```powershell
# Build release binaries with real-enforcement enabled (still defaults to Simulation unless --enforce is passed)
cargo build --release --package sentinel-cli --features real-enforcement
cargo build --release --package sentinel-worker

# Install per-user into %LOCALAPPDATA%\Programs\SyborfSentinel (no admin required)
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1 -RegisterStartup
```

### Option B — Launch Local Security Console + Live Monitor Immediately

```powershell
# Start loopback dashboard (http://127.0.0.1:7845) with live process & Downloads/Temp monitoring
.\target\release\sentinel-cli.exe dashboard --with-monitor --open

# Or run live background monitoring directly in CLI
.\target\release\sentinel-cli.exe monitor --enforce

# Manage quarantine vault safely (every move is reversible with SHA-256 verification)
.\target\release\sentinel-cli.exe quarantine list
.\target\release\sentinel-cli.exe quarantine restore <id> --enforce
```

### Option C — Create Portable Client Package

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1
```

### Option D — Windows SmartScreen & Code Signing (Required for Client PCs)

Windows SmartScreen blocks unsigned downloaded `.exe` files (`"Windows protected your PC"`):

* **For public/external client PCs (Production & Beta):** Sign binaries with **Microsoft Trusted Signing** (Azure Artifact Signing) or a trusted **Authenticode / EV Code Signing certificate** (`.\scripts\sign-windows.ps1 -PfxPath <cert.pfx>`), then submit signed binaries via the Microsoft WDSI developer portal if needed.
* **For internal/lab test VMs:** Use [`sign-windows.ps1`](../scripts/sign-windows.ps1) with `-CreatePilotCert` (`signtool.exe`) and have the lab administrator explicitly import `dist\SyborfSentinelPilot.cer` on test VMs, or build directly from source on the test machine (`cargo build --release`).

## 5. Basic Operator Commands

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
