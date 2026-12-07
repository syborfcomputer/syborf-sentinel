> **Docs Navigation:** [Architecture](Architecture.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Benchmark Methodology

**Syborf Sentinel™** treats benchmarks as public engineering evidence, not marketing copy. All metrics must be reproducible via scripts in `bench/`.

---

## 1. Benchmark Pillars

1. **Synthetic & Static Detection Fidelity (`bench/pe_harness.py`):**
   * Verifies clean PE32+ binaries (`CLEAN`), malformed `MZ` headers (`UNPARSEABLE`), and packed high-entropy RWX binaries (`MALICIOUS`).
   * Confirms worker isolation metadata (`isolated_worker`, `acg_mitigations`, `child_process_blocked`) in JSON output.
2. **Adversary Emulation (Phase 1–2 Expansion):**
   * Automated **MITRE ATT&CK** technique tests (Atomic Red Team / CALDERA) measuring parent-child LOLBin detection, obfuscated script capture, and LSASS handle protection.
3. **Clean-Corpus False-Positive Regression:**
   * Full scans over clean Windows OS images, MSVC/Rust/Python/Node.js developer toolchains, and signed user applications—targeting **0 false positives**.
4. **Performance & Resource Overhead:**
   * **Idle CPU:** `< 1.0%` average on Windows 11.
   * **Memory Footprint:** `< 80 MB` combined RSS (`sentinel-core` + idle `sentinel-worker`).
   * **Build I/O Impact:** `< 3.0%` compile-time slowdown on multi-thousand-file Rust/C++ builds with `CleanFileCache` warm.
5. **Stability & Fuzzing Gates:**
   * `10M+` fuzzing iterations across `sentinel-ipc` and `sentinel-worker` PE parsers with zero panics.
   * `24h` **Driver Verifier** soak test (`0x209BB`) with zero BSODs or pool leaks before any kernel release.

---

## 2. Running the Current Harness

```powershell
cargo build --release --workspace
python -m unittest discover -s bench -v
python bench\pe_harness.py
```

Results are emitted as structured JSON including `mode`, `elapsed_ms`, per-fixture `verdict`, `risk_score`, `entropy`, `sha256`, and sandbox mitigation flags.
