> **Docs Navigation:** [Architecture](Architecture.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Developer Guide

Welcome to contributing to **Syborf Sentinel™**! This guide covers local workspace setup, coding standards, testing, and debugging.

---

## 1. Prerequisites

* **Rust toolchain** (stable, edition 2021) with `rustfmt` and `clippy`
* **Windows:** Visual Studio Build Tools (MSVC linker + Windows SDK `10.0.26100.0` or newer)
* **Python 3.10+** (for `bench/` fixture & regression harness)
* **Optional (Driver dev):** Windows Driver Kit (WDK) + isolated Hyper-V/VMware VM

---

## 2. Repository Structure

```text
syborf-sentinel/
├── assets/                 # Logos, banners, icons, UI preview mockups
├── bench/                  # Python PE fixture generator & test suites
├── crates/
│   ├── sentinel-ipc/       # Binary IPC protocol + bounds checks
│   ├── sentinel-worker/    # Self-mitigated PE/SHA-256/static scanner
│   ├── sentinel-core/      # CleanFileCache, WorkerBroker, ProcessCorrelator
│   └── sentinel-cli/       # Operator CLI binary
├── driver/sentinel-sensor/ # C/WDK minimal observe-only Minifilter
├── docs/                   # Architecture, Threat Model & Engineering Guides
└── website/                # Static GitHub Pages project site
```

---

## 3. Local Verification Workflow

Run these checks before opening any pull request:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
python -m unittest discover -s bench -v
python bench\pe_harness.py
```

### Verifying Worker Self-Hardening
```powershell
.\target\release\sentinel-worker.exe --self-test
# Expected output includes: mitigations=acg,strict_handles,ext_disable,image_load,no_child
```

---

## 4. Engineering Rules for Contributors

1. **Zero Ring 0 Parsing:** Never parse untrusted files or evaluate complex rules in `driver/sentinel-sensor/`.
2. **Strict Bounds Checking:** Every decoder in `sentinel-ipc` and parser in `sentinel-worker` must reject oversized or truncated inputs cleanly without panicking.
3. **Minimal Dependencies:** Avoid pulling unnecessary third-party crates into security-critical IPC or parsing paths.
4. **False-Positive Awareness:** New heuristic rules must include clean-file test cases (especially compilers and developer artifacts) alongside detection test cases.

---

*See [CONTRIBUTING.md](../CONTRIBUTING.md) and [GOVERNANCE.md](../GOVERNANCE.md) for PR review and RFC workflow.*
