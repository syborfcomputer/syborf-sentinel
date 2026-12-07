<p align="center">
  <img src="assets/logo/logo.png" width="220" alt="Syborf Sentinel™ Logo">
</p>

<h1 align="center">
Syborf Sentinel™
</h1>

<p align="center">
Advanced Antivirus & Endpoint Security Platform
</p>

<p align="center">
  <em>Built by <strong>Syborf Computer</strong> · Founded &amp; Architected by <strong>Festus Wemwen Isibor</strong></em>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-00E5FF?style=for-the-badge" alt="Apache-2.0 License"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Built%20with-Rust-orange?style=for-the-badge&logo=rust" alt="Built with Rust"></a>
  <a href="https://github.com/syborfcomputer/syborf-sentinel/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/syborfcomputer/syborf-sentinel/build.yml?branch=main&style=for-the-badge&label=Build%20Status" alt="Build Status"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-10B981?style=for-the-badge&logo=shield" alt="Security Policy"></a>
  <a href="https://github.com/syborfcomputer/syborf-sentinel/discussions"><img src="https://img.shields.io/github/discussions/syborfcomputer/syborf-sentinel?style=for-the-badge&color=00E5FF" alt="GitHub Discussions"></a>
  <a href="https://github.com/syborfcomputer/syborf-sentinel/releases"><img src="https://img.shields.io/github/v/release/syborfcomputer/syborf-sentinel?include_prereleases&style=for-the-badge&label=Releases&color=6366F1" alt="GitHub Releases"></a>
</p>

<p align="center">
  <a href="https://syborfcomputer.github.io/syborf-sentinel/">Website</a> ·
  <a href="BLUEPRINT.md">Blueprint</a> ·
  <a href="docs/Architecture.md">Architecture</a> ·
  <a href="docs/ThreatModel.md">Threat Model</a> ·
  <a href="docs/BenchmarkMethodology.md">Benchmarks</a> ·
  <a href="https://github.com/syborfcomputer/syborf-sentinel/discussions">Discussions</a> ·
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <img src="assets/banners/hero.png" alt="Syborf Sentinel™ — Minimal Kernel, Sandboxed Parsers, Offline-First Privacy" width="100%">
</p>

> **Project Stage:** Pre-Alpha (`v0.1.0-prealpha` — Active Milestone 1.1–1.3 Core + Open Architecture RFC)  
> **License:** Open-Core — Local Core under Apache 2.0 + Commercial Pro/Enterprise Tiers  
> **Target Platforms:** Windows (Phase 1), Linux & macOS (Phase 3)  
> **Privacy Stance:** 100% Offline-First Core + Strict Opt-In Cloud Intelligence

---

## Overview

**Syborf Sentinel™** is a clean-sheet endpoint security platform built to deliver **stronger real-world containment, sub-1% idle overhead, and verifiable engineering transparency** without the bloat, opaque telemetry, or risky kernel parsers common in traditional antivirus software.

Designed first for **developers, sysadmins, and security-conscious power users**, Syborf Sentinel™ prioritizes behavioral containment, tamper resistance, and clean recovery over signature chasing.

---

## Why Syborf Sentinel™?

* **Minimal Kernel, Sandboxed Analysis:** Ring 0 drivers only observe OS events, enforce blocks, and protect agent integrity. All untrusted file parsing (PE/ELF/archives/scripts) and ML evaluation run inside unprivileged, isolated user-mode workers (`sentinel-worker` with Windows Job Object limits + `SetProcessMitigationPolicy` ACG, strict handle checks, image-load hardening, and child-process blocking).
* **Behavior & LOLBin Containment:** Stops living-off-the-land abuse (`powershell`, `mshta`, `rundll32`), credential dumping (LSASS protection), and process injection using OS-native telemetry (Windows ETW-Ti, Kernel Minifilters, WFP, ELAM/PPL; Linux eBPF/LSM; macOS ESF) rather than fragile user-mode DLL hooks.
* **Anti-Ransomware Copy-on-Write Rollback:** Detects rapid encryption/rename patterns and automatically snapshots modified user files so encrypted data can be restored—not just halted mid-attack *(Phase 2)*.
* **Built for Developers:** Clean-build caching (`CleanFileCache` keyed on NTFS `FileIdInfo` + USN) and clean-toolchain regression testing keep false positives near zero on compilers, package managers, and custom builds.
* **Zero Bloat, Honest UX:** No fake "PC optimizer" upsells, no scareware popups, and clear process-tree explanations for every alert.
* **Staged, Verifiable Updates:** Cryptographically signed releases validated in canary VMs and deployed in progressive rings with automatic A/B rollback.

---

## Screenshots

> *Concept UI mockups reflecting the Phase 1–2 Syborf Sentinel™ engine architecture and desktop console design.*

| Main Dashboard | Threat Detection |
| :---: | :---: |
| ![Main Dashboard](assets/screenshots/main-dashboard.png) | ![Threat Detection](assets/screenshots/threat-detection.png) |
| **Malware Quarantine** | **System Health Monitor** |
| ![Malware Quarantine](assets/screenshots/malware-quarantine.png) | ![System Health Monitor](assets/screenshots/system-health.png) |
| **Security Events** | **Settings Panel** |
| ![Security Events](assets/screenshots/security-events.png) | ![Settings Panel](assets/screenshots/settings-panel.png) |

<p align="center">
  <strong>Update Manager</strong><br><br>
  <img src="assets/screenshots/update-manager.png" alt="Update Manager" width="680">
</p>

---

## Protection Modes & Privacy

* **Smart Behavioral Mode (Default):** Blocks injection, credential theft, ransomware behavior, and malicious script chains without disrupting development or gaming workflows.
* **Strict / Fortress Mode (One-Click):** Enables strict application allowlisting and aggressive script lockdown for high-risk endpoints.
* **Offline-First by Default:** Full behavioral protection, local heuristics, and ransomware rollback work completely offline. Cloud hash lookups and threat telemetry are **strictly opt-in** with transparent local inspection.

---

## Quick Start (Build & Run Today)

```powershell
git clone https://github.com/syborfcomputer/syborf-sentinel.git
cd syborf-sentinel
cargo test --workspace
cargo build --release --workspace

# Inspect status, scan a folder, or evaluate LOLBin process chains
.\target\release\sentinel-cli.exe status
.\target\release\sentinel-cli.exe scan .\docs --recursive --json
.\target\release\sentinel-cli.exe events check-chain WINWORD.EXE powershell.exe "powershell -EncodedCommand SQBFAFgA"
```

---

## Security Researcher Appeal

We actively invite independent security researchers, red teamers, and kernel engineers to scrutinize **Syborf Sentinel™**:

* **Transparency:** Architecture, threat model, Ring 0 / Ring 3 contracts, and release roadmaps are published openly.
* **Open Architecture:** `sentinel-ipc`, `sentinel-worker`, `sentinel-core`, `sentinel-cli`, and `driver/sentinel-sensor` are auditable under Apache 2.0.
* **Verifiable Security:** Reproducible `bench/` harnesses, CI `cargo-audit` / secret scans, and `SetProcessMitigationPolicy` self-tests (`sentinel-worker --self-test`).
* **Privacy-First Design:** Zero silent phone-home telemetry or cloud dependency for core detection.
* **Offline-First Operation:** Air-gap-capable scanning, caching, and behavioral correlation.
* **Benchmark Commitment:** Public ATT&CK emulation, clean-toolchain false-positive testing, and `< 1%` idle CPU targets (see [Benchmark Methodology](docs/BenchmarkMethodology.md)).

> Found a vulnerability, parser crash, or evasion bypass? Report it privately via [GitHub Security Advisories](https://github.com/syborfcomputer/syborf-sentinel/security/advisories/new) or `syborf.security@gmail.com` under our Safe Harbor policy in [SECURITY.md](SECURITY.md).

---

## Editions & Enterprise Readiness

| Capability | Community Edition (Apache 2.0) | Professional Edition (Planned) | Enterprise Edition (Planned) |
| :--- | :---: | :---: | :---: |
| **Local Core Engine, Sandboxed Worker & CLI** | Included | Included | Included |
| **Clean-File NTFS/USN Cache & LOLBin Correlator** | Included | Included | Included |
| **Offline-First Operation (Zero Silent Telemetry)** | Included | Included | Included |
| **Optional Opt-In Cloud Reputation Feeds** | — | Included | Included |
| **Priority Curated Threat Intel & Extended Support** | Community | Included | SLA-Backed 24/7 |
| **Centralized Fleet Management Console & RBAC** | — | — | Included |
| **SIEM / SOAR Telemetry Export & Policy Orchestration** | — | — | Included |

*The open-source Community Edition never cripples core endpoint protection or adds nagware.*

---

## Open-Core Licensing Model

| Component | Availability |
| :--- | :--- |
| **Local Endpoint Core** (Kernel sensor, protected agent, sandboxed parsers, CLI, public benchmark harness) | **Open Source (Apache 2.0)** — auditable by researchers and enterprises |
| **Pro & Enterprise Platform** (Centralized fleet console, policy orchestration, curated threat-intel feeds, SLA support) | **Commercial** — sustains long-term research with zero adware or data monetization |

---

## Visual Project Roadmap

```mermaid
flowchart LR
    P1["Phase 1: Foundation & Open Telemetry (v0.1.0-prealpha)"] --> P2["Phase 2: Behavior Protection & Rollback (v0.2.0-alpha)"]
    P2 --> P3["Phase 3: Cross-Platform Security Engine (v0.5.0-beta)"]
    P3 --> P4["Phase 4: Enterprise Ecosystem & Certification (v1.0.0-stable)"]
```

* **Phase 1 — Foundation & Open Telemetry (`v0.1.0-prealpha`):** Pure-Rust `sentinel-ipc`, mitigated `sentinel-worker`, `sentinel-core` clean-file cache + Job broker + LOLBin correlator, `sentinel-cli`, observe-only `driver/sentinel-sensor` scaffold, and `bench/` harness.
* **Phase 2 — Behavior Protection & Rollback (`v0.2.0-alpha`):** Live Minifilter/ETW ingestion, inline LOLBin & AMSI containment, copy-on-write ransomware recovery vault, and desktop UI.
* **Phase 3 — Cross-Platform Security Engine (`v0.5.0-beta`):** Windows ELAM/PPL + BYOVD blocklist, Linux (`eBPF`/`LSM`) and macOS (`ESF`) sensors, progressive ring updates, and third-party audits.
* **Phase 4 — Enterprise Ecosystem & Certification (`v1.0.0-stable`):** Optional privacy-preserving cloud intelligence, centralized enterprise console, and independent lab certifications (VB100, AV-Comparatives, AV-TEST).

---

## Public Benchmarking Commitment

Rather than relying on marketing claims, Syborf Sentinel™ commits to publishing reproducible benchmark results for every major release:

1. **Adversary Emulation:** Automated **MITRE ATT&CK** testing (Atomic Red Team & CALDERA).
2. **Evasion Resilience:** Packed binaries, direct syscalls, reflective DLL loading, and obfuscated loaders.
3. **False-Positive Regression:** Clean OS images, games, and developer toolchains (Rust, C/C++, Node, Python).
4. **Performance Overhead:** Idle CPU (`< 1%`), memory footprint, I/O latency, and boot impact.

---

## Documentation Hub

* [BLUEPRINT.md](BLUEPRINT.md) — Public architectural blueprint & community RFC
* [docs/Architecture.md](docs/Architecture.md) — System boundaries, crate design & clean-file caching
* [docs/ThreatModel.md](docs/ThreatModel.md) — Adversary model, trust boundaries & limitations
* [docs/SecurityPrinciples.md](docs/SecurityPrinciples.md) — Six non-negotiable engineering invariants
* [docs/DeploymentGuide.md](docs/DeploymentGuide.md) — Build, installation & operator CLI usage
* [docs/DeveloperGuide.md](docs/DeveloperGuide.md) — Local dev environment, lints & contributor rules
* [docs/BenchmarkMethodology.md](docs/BenchmarkMethodology.md) — Reproducible testing & exit gates
* [docs/PHASE1_SPEC.md](docs/PHASE1_SPEC.md) — Detailed Phase 1 Windows technical specification
* [CHANGELOG.md](CHANGELOG.md) · [GOVERNANCE.md](GOVERNANCE.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

---

## Blueprint & Community Engagement

* **Read the Full Blueprint:** See [BLUEPRINT.md](BLUEPRINT.md) for the architecture diagram, threat coverage matrix, and open RFC questions.
* **Join Discussions:** https://github.com/syborfcomputer/syborf-sentinel/discussions
* **Report Vulnerabilities:** See [SECURITY.md](SECURITY.md) or contact `syborf.security@gmail.com` (Coordinated Vulnerability Disclosure).
* **Project Website:** https://syborfcomputer.github.io/syborf-sentinel/

We welcome feedback from **red teamers**, **kernel/systems engineers**, and **developers** on our Ring 0 / Ring 3 isolation boundaries, Strict Mode ergonomics, and Phase 1 benchmark targets.

---

*© 2026 Syborf Computer — Founded & Architected by Festus Wemwen Isibor · Syborf Sentinel™*
