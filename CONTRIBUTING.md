# Contributing to Syborf Sentinel™

Thank you for your interest in building **Syborf Sentinel™** with **Syborf Computer** (*founded by Festus Wemwen Isibor*)!

Because an endpoint security platform operates at the highest privilege boundaries of an operating system, contributions are held to strict engineering, security, and transparency standards.

---

## Current Stage: Pre-Alpha (`v0.1.0-prealpha`)

Syborf Sentinel™ has active Milestone 1.1–1.3 code (`sentinel-ipc`, `sentinel-worker`, `sentinel-core`, `sentinel-cli`, `driver/sentinel-sensor`, `bench/`) alongside an open community RFC. High-impact ways to contribute right now include:

1. **Architecture & RFC Reviews:** Critique the Ring 0 / Ring 3 boundaries, telemetry pipelines, and update safety mechanisms in [BLUEPRINT.md](BLUEPRINT.md) and [docs/Architecture.md](docs/Architecture.md).
2. **Developer & Power-User Pain Points:** Document real-world build tools, compilers, interpreters, and workflows that existing AVs break so our false-positive regression suite covers them from day one.
3. **Benchmark & ATT&CK Coverage Proposals:** Suggest MITRE ATT&CK techniques, LOLBin chains, and evasion patterns for `bench/`.
4. **Rust & Windows Systems Contributions:** Improve bounds-checked parsers, clean-file caching, process correlation, and documentation.

---

## Security & Vulnerability Reports (Read First)

**Do NOT open public GitHub issues, pull requests, or Discussions for security vulnerabilities, kernel driver flaws, parser bugs, or containment bypass PoCs.**

Report all security issues privately via [GitHub Private Vulnerability Reporting](https://github.com/syborfcomputer/syborf-sentinel/security/advisories/new) or `syborf.security@gmail.com` as described in [SECURITY.md](SECURITY.md).

---

## Engineering Non-Negotiables

All code, rules, and design proposals must uphold these core principles (see [docs/SecurityPrinciples.md](docs/SecurityPrinciples.md)):

* **Keep Ring 0 Minimal:** Kernel drivers may only collect OS-native events, protect agent handles/processes, and enforce verdicts. **Never** place untrusted file parsers (PE/ELF/archives/scripts) or ML inference in kernel mode.
* **Harden Every Trust Boundary:** Every IOCTL, IPC message, and shared-memory interface must enforce strict access controls, explicit bounds validation, and fuzz testing.
* **Isolate Parsers:** All untrusted binary and script inspection must run inside constrained user-mode workers (`sentinel-worker`).
* **Prove Low False Positives:** New detection rules or heuristics must explain expected edge cases and pass clean-toolchain regression checks.
* **Respect Privacy & Performance:** No silent telemetry, no bundled bloat/upsells, and strict respect for `< 1%` idle CPU and low I/O latency targets.

---

## How to Submit Changes

### 1. Start with an Issue Template or Discussion
* Bug / False Positive: Use `.github/ISSUE_TEMPLATE/bug_report.yml`
* Feature / Rule Proposal: Use `.github/ISSUE_TEMPLATE/feature_request.yml`
* Major Architecture RFC: Open a thread in [GitHub Discussions](https://github.com/syborfcomputer/syborf-sentinel/discussions)

### 2. Local Verification Before Opening a PR
Run the exact CI gates locally (see [docs/DeveloperGuide.md](docs/DeveloperGuide.md)):
```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python -m unittest discover -s bench -v
```

### 3. Pull Request Workflow
1. Fork the repository and create a descriptive branch (e.g., `feat/usn-watcher`, `fix/pe-overlay-bounds`, or `docs/threat-model`).
2. Keep pull requests focused and small—one logical change per PR.
3. Complete all checklist items in `.github/PULL_REQUEST_TEMPLATE.md`, including security/threat-model impact and tests run.
4. Keep documentation ([README.md](README.md), [BLUEPRINT.md](BLUEPRINT.md), [CHANGELOG.md](CHANGELOG.md), `docs/`) in sync with changes.

---

## Licensing, Governance & Code of Conduct

* By submitting a contribution to the open-source core of Syborf Sentinel™, you agree that your contribution is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE)).
* Only submit original work you have the right to license under Apache 2.0.
* Keep third-party dependencies minimal, well-maintained, and license-compatible—especially in security-critical paths.
* Review [GOVERNANCE.md](GOVERNANCE.md) for maintainer/RFC decision-making and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community behavior expectations.

---

*Questions? Join us on [GitHub Discussions](https://github.com/syborfcomputer/syborf-sentinel/discussions).*
