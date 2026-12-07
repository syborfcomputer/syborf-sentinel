# Contributing to Syborf Sentinel™

Thank you for your interest in building **Syborf Sentinel™** with **Syborf Computer**!

Because an endpoint security platform operates at the highest privilege boundaries of an operating system, contributions are held to strict engineering, security, and transparency standards.

---

## Current Stage: Pre-Alpha (Architecture & RFC)

Syborf Sentinel™ is currently in the **Architecture & Community RFC** phase. Right now, the highest-impact contributions are:

1. **Architecture & RFC Reviews:** Critique the Ring 0 / Ring 3 boundaries, telemetry pipelines, and update safety mechanisms in [BLUEPRINT.md](BLUEPRINT.md).
2. **Developer & Power-User Pain Points:** Document real-world build tools, compilers, interpreters, and workflows that existing AVs break so our Phase 1 false-positive regression suite covers them from day one.
3. **Benchmark & ATT&CK Coverage Proposals:** Suggest MITRE ATT&CK techniques, LOLBin chains, and evasion patterns that should be mandatory in our public test harness.

---

## Security & Vulnerability Reports (Read First)

**Do NOT open public GitHub issues, pull requests, or Discussions for security vulnerabilities, kernel driver flaws, parser bugs, or containment bypass PoCs.**

Report all security issues privately as described in [SECURITY.md](SECURITY.md).

---

## Engineering Non-Negotiables

All code, rules, and design proposals must uphold these core principles:

* **Keep Ring 0 Minimal:** Kernel drivers may only collect OS-native events, protect agent handles/processes, and enforce verdicts. **Never** place untrusted file parsers (PE/ELF/archives/scripts) or ML inference in kernel mode.
* **Harden Every Trust Boundary:** Every IOCTL, IPC message, and shared-memory interface must enforce strict access controls, explicit bounds validation, and fuzz testing.
* **Isolate Parsers:** All untrusted binary and script inspection must run inside unprivileged, sandboxed user-mode workers.
* **Prove Low False Positives:** New detection rules or heuristics must explain expected edge cases and pass clean-toolchain regression checks.
* **Respect Privacy & Performance:** No silent telemetry, no bundled bloat/upsells, and strict respect for `< 1%` idle CPU and low I/O latency targets.

---

## How to Submit Changes

### 1. Start with an RFC or Issue for Major Changes
For new kernel sensors, detection modules, or breaking CLI/config changes, open a discussion or issue first so design trade-offs are agreed upon before implementation.

### 2. Pull Request Workflow
1. Fork the repository and create a descriptive branch (e.g., `rfc/phase1-telemetry` or `docs/benchmark-suite`).
2. Keep pull requests focused and small—one logical change per PR.
3. In your PR description, include:
   * **What & Why:** The problem solved or capability added.
   * **Security / Threat-Model Impact:** Any privilege boundary, parser, or rule-bypass implications.
   * **Verification:** Tests run, false-positive checks, or benchmark impact (once code/harnesses exist).
4. Ensure documentation ([README.md](README.md), [BLUEPRINT.md](BLUEPRINT.md)) stays in sync with architectural changes.

---

## Licensing & Contributions

By submitting a contribution to the open-source core of Syborf Sentinel™, you agree that your contribution is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE)).

* Only submit original work you have the right to license under Apache 2.0.
* Keep third-party dependencies minimal, well-maintained, and license-compatible—especially in security-critical paths.

---

## Community Standards

We value direct, evidence-driven technical critique. Please keep all discussions constructive, back security or performance claims with reproducible reasoning or benchmarks, and assume good intent when reviewing proposals.

*Questions? Join us on [GitHub Discussions](https://github.com/syborfcomputer/syborf-sentinel/discussions).*
