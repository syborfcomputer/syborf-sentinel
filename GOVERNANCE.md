# Project Governance — Syborf Sentinel™

**Organization:** Syborf Computer  
**Founder & Chief Architect:** Festus Wemwen Isibor  
**License:** Apache License, Version 2.0 (Local Open-Source Core)

---

## 1. Mission & Stewardship

**Syborf Sentinel™** is developed under the stewardship of **Syborf Computer**, founded and architected by **Festus Wemwen Isibor**. Our governance model balances open, auditable engineering with strict security accountability across high-privilege OS boundaries.

---

## 2. Community Roles

| Role | Responsibilities & Privileges |
| :--- | :--- |
| **Founder & Chief Architect** | **Festus Wemwen Isibor** — sets long-term architectural vision, security boundaries (Ring 0 / Ring 3 invariants), release approvals, and final tie-breaking decisions on RFCs. |
| **Core Maintainers** | Trusted engineers appointed by the Chief Architect with commit/review access, CI/release oversight, and security advisory triage privileges. |
| **Security Researchers & Auditors** | External and community researchers participating in private vulnerability disclosure ([SECURITY.md](SECURITY.md)), threat-model audits, and fuzzing/evasion testing. |
| **Contributors** | Developers, systems engineers, and technical writers submitting issues, RFCs, benchmarks, documentation, and pull requests under Apache-2.0. |
| **Community Members** | Users, testers, and defenders participating in [GitHub Discussions](https://github.com/syborfcomputer/syborf-sentinel/discussions), reporting bugs, and validating false-positive regression suites. |

---

## 3. Contributor & Maintainer Progression

1. **First Contribution:** Pick an open issue, benchmark improvement, or RFC feedback item following [CONTRIBUTING.md](CONTRIBUTING.md).
2. **Regular Contributor:** Sustained high-quality PRs that pass `cargo fmt`, `cargo clippy`, `cargo test`, and respect Ring 0 / offline-first invariants.
3. **Core Maintainer Nomination:** Contributors who demonstrate deep architectural judgment, security rigor, and helpful code reviews may be invited by the Founder & Chief Architect / existing maintainers.

---

## 4. Decision & RFC Process

* **Routine Fixes & Docs:** Reviewed and merged by a Maintainer via standard Pull Request using `.github/PULL_REQUEST_TEMPLATE.md`.
* **Architectural Changes & Detection Policies:** Major changes (kernel driver callbacks, IPC schema changes, new behavioral rules, telemetry options) begin as a proposal in [GitHub Discussions](https://github.com/syborfcomputer/syborf-sentinel/discussions) for public critique before implementation.
* **Deadlock Resolution:** If consensus cannot be reached in an RFC thread, the Founder & Chief Architect (**Festus Wemwen Isibor**) makes the final documented decision aligned with [Security Principles](docs/SecurityPrinciples.md).

---

## 5. Security Disclosure & Emergency Governance

* All security vulnerabilities, driver flaws, parser bugs, and detection bypasses **must** follow [SECURITY.md](SECURITY.md) via [GitHub Private Vulnerability Reporting](https://github.com/syborfcomputer/syborf-sentinel/security/advisories/new) or `syborf.security@gmail.com`.
* Security patches may bypass public RFC discussion until coordinated disclosure/remediation completes to protect endpoint users.

---

## 6. Code of Conduct Enforcement

All governance roles are bound by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
