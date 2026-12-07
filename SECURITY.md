# Security Policy — Syborf Sentinel™

**Syborf Computer** treats the security of **Syborf Sentinel™** with the same rigor we apply to protecting user endpoints. An antivirus or EDR must never become an attack surface itself.

---

## Supported Versions

Syborf Sentinel™ is currently in **Pre-Alpha (Architecture & RFC Stage)**—no production binaries have been released yet.

| Version / Stage | Supported for Security Reports |
| :--- | :--- |
| **Pre-Alpha / Architecture & RFCs** | Yes (Threat-model, driver boundary, and design flaws) |
| **Future Alpha / Release Builds** | Latest minor release + active LTS branches (once published) |

---

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

**Please do not report security vulnerabilities, driver flaws, or bypass PoCs through public GitHub issues or Discussions.**

Instead, report them privately through one of the following channels:

* **Email:** `syborf.security@gmail.com`
* **GitHub Security Advisories:** https://github.com/syborfcomputer/syborf-sentinel/security/advisories/new
* **PGP Key (for encrypted reports):** `[PGP Key Fingerprint / Public Key URL]`

### What to Include in Your Report
To help us reproduce and fix issues quickly, please include:
1. **Affected Component:** (e.g., Ring 0 kernel sensor, IOCTL interface, PPL core service, sandboxed parser worker, update verifier, CLI/UI, or architecture design).
2. **Vulnerability Class & Impact:** (e.g., Local Privilege Escalation, sandbox escape, sensor blinding, bypass of behavioral rule, Denial of Service / BSOD).
3. **Reproduction Steps / PoC:** Minimal proof-of-concept code, input sample, or step-by-step instructions.
4. **Environment Details:** OS version/build and configuration (Smart Behavioral Mode vs. Strict Mode).

---

## Response & Disclosure Timeline

We follow **Coordinated Vulnerability Disclosure (CVD)**:

* **Acknowledgment:** Within **48 hours** of receipt.
* **Initial Triage & Severity Assessment:** Within **5 business days**.
* **Status Updates:** Regular progress updates until a patch is shipped.
* **Disclosure Window:** Standard **90-day** coordinated disclosure timeline from triage (accelerated if an issue is critical or actively exploited in the wild).
* **Credit:** We publicly credit researchers in security advisories and release notes unless you prefer to remain anonymous.

---

## Priority Scope

We especially welcome responsible reports targeting:
* **Kernel Driver (`Ring 0`) Flaws:** IOCTL input-validation bugs, memory corruption, arbitrary read/write, handle-protection bypasses, or BSOD triggers.
* **Parser Sandbox Escapes:** Crafted executables, archives, documents, or scripts escaping the low-privilege user-mode scanner worker.
* **Tamper & Self-Defense Bypasses:** Methods allowing non-privileged or admin-level attackers to terminate PPL processes, unload drivers, or blind ETW/minifilter telemetry.
* **Evasion Techniques:** Reproducible bypasses of Syborf Sentinel™ behavioral containment, anti-ransomware rollback, or LOLBin policies.
* **Update & Supply-Chain Integrity:** Signature verification bypasses or downgrade attacks in the staged update pipeline.

---

## Out of Scope

* Theoretical vulnerabilities without a plausible impact or reproduction path.
* Denial of service requiring physical access or already-unrestricted kernel-level access (`SYSTEM` / Ring 0 already compromised).
* Reports from automated scanners without validation.

---

## Safe Harbor

Syborf Computer supports good-faith security research. We will not pursue legal action against researchers who:
* Test exclusively against their own devices or isolated lab environments (never third-party systems or live user infrastructure).
* Avoid accessing, modifying, or exfiltrating third-party data.
* Report findings privately through the channels above and give us a reasonable window to remediate before public disclosure.

---

*Thank you for helping make **Syborf Sentinel™** stronger and safer for everyone.*
