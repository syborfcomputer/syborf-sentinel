> **Docs Navigation:** [Architecture](Architecture.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Threat Model

This document defines the adversary capabilities, trust boundaries, assets protected, and mitigations engineered into **Syborf Sentinel™**.

---

## 1. Protected Assets

1. **Endpoint Integrity & User Data:** Protecting user files from ransomware encryption and unauthorized persistence.
2. **Credentials & Sensitive Memory:** Preventing LSASS / token extraction by unprivileged or elevated adversaries.
3. **Agent & Kernel Integrity:** Ensuring the security sensor, worker broker, and quarantine vault cannot be tampered with or weaponized as an escalation primitive.
4. **User Privacy:** Ensuring telemetry, file paths, and binaries remain local by default unless explicitly opted in.

---

## 2. Trust Boundaries

| Boundary | Untrusted Input | Defense Control |
| :--- | :--- | :--- |
| **Disk / User File -> `sentinel-worker`** | Arbitrary PE binaries, malformed headers, packed blobs, crafted scripts | Worker runs in a restricted `256 MiB` Windows Job Object (`ACTIVE_PROCESS_LIMIT = 1`) with ACG, strict handle checks, `NoRemoteImages`, `PreferSystem32`, and bounds-checked Rust parsers (`MAX_PE_SECTIONS = 96`). |
| **User Mode -> `sentinel-sensor.sys`** | Port connection attempts, malformed buffers | `FltCreateCommunicationPort` guarded by `FltBuildDefaultSecurityDescriptor` (`SYSTEM` + `Administrators` only); Ring 0 never parses untrusted file contents. |
| **`sentinel-core` <-> `sentinel-worker`** | Serialized IPC frames (`stdin`/`stdout` pipes) | Versioned `sentinel-ipc` framing with `MAX_PATH_BYTES = 4096`, `MAX_SCAN_PAYLOAD_BYTES = 32 MiB`, `MAX_RESPONSE_BYTES = 1 MiB`, and automatic worker respawn on crash. |
| **Update Pipeline -> Endpoint** | Engine binaries and rule manifests | Cryptographic signature verification, canary VM clean-corpus testing, progressive rings, and A/B rollback (Phase 3). |

---

## 3. Threat Coverage & Mitigations

| Threat Class | Adversary Technique | Syborf Sentinel™ Control | Status |
| :--- | :--- | :--- | :--- |
| **Packed / Obfuscated Malware** | High-entropy RWX sections, stripped ASLR/DEP, UPX/custom packers | Multi-signal scoring in `sentinel-worker` (`PE.RWX_HIGH_ENTROPY`, `PE.PACKER_SECTION`, `PE.NO_ASLR`, `PE.NO_DEP`) | **Implemented (Phase 1)** |
| **Living-off-the-Land (LOLBins)** | Office/browser spawning `powershell.exe -EncodedCommand`, `mshta`, `rundll32` | `ProcessCorrelator` parent-child rules + obfuscated cmdline detection | **Implemented (Phase 1)** |
| **Parser Exploitation (DoS / RCE)** | Crafted PE headers targeting AV parser bugs | Pure-Rust memory-safe parsing + isolated crash-recoverable worker + ACG/Job limits | **Implemented (Phase 1)** |
| **Zero-Day Ransomware** | Rapid entropy spikes, mass renames, `vssadmin delete shadows` | Behavioral rename/entropy triggers + copy-on-write snapshot recovery | **Planned (Phase 2)** |
| **AV Tampering / BYOVD** | Killing agent process or loading vulnerable signed driver to blind callbacks | ELAM + Protected Process Light (PPL) + vulnerable driver blocklist | **Planned (Phase 3)** |
| **User-Mode Hook Evasion** | Direct syscalls / `ntdll.dll` unhooking | Kernel-native callbacks (`Minifilter`, `PsSetCreateProcessNotifyRoutineEx`, ETW-Ti) | **Scaffolded (Phase 1.3)** |

---

## 4. Non-Goals & Honest Limitations

* **Pre-Alpha Scope:** Builds at `v0.1.0-prealpha` perform static inspection, clean-file caching, and process-chain correlation; active inline blocking, ransomware rollback, and signed kernel driver loading are not yet enabled for production endpoints.
* **Kernel-Compromised Hosts:** Once an attacker already holds unrestricted Ring 0 execution on a system, no software-only host agent can guarantee recovery without hardware root-of-trust (TPM/Measured Boot).

---

*Found a flaw in this threat model? Report design or implementation vulnerabilities privately via [SECURITY.md](../SECURITY.md).*
