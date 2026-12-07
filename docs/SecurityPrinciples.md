> **Docs Navigation:** [Architecture](Architecture.md) | [Threat Model](ThreatModel.md) | [Security Principles](SecurityPrinciples.md) | [Deployment Guide](DeploymentGuide.md) | [Developer Guide](DeveloperGuide.md) | [Benchmark Methodology](BenchmarkMethodology.md) | [Phase 1 Spec](PHASE1_SPEC.md)

---

# Syborf Sentinel™ — Security Principles

The engineering decisions behind **Syborf Sentinel™** are governed by six non-negotiable security principles:

1. **Minimal Kernel Footprint**  
   Ring 0 code is an escalation liability if bloated. `sentinel-sensor.sys` contains only event observation, handle/process protection, and allow/block enforcement—never file parsers, regex engines, or decompression routines.
2. **Sandboxed Untrusted Parsing**  
   Every binary or script inspected is treated as potentially hostile. Parsing occurs exclusively in memory-safe Rust inside an isolated worker process constrained by Job Object quotas, ACG, strict handles, and child-process blocking.
3. **Containment Over Signature Chasing**  
   Hash blocklists are necessary for known threats, but resilient security enforces behavioral invariants: stopping Office/browser-spawned LOLBins, LSASS handle theft, and mass file encryption.
4. **Offline-First Privacy**  
   Core detection, heuristics, and caching operate 100% locally with zero mandatory cloud calls. Any future cloud reputation lookup is strictly opt-in and locally inspectable.
5. **Zero-Bloat Transparency**  
   No upsell dialogs, no fake performance boosters, and no opaque detections. Every alert includes the exact rule ID, severity breakdown, SHA-256, and process chain.
6. **Staged, Fail-Safe Updates**  
   Security updates must never break operating system boots or developer workflows. Rules and binaries are validated against clean OS/toolchain corpora before progressive ring deployment.

---

*See [SECURITY.md](../SECURITY.md) for Coordinated Vulnerability Disclosure and researcher Safe Harbor.*
