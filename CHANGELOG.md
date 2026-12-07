# Changelog

All notable changes to **Syborf Sentinel™** (*by Syborf Computer*) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- Enterprise branding (`assets/logo/`, `assets/banners/`, `assets/icons/`, `assets/screenshots/`).
- GitHub Issue & PR templates (`.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md`) and release templates (`.github/RELEASE_TEMPLATES/`).
- GitHub Actions CI/CD workflows (`build.yml`, `lint.yml`, `security.yml`, `release.yml`, `pages.yml`).
- Expanded architecture, threat model, deployment, developer, security principles, and benchmark methodology guides in `docs/`.
- Community governance (`GOVERNANCE.md`, `CODE_OF_CONDUCT.md`) and Edition readiness overview.
- Static dark-theme project website (`website/`) for GitHub Pages.

---

## [0.1.0-prealpha] — Milestone 1.3 + User-Mode Agent Foundation

### Added
- **Core Pipeline & Security Engine Crates:** `sentinel-events` (event queue/bus/JSON), `sentinel-rules` (5 behavioral rules + custom rule loader), `sentinel-storage` (parameterized `winsqlite3.dll`/`libsqlite3` + JSONL fallback), `sentinel-containment` (Simulation default, feature-flagged `real-enforcement` + SHA-256-verified quarantine restore), `sentinel-scanner` (parallel `EXE`/`DLL`/`PS1`/`BAT`/`ZIP` inspection), and `sentinel-policy` (`PolicyManager`).
- **Live User-Mode Telemetry, Service & Web Console:** `live_sensor` (Windows `CreateToolhelp32Snapshot` + watch-folder monitor), `etw_consumer` (`StartTraceW`/`ControlTraceW` controller & adaptive fallback), pure-Rust RFC 8032 Ed25519 signed manifest verification (`bundle_verify`), native Windows `SERVICE_WIN32_OWN_PROCESS` dispatcher (`service run|install|uninstall|status`), `monitor`, localhost Web Console (`dashboard`), and Windows installer scripts (`scripts/`).
- **Architecture & Policy Docs:** `BLUEPRINT.md`, `docs/PHASE1_SPEC.md`, `docs/EngineArchitecture.md`, `docs/development-dashboard.md`, `SECURITY.md`, `CONTRIBUTING.md`, Apache-2.0 `LICENSE`.
- **`sentinel-ipc`:** Versioned, bounds-checked binary IPC framing (`ScanRequest`, `ScanResponse`, `Verdict`, `Finding`).
- **`sentinel-worker`:** Pure-Rust SHA-256, bounds-checked PE32/PE32+ header & RWX/entropy parser, static indicator scanner, and startup Windows exploit mitigations (`SetProcessMitigationPolicy`: ACG, strict handle checks, extension-point disable, no-remote/prefer-System32 image load, child-process block).
- **`sentinel-core`:** NTFS `FileIdInfo`/USN-backed `CleanFileCache` with atomic disk persistence, `WorkerBroker` enforcing `256 MiB` Windows Job Object limits (`ACTIVE_PROCESS_LIMIT = 1`, `KILL_ON_JOB_CLOSE`), and `ProcessCorrelator` for Office/browser-to-LOLBin parent-child chains.
- **`sentinel-cli`:** `status`, `scan [--recursive] [--json] [--no-cache]`, `cache stats|clear`, and `events check-chain`.
- **`driver/sentinel-sensor`:** Minimal observe-only C/WDK Minifilter (`FltRegisterFilter`, `PsSetCreateProcessNotifyRoutineEx`, `PsSetLoadImageNotifyRoutine`, `FltCreateCommunicationPort`, `sentinel-sensor.inf`).
- **`bench/`:** Synthetic PE32+ fixture generator and verification test suite.
