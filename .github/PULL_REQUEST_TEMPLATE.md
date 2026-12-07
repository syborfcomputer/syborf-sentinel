## Summary
<!-- Describe what this pull request changes and why. -->

## Related Issue / Discussion / Milestone
<!-- e.g., Closes #12, Refs Discussion #1, Milestone v0.1.0-prealpha -->

## Component Checklist
- [ ] `sentinel-ipc`
- [ ] `sentinel-worker`
- [ ] `sentinel-core`
- [ ] `sentinel-cli`
- [ ] `driver/sentinel-sensor`
- [ ] `bench/`
- [ ] `docs/` or `website/`

## Security & Architecture Verification
- [ ] Ring 0 remains minimal (no untrusted file parsing or ML inference in kernel mode)
- [ ] All IPC / IOCTL / file-parsing inputs remain strictly bounds-checked
- [ ] Offline-first privacy preserved (no silent telemetry or external network calls added)
- [ ] False-positive and performance impact considered

## Testing Done
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `python -m unittest discover -s bench -v`
