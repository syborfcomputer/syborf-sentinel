"""Unit tests for Phase 1 benchmark fixtures and repo layout verification."""

from __future__ import annotations

import unittest
from pathlib import Path

from pe_harness import (
    DLL_CHAR_DYNAMIC_BASE,
    DLL_CHAR_NX_COMPAT,
    SCN_MEM_EXECUTE,
    SCN_MEM_WRITE,
    build_minimal_pe64,
    generate_lcg_bytes,
    run_benchmark,
    shannon_entropy,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestMilestone1Harness(unittest.TestCase):
    def test_clean_pe_entropy_low(self) -> None:
        pe = build_minimal_pe64(
            b".text",
            0x60000020,
            b"\x90" * 512,
            DLL_CHAR_DYNAMIC_BASE | DLL_CHAR_NX_COMPAT,
        )
        self.assertTrue(pe.startswith(b"MZ"))
        self.assertLess(shannon_entropy(pe), 2.5)

    def test_packed_pe_entropy_high(self) -> None:
        payload = generate_lcg_bytes(2048)
        pe = build_minimal_pe64(
            b"UPX0",
            SCN_MEM_EXECUTE | SCN_MEM_WRITE,
            payload,
            dll_chars=0,
        )
        self.assertGreater(shannon_entropy(pe), 6.5)

    def test_benchmark_runner_completes(self) -> None:
        report = run_benchmark(REPO_ROOT)
        self.assertEqual(len(report["fixtures"]), 3)

    def test_required_workspace_files_exist(self) -> None:
        expected = [
            "Cargo.toml",
            "README.md",
            "BLUEPRINT.md",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "LICENSE",
            "docs/PHASE1_SPEC.md",
            "crates/sentinel-ipc/src/lib.rs",
            "crates/sentinel-worker/src/lib.rs",
            "crates/sentinel-worker/src/pe.rs",
            "crates/sentinel-worker/src/scanner.rs",
            "crates/sentinel-worker/src/sha256.rs",
            "crates/sentinel-worker/src/main.rs",
            "crates/sentinel-cli/src/main.rs",
        ]
        for rel in expected:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing {rel}")


if __name__ == "__main__":
    unittest.main()
