"""Phase 1 benchmark and synthetic PE fixture harness for Syborf Sentinel™.

Generates deterministic, harmless PE32+ test fixtures (clean vs. packed-RWX
vs. malformed MZ) and runs either the compiled `sentinel-cli` binary (when
available) or the built-in Python reference verifier.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import struct
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path

DLL_CHAR_DYNAMIC_BASE = 0x0040
DLL_CHAR_NX_COMPAT = 0x0100
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_WRITE = 0x80000000


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def build_minimal_pe64(
    sec_name: bytes,
    sec_chars: int,
    payload: bytes,
    dll_chars: int = DLL_CHAR_DYNAMIC_BASE | DLL_CHAR_NX_COMPAT,
) -> bytes:
    """Builds a minimal syntactically valid PE32+ binary for testing."""
    lfanew = 0x40
    coff_off = lfanew + 4
    opt_off = coff_off + 20
    opt_size = 112
    sec_off = opt_off + opt_size
    raw_ptr = 0x200

    buf = bytearray(raw_ptr + len(payload))
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, lfanew)

    buf[lfanew:coff_off] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, coff_off, 0x8664, 1)  # AMD64, 1 section
    struct.pack_into("<H", buf, coff_off + 16, opt_size)

    struct.pack_into("<H", buf, opt_off, 0x020B)  # PE32+
    struct.pack_into("<HH", buf, opt_off + 68, 3, dll_chars)

    name_padded = sec_name[:8].ljust(8, b"\x00")
    buf[sec_off : sec_off + 8] = name_padded
    struct.pack_into("<I", buf, sec_off + 8, len(payload))
    struct.pack_into("<I", buf, sec_off + 16, len(payload))
    struct.pack_into("<I", buf, sec_off + 20, raw_ptr)
    struct.pack_into("<I", buf, sec_off + 36, sec_chars)

    buf[raw_ptr:] = payload
    return bytes(buf)


def generate_lcg_bytes(length: int, seed: int = 0x12345678) -> bytes:
    """Deterministic high-entropy byte sequence for packed-section tests."""
    out = bytearray(length)
    x = seed
    for i in range(length):
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
        out[i] = (x >> 24) & 0xFF
    return bytes(out)


def find_sentinel_cli(repo_root: Path) -> Path | None:
    names = ("sentinel-cli.exe", "sentinel-cli")
    for profile in ("release", "debug"):
        for name in names:
            candidate = repo_root / "target" / profile / name
            if candidate.is_file():
                return candidate
    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def run_benchmark(repo_root: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="sentinel-bench-") as tmp:
        tmp_dir = Path(tmp)
        clean_pe = tmp_dir / "clean_fixture.exe"
        packed_pe = tmp_dir / "packed_rwx_fixture.exe"
        broken_pe = tmp_dir / "broken_mz_fixture.exe"

        clean_pe.write_bytes(
            build_minimal_pe64(b".text", 0x60000020, b"\x90" * 512)
        )
        packed_pe.write_bytes(
            build_minimal_pe64(
                b"UPX0",
                SCN_MEM_EXECUTE | SCN_MEM_WRITE,
                generate_lcg_bytes(2048),
                dll_chars=0,
            )
        )
        broken_pe.write_bytes(b"MZ\x00\x00corrupted_pe_header")

        cli = find_sentinel_cli(repo_root)
        t0 = time.perf_counter()

        if cli is not None:
            proc = subprocess.run(
                [str(cli), "scan", str(tmp_dir), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            results = json.loads(proc.stdout)
            mode = f"rust-cli ({cli})"
        else:
            results = []
            for p in sorted(tmp_dir.iterdir()):
                data = p.read_bytes()
                results.append(
                    {
                        "path": str(p),
                        "size": len(data),
                        "entropy": round(shannon_entropy(data), 4),
                    }
                )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            mode = "python-fixture-check (sentinel-cli.exe not built yet)"

        return {
            "mode": mode,
            "elapsed_ms": round(elapsed_ms, 2),
            "fixtures": results,
        }


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    report = run_benchmark(root)
    print(json.dumps(report, indent=2))
