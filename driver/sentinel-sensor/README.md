# `sentinel-sensor.sys` — Milestone 1.3 Minimal Kernel Sensor

`sentinel-sensor` is the Ring 0 Windows telemetry driver for **Syborf Sentinel™**.

## Strict Security Boundary
* **Observe-only in Phase 1:** Reports process creation/exit, DLL/driver image loads, file creates, and file renames over a Filter Manager communication port (`\SyborfSentinelPort`) restricted to `SYSTEM` and `Administrators`.
* **Zero Ring 0 parsing:** Never inspects PE headers, archives, scripts, or detection signatures inside the kernel.
* **Non-blocking telemetry:** `FltSendMessage` uses a 50 ms timeout so kernel I/O paths never deadlock if user mode is paused or restarting.

## Prerequisites to Build & Test
1. **Windows Driver Kit (WDK)** matching Windows SDK `10.0.26100.0` (not installed by default with Visual Studio Build Tools).
2. **Isolated Test-Signing VM** (Hyper-V / VMware) — never test unsigned/test-signed kernel drivers on a daily-driver host OS.

## Build & VM Verification Steps
In a **WDK / EWDK Developer Command Prompt** (`x64`):
```powershell
cl /nologo /W4 /WX /analyze /D_KERNEL_MODE /D_AMD64_ /c sentinel_sensor.c
# Link against fltMgr.lib and ntoskrnl.lib via WDK MSBuild/EWDK target, then test-sign:
signtool sign /fd SHA256 /a sentinel-sensor.sys
```

Inside your **isolated Windows test VM**:
```powershell
bcdedit /set testsigning on
# Reboot VM, enable Driver Verifier before loading:
verifier /flags 0x209BB /driver sentinel-sensor.sys
# Install via INF and start:
pnputil /add-driver sentinel-sensor.inf /install
sc start SyborfSentinelSensor
```
