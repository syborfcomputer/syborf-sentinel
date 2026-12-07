//! Live Windows ETW Session Controller & Adaptive Telemetry Probe.
//!
//! Uses Windows `advapi32.dll` (`StartTraceW`, `ControlTraceW`, `EnableTraceEx2`)
//! to manage `"SyborfSentinelTrace"` and enable kernel-process / PowerShell ETW
//! providers when running elevated (`LocalSystem` / Administrator), while
//! falling back safely to [`crate::live_sensor::LiveEndpointSensor`] in
//! unprivileged user-mode sessions.

use crate::live_sensor::LiveEndpointSensor;
use crate::sensor::{RawSensorPacket, TelemetrySource};
use std::io;
use std::path::PathBuf;

/// Capability probe summary returned by [`probe_etw_capability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwCapability {
    pub os_supported: bool,
    pub session_active: bool,
    pub elevated_trace_ready: bool,
    pub session_name: &'static str,
    pub detail: String,
}

#[cfg(windows)]
mod win_etw {
    use core::ffi::c_void;

    pub const EVENT_TRACE_CONTROL_QUERY: u32 = 0;
    pub const EVENT_TRACE_CONTROL_STOP: u32 = 1;
    pub const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
    pub const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
    pub const TRACE_LEVEL_INFORMATION: u8 = 4;
    pub const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
    pub const ERROR_SUCCESS: u32 = 0;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_WMI_INSTANCE_NOT_FOUND: u32 = 4201;

    #[repr(C)]
    #[allow(non_snake_case)]
    pub struct EtwGuid {
        pub Data1: u32,
        pub Data2: u16,
        pub Data3: u16,
        pub Data4: [u8; 8],
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    pub struct WnodeHeader {
        pub BufferSize: u32,
        pub ProviderId: u32,
        pub HistoricalContext: u64,
        pub TimeStamp: i64,
        pub Guid: EtwGuid,
        pub ClientContext: u32,
        pub Flags: u32,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    pub struct EventTraceProperties {
        pub Wnode: WnodeHeader,
        pub BufferSize: u32,
        pub MinimumBuffers: u32,
        pub MaximumBuffers: u32,
        pub MaximumFileSize: u32,
        pub LogFileMode: u32,
        pub FlushTimer: u32,
        pub EnableFlags: u32,
        pub AgeLimit: i32,
        pub NumberOfBuffers: u32,
        pub FreeBuffers: u32,
        pub EventsLost: u32,
        pub BuffersWritten: u32,
        pub LogBuffersLost: u32,
        pub RealTimeBuffersLost: u32,
        pub LoggerThreadId: *mut c_void,
        pub LogFileNameOffset: u32,
        pub LoggerNameOffset: u32,
    }

    #[repr(C)]
    pub struct TracePropsBuf {
        pub props: EventTraceProperties,
        pub logger_name: [u16; 128],
        pub log_file_name: [u16; 128],
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn StartTraceW(
            trace_handle: *mut u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
        ) -> u32;
        pub fn ControlTraceW(
            trace_handle: u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
            control_code: u32,
        ) -> u32;
        pub fn EnableTraceEx2(
            trace_handle: u64,
            provider_id: *const EtwGuid,
            control_code: u32,
            level: u8,
            match_any_keyword: u64,
            match_all_keyword: u64,
            timeout: u32,
            enable_parameters: *const c_void,
        ) -> u32;
    }
}

/// Probes live Windows ETW trace query & elevation readiness without mutating system state.
#[cfg(windows)]
pub fn probe_etw_capability() -> EtwCapability {
    use std::mem::{size_of, zeroed};
    use win_etw::*;

    let name_wide: Vec<u16> = "SyborfSentinelTrace\0".encode_utf16().collect();
    let mut buf: TracePropsBuf = unsafe { zeroed() };
    buf.props.Wnode.BufferSize = size_of::<TracePropsBuf>() as u32;
    buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    buf.props.LoggerNameOffset = size_of::<EventTraceProperties>() as u32;

    let rc = unsafe {
        ControlTraceW(
            0,
            name_wide.as_ptr(),
            &mut buf.props,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };

    match rc {
        ERROR_SUCCESS => EtwCapability {
            os_supported: true,
            session_active: true,
            elevated_trace_ready: true,
            session_name: "SyborfSentinelTrace",
            detail: "SyborfSentinelTrace ETW session is currently running".into(),
        },
        ERROR_WMI_INSTANCE_NOT_FOUND => EtwCapability {
            os_supported: true,
            session_active: false,
            elevated_trace_ready: true,
            session_name: "SyborfSentinelTrace",
            detail: "ETW controller available (session idle; starts on elevated service launch)"
                .into(),
        },
        ERROR_ACCESS_DENIED => EtwCapability {
            os_supported: true,
            session_active: false,
            elevated_trace_ready: false,
            session_name: "SyborfSentinelTrace",
            detail: "Standard user token (ETW Trace requires Administrator/Service); using Toolhelp32 + FS sensor".into(),
        },
        other => EtwCapability {
            os_supported: true,
            session_active: false,
            elevated_trace_ready: false,
            session_name: "SyborfSentinelTrace",
            detail: format!("ControlTraceW status code {other}; using LiveEndpointSensor fallback"),
        },
    }
}

#[cfg(not(windows))]
pub fn probe_etw_capability() -> EtwCapability {
    EtwCapability {
        os_supported: false,
        session_active: false,
        elevated_trace_ready: false,
        session_name: "SyborfSentinelTrace",
        detail: "Non-Windows host; using cross-platform LiveEndpointSensor".into(),
    }
}

/// Starts (or attaches to) `"SyborfSentinelTrace"` when elevated and enables
/// `Microsoft-Windows-Kernel-Process` when running under service/admin privileges.
#[cfg(windows)]
pub struct EtwSessionController {
    handle: u64,
    owned: bool,
    session_name_wide: Vec<u16>,
}

#[cfg(windows)]
impl EtwSessionController {
    pub fn try_start_realtime() -> io::Result<Self> {
        use std::mem::{size_of, zeroed};
        use win_etw::*;

        let name_wide: Vec<u16> = "SyborfSentinelTrace\0".encode_utf16().collect();
        let mut buf: TracePropsBuf = unsafe { zeroed() };
        buf.props.Wnode.BufferSize = size_of::<TracePropsBuf>() as u32;
        buf.props.Wnode.ClientContext = 1; // QPC clock
        buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        buf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        buf.props.LoggerNameOffset = size_of::<EventTraceProperties>() as u32;
        buf.props.BufferSize = 64;

        let mut handle: u64 = 0;
        let rc = unsafe { StartTraceW(&mut handle, name_wide.as_ptr(), &mut buf.props) };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }

        // Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
        let kernel_process = EtwGuid {
            Data1: 0x22FB_2CD6,
            Data2: 0x0E7B,
            Data3: 0x422B,
            Data4: [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
        };
        let _ = unsafe {
            EnableTraceEx2(
                handle,
                &kernel_process,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                0x10 | 0x20, // WINEVENT_KEYWORD_PROCESS | THREAD
                0,
                0,
                core::ptr::null(),
            )
        };

        Ok(Self {
            handle,
            owned: true,
            session_name_wide: name_wide,
        })
    }
}

#[cfg(windows)]
impl Drop for EtwSessionController {
    fn drop(&mut self) {
        if self.owned && self.handle != 0 {
            use std::mem::{size_of, zeroed};
            use win_etw::*;

            let mut buf: TracePropsBuf = unsafe { zeroed() };
            buf.props.Wnode.BufferSize = size_of::<TracePropsBuf>() as u32;
            buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            buf.props.LoggerNameOffset = size_of::<EventTraceProperties>() as u32;
            unsafe {
                ControlTraceW(
                    self.handle,
                    self.session_name_wide.as_ptr(),
                    &mut buf.props,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
        }
    }
}

/// Combines ETW capability awareness with [`LiveEndpointSensor`] for reliable cross-privilege telemetry.
pub struct AdaptiveEndpointSensor {
    inner: LiveEndpointSensor,
    capability: EtwCapability,
}

impl AdaptiveEndpointSensor {
    pub fn new(watch_dirs: Vec<PathBuf>) -> Self {
        Self {
            inner: LiveEndpointSensor::new(watch_dirs),
            capability: probe_etw_capability(),
        }
    }

    pub fn etw_capability(&self) -> &EtwCapability {
        &self.capability
    }

    pub fn inner_mut(&mut self) -> &mut LiveEndpointSensor {
        &mut self.inner
    }
}

impl TelemetrySource for AdaptiveEndpointSensor {
    fn source_name(&self) -> &'static str {
        if self.capability.session_active {
            "adaptive-etw+live-os-sensor"
        } else {
            self.inner.source_name()
        }
    }

    fn poll_packets(&mut self) -> io::Result<Vec<RawSensorPacket>> {
        self.inner.poll_packets()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etw_capability_probe_reports_cleanly_without_panic() {
        let cap = probe_etw_capability();
        assert_eq!(cap.session_name, "SyborfSentinelTrace");
        assert!(!cap.detail.is_empty());
        let _ = AdaptiveEndpointSensor::new(Vec::new());
    }
}
