//! Windows Sensor Collector, ETW Abstraction, and Secure IPC Adapters.
//!
//! Bridges `driver/sentinel-sensor` kernel/ETW records into normalized
//! [`sentinel_events::SecurityEvent`] streams. Provides both documented
//! production interfaces and deterministic mock adapters for CI testing without
//! requiring an active test-signed kernel driver.

use sentinel_events::{EventBus, EventType, SecurityEvent};
use std::io;

/// Raw telemetry packet matching `driver/sentinel-sensor/sentinel_sensor_shared.h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSensorPacket {
    pub protocol_version: u32,
    pub kind: RawSensorKind,
    pub process_id: u32,
    pub parent_process_id: u32,
    pub timestamp: u64,
    pub image_or_path: String,
    pub command_line: String,
}

/// Kernel sensor event kinds defined in `sentinel_sensor_shared.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawSensorKind {
    ProcessCreate = 1,
    ProcessExit = 2,
    ImageLoad = 3,
    FileCreate = 4,
    FileRename = 5,
}

/// Trait abstracting an ETW or kernel sensor event source.
pub trait TelemetrySource {
    fn source_name(&self) -> &'static str;
    fn poll_packets(&mut self) -> io::Result<Vec<RawSensorPacket>>;
}

/// ETW provider abstraction (`Syborf-Sentinel-Sensor` GUID `{B4A8E210-7C4F-4E31-9B12-5A8D7F10C3E1}`).
pub trait EtwProvider {
    fn provider_guid(&self) -> &'static str {
        "B4A8E210-7C4F-4E31-9B12-5A8D7F10C3E1"
    }
    fn is_enabled(&self) -> bool;
    fn emit_normalized(&self, event: &SecurityEvent) -> io::Result<()>;
}

/// Mock ETW provider recording emitted events in memory for unit/integration testing.
#[derive(Default)]
pub struct MockEtwProvider {
    pub enabled: bool,
    pub emitted: std::sync::Mutex<Vec<SecurityEvent>>,
}

impl EtwProvider for MockEtwProvider {
    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn emit_normalized(&self, event: &SecurityEvent) -> io::Result<()> {
        if self.enabled {
            self.emitted
                .lock()
                .expect("mock etw lock")
                .push(event.normalized());
        }
        Ok(())
    }
}

/// Mock kernel transport adapter simulating `\SyborfSentinelPort` messages.
pub struct MockKernelSensor {
    queued: Vec<RawSensorPacket>,
}

impl MockKernelSensor {
    pub fn with_packets(packets: Vec<RawSensorPacket>) -> Self {
        Self { queued: packets }
    }
}

impl TelemetrySource for MockKernelSensor {
    fn source_name(&self) -> &'static str {
        "mock-sentinel-sensor-port"
    }

    fn poll_packets(&mut self) -> io::Result<Vec<RawSensorPacket>> {
        Ok(std::mem::take(&mut self.queued))
    }
}

/// Validates protocol bounds and translates raw sensor packets into normalized [`SecurityEvent`]s.
pub struct SecureTelemetryAdapter;

impl SecureTelemetryAdapter {
    pub const EXPECTED_PROTOCOL_VERSION: u32 = 1;

    /// Validates and normalizes a [`RawSensorPacket`].
    pub fn normalize_packet(pkt: &RawSensorPacket) -> io::Result<SecurityEvent> {
        if pkt.protocol_version != Self::EXPECTED_PROTOCOL_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unsupported sensor protocol version: {}",
                    pkt.protocol_version
                ),
            ));
        }

        let event_type = match pkt.kind {
            RawSensorKind::ProcessCreate => {
                let lower = pkt.image_or_path.to_ascii_lowercase();
                if lower.ends_with("powershell.exe")
                    || lower.ends_with("pwsh.exe")
                    || lower.ends_with("mshta.exe")
                {
                    EventType::ScriptExecute
                } else {
                    EventType::ProcessCreate
                }
            }
            RawSensorKind::ProcessExit => EventType::ProcessExit,
            RawSensorKind::ImageLoad => EventType::FileCreate,
            RawSensorKind::FileCreate => EventType::FileCreate,
            RawSensorKind::FileRename => EventType::FileModify,
        };

        let path = if pkt.command_line.trim().is_empty() {
            pkt.image_or_path.clone()
        } else {
            pkt.command_line.clone()
        };

        let mut ev = SecurityEvent {
            timestamp: pkt.timestamp,
            event_type,
            process_id: pkt.process_id,
            process_name: pkt.image_or_path.clone(),
            path,
        };
        ev.normalize();
        Ok(ev)
    }
}

/// Polls a [`TelemetrySource`], normalizes packets, forwards to an [`EventBus`], and emits to [`EtwProvider`].
pub fn collect_and_dispatch<S: TelemetrySource, E: EtwProvider>(
    source: &mut S,
    bus: &EventBus,
    etw: &E,
) -> io::Result<usize> {
    let packets = source.poll_packets()?;
    let mut forwarded = 0usize;
    for pkt in packets {
        let ev = SecureTelemetryAdapter::normalize_packet(&pkt)?;
        let _ = etw.emit_normalized(&ev);
        bus.publish(ev);
        forwarded += 1;
    }
    Ok(forwarded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_normalizes_and_dispatches_sensor_packets() {
        let mut src = MockKernelSensor::with_packets(vec![RawSensorPacket {
            protocol_version: 1,
            kind: RawSensorKind::ProcessCreate,
            process_id: 777,
            parent_process_id: 100,
            timestamp: 1_765_000_123,
            image_or_path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.exe".into(),
            command_line: "powershell.exe -EncodedCommand SQBFAFgA".into(),
        }]);
        let bus = EventBus::new();
        let rx = bus.subscribe();
        let etw = MockEtwProvider {
            enabled: true,
            ..Default::default()
        };

        let count = collect_and_dispatch(&mut src, &bus, &etw).unwrap();
        assert_eq!(count, 1);
        let received = rx.recv().unwrap();
        assert_eq!(received.event_type, EventType::ScriptExecute);
        assert_eq!(received.process_name, "powershell.exe");
        assert_eq!(etw.emitted.lock().unwrap().len(), 1);
    }

    #[test]
    fn rejects_invalid_sensor_protocol_version() {
        let bad = RawSensorPacket {
            protocol_version: 99,
            kind: RawSensorKind::FileCreate,
            process_id: 1,
            parent_process_id: 0,
            timestamp: 0,
            image_or_path: "a.exe".into(),
            command_line: String::new(),
        };
        assert!(SecureTelemetryAdapter::normalize_packet(&bad).is_err());
    }
}
