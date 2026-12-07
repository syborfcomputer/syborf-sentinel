//! Core Event Pipeline for Syborf Sentinel™.
//!
//! Provides normalized [`SecurityEvent`] records, JSON serialization,
//! a bounded thread-safe [`EventQueue`], a multi-subscriber [`EventBus`],
//! and lightweight structured logging.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{mpsc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Classification of endpoint telemetry events observed by sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventType {
    ProcessCreate,
    ProcessExit,
    FileCreate,
    FileModify,
    FileDelete,
    RegistryChange,
    NetworkConnect,
    ScriptExecute,
}

impl EventType {
    /// Returns a stable canonical string identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessCreate => "ProcessCreate",
            Self::ProcessExit => "ProcessExit",
            Self::FileCreate => "FileCreate",
            Self::FileModify => "FileModify",
            Self::FileDelete => "FileDelete",
            Self::RegistryChange => "RegistryChange",
            Self::NetworkConnect => "NetworkConnect",
            Self::ScriptExecute => "ScriptExecute",
        }
    }

    /// Parses an [`EventType`] from its canonical string name.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ProcessCreate" => Some(Self::ProcessCreate),
            "ProcessExit" => Some(Self::ProcessExit),
            "FileCreate" => Some(Self::FileCreate),
            "FileModify" => Some(Self::FileModify),
            "FileDelete" => Some(Self::FileDelete),
            "RegistryChange" => Some(Self::RegistryChange),
            "NetworkConnect" => Some(Self::NetworkConnect),
            "ScriptExecute" => Some(Self::ScriptExecute),
            _ => None,
        }
    }
}

impl fmt::Display for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized endpoint security telemetry event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    pub timestamp: u64,
    pub event_type: EventType,
    pub process_id: u32,
    pub process_name: String,
    pub path: String,
}

impl SecurityEvent {
    /// Creates a [`SecurityEvent`] stamped with the current UNIX epoch seconds.
    pub fn now(
        event_type: EventType,
        process_id: u32,
        process_name: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            timestamp,
            event_type,
            process_id,
            process_name: process_name.into(),
            path: path.into(),
        }
    }

    /// Normalizes process name (trimmed lowercase basename) and path whitespace/separators.
    pub fn normalize(&mut self) {
        let trimmed_proc = self.process_name.trim();
        let base = trimmed_proc
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(trimmed_proc);
        self.process_name = base.to_ascii_lowercase();
        self.path = self.path.trim().to_owned();
    }

    /// Returns a normalized clone without mutating `self`.
    pub fn normalized(&self) -> Self {
        let mut copy = self.clone();
        copy.normalize();
        copy
    }

    /// Serializes the event to a compact JSON object string.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"timestamp\":{},\"event_type\":\"{}\",\"process_id\":{},\"process_name\":\"{}\",\"path\":\"{}\"}}",
            self.timestamp,
            self.event_type.as_str(),
            self.process_id,
            json_escape(&self.process_name),
            json_escape(&self.path)
        )
    }

    /// Deserializes a [`SecurityEvent`] from a JSON object string produced by [`Self::to_json`].
    pub fn from_json(input: &str) -> Result<Self, String> {
        let timestamp = extract_u64(input, "timestamp")?;
        let event_type_str = extract_str(input, "event_type")?;
        let event_type = EventType::parse(&event_type_str)
            .ok_or_else(|| format!("unknown event_type: {event_type_str}"))?;
        let process_id = extract_u64(input, "process_id")? as u32;
        let process_name = extract_str(input, "process_name")?;
        let path = extract_str(input, "path")?;
        Ok(Self {
            timestamp,
            event_type,
            process_id,
            process_name,
            path,
        })
    }
}

/// Bounded thread-safe FIFO queue for buffering incoming [`SecurityEvent`] items.
pub struct EventQueue {
    capacity: usize,
    inner: Mutex<VecDeque<SecurityEvent>>,
    not_empty: Condvar,
}

impl EventQueue {
    /// Creates an [`EventQueue`] with the given maximum item capacity (minimum 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(VecDeque::with_capacity(capacity.min(1024))),
            not_empty: Condvar::new(),
        }
    }

    /// Pushes a normalized event, dropping the oldest entry if the queue is at capacity.
    /// Returns `true` if an older event had to be evicted.
    pub fn push(&self, event: SecurityEvent) -> bool {
        let mut guard = self.inner.lock().expect("event queue poisoned");
        let evicted = if guard.len() >= self.capacity {
            guard.pop_front();
            true
        } else {
            false
        };
        guard.push_back(event.normalized());
        self.not_empty.notify_one();
        evicted
    }

    /// Attempts to pop the next event without blocking.
    pub fn try_pop(&self) -> Option<SecurityEvent> {
        let mut guard = self.inner.lock().expect("event queue poisoned");
        guard.pop_front()
    }

    /// Waits up to `timeout` for an event to arrive.
    pub fn pop_timeout(&self, timeout: Duration) -> Option<SecurityEvent> {
        let guard = self.inner.lock().expect("event queue poisoned");
        let (mut guard, _) = self
            .not_empty
            .wait_timeout_while(guard, timeout, |q| q.is_empty())
            .expect("event queue poisoned");
        guard.pop_front()
    }

    /// Drains all currently queued events in FIFO order.
    pub fn drain_all(&self) -> Vec<SecurityEvent> {
        let mut guard = self.inner.lock().expect("event queue poisoned");
        guard.drain(..).collect()
    }

    /// Returns the number of queued events.
    pub fn len(&self) -> usize {
        self.inner.lock().expect("event queue poisoned").len()
    }

    /// Returns `true` if no events are currently buffered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Multi-subscriber in-process event bus distributing normalized events.
pub struct EventBus {
    subscribers: Mutex<Vec<mpsc::Sender<SecurityEvent>>>,
    published_count: Mutex<u64>,
}

impl EventBus {
    /// Creates an empty [`EventBus`].
    pub fn new() -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
            published_count: Mutex::new(0),
        }
    }

    /// Registers a new subscriber and returns its receiving channel.
    pub fn subscribe(&self) -> mpsc::Receiver<SecurityEvent> {
        let (tx, rx) = mpsc::channel();
        self.subscribers
            .lock()
            .expect("event bus poisoned")
            .push(tx);
        rx
    }

    /// Normalizes and broadcasts `event` to all live subscribers, pruning closed channels.
    pub fn publish(&self, event: SecurityEvent) -> usize {
        let normalized = event.normalized();
        let mut subs = self.subscribers.lock().expect("event bus poisoned");
        let mut delivered = 0usize;
        subs.retain(|tx| {
            if tx.send(normalized.clone()).is_ok() {
                delivered += 1;
                true
            } else {
                false
            }
        });
        let mut count = self.published_count.lock().expect("event bus poisoned");
        *count += 1;
        delivered
    }

    /// Total events published through this bus.
    pub fn published_total(&self) -> u64 {
        *self.published_count.lock().expect("event bus poisoned")
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

/// Structured tracing log levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// Emits a structured log line to `stderr` for observability.
pub fn trace_event(level: LogLevel, component: &str, message: &str, event: Option<&SecurityEvent>) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match event {
        Some(ev) => eprintln!(
            "{{\"ts\":{},\"level\":\"{}\",\"component\":\"{}\",\"msg\":\"{}\",\"event\":{}}}",
            ts,
            level.label(),
            json_escape(component),
            json_escape(message),
            ev.to_json()
        ),
        None => eprintln!(
            "{{\"ts\":{},\"level\":\"{}\",\"component\":\"{}\",\"msg\":\"{}\"}}",
            ts,
            level.label(),
            json_escape(component),
            json_escape(message)
        ),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn extract_u64(json: &str, key: &str) -> Result<u64, String> {
    let pattern = format!("\"{key}\":");
    let idx = json
        .find(&pattern)
        .ok_or_else(|| format!("missing field '{key}'"))?;
    let rest = json[idx + pattern.len()..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end]
        .parse::<u64>()
        .map_err(|_| format!("invalid integer for '{key}'"))
}

fn extract_str(json: &str, key: &str) -> Result<String, String> {
    let pattern = format!("\"{key}\":\"");
    let idx = json
        .find(&pattern)
        .ok_or_else(|| format!("missing string field '{key}'"))?;
    let rest = &json[idx + pattern.len()..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Ok(out);
        }
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => return Err(format!("unterminated escape in '{key}'")),
            }
        } else {
            out.push(ch);
        }
    }
    Err(format!("unterminated string for '{key}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_roundtrips_json() {
        let mut ev = SecurityEvent {
            timestamp: 1_765_000_000,
            event_type: EventType::ScriptExecute,
            process_id: 4242,
            process_name: " C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE ".into(),
            path: "  powershell.exe -EncodedCommand SQBFAFgA  ".into(),
        };
        ev.normalize();
        assert_eq!(ev.process_name, "powershell.exe");
        assert_eq!(ev.path, "powershell.exe -EncodedCommand SQBFAFgA");

        let json = ev.to_json();
        let parsed = SecurityEvent::from_json(&json).unwrap();
        assert_eq!(ev, parsed);
    }

    #[test]
    fn queue_enforces_capacity_and_fifo() {
        let q = EventQueue::new(2);
        assert!(!q.push(SecurityEvent::now(EventType::FileCreate, 1, "a.exe", "1")));
        assert!(!q.push(SecurityEvent::now(EventType::FileModify, 2, "b.exe", "2")));
        assert!(q.push(SecurityEvent::now(EventType::FileDelete, 3, "c.exe", "3")));

        let items = q.drain_all();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].process_id, 2);
        assert_eq!(items[1].process_id, 3);
    }

    #[test]
    fn bus_broadcasts_and_prunes_closed_subscribers() {
        let bus = EventBus::new();
        let rx1 = bus.subscribe();
        let rx2 = bus.subscribe();
        drop(rx2);

        let delivered = bus.publish(SecurityEvent::now(
            EventType::ProcessCreate,
            100,
            "cmd.exe",
            "C:\\Windows\\System32\\cmd.exe",
        ));
        assert_eq!(delivered, 1);
        assert_eq!(bus.published_total(), 1);
        assert_eq!(rx1.recv().unwrap().process_name, "cmd.exe");
    }
}
