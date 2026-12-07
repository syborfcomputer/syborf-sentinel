//! Versioned, bounds-checked IPC framing for Syborf Sentinel™.
//!
//! All untrusted payloads exchanged between `sentinel-core` and the sandboxed
//! `sentinel-worker` pass through strict size caps and explicit validation.

use std::fmt;

/// Current binary IPC protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum permitted path length in bytes.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum permitted file payload transferred in a single scan request (32 MiB).
pub const MAX_SCAN_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;

/// Maximum permitted serialized response frame size (1 MiB).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum number of findings attached to a single scan response.
pub const MAX_FINDINGS: usize = 128;

/// Errors produced during IPC serialization or deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    /// Frame was shorter than required header or declared length.
    Truncated,
    /// Protocol version does not match [`PROTOCOL_VERSION`].
    UnsupportedVersion(u16),
    /// Frame or field exceeded a hard safety limit.
    LimitExceeded(&'static str),
    /// Invalid UTF-8 string or enum discriminant.
    MalformedData(&'static str),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "IPC frame truncated"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported IPC protocol version: {v}"),
            Self::LimitExceeded(msg) => write!(f, "IPC limit exceeded: {msg}"),
            Self::MalformedData(msg) => write!(f, "malformed IPC data: {msg}"),
        }
    }
}

impl std::error::Error for IpcError {}

/// Risk verdict returned by the sandboxed scanner worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Verdict {
    /// No malicious or suspicious indicators observed.
    Clean = 0,
    /// Anomalous traits observed (e.g., high entropy, missing mitigations).
    Suspicious = 1,
    /// Strong static or multi-signal malicious indicators observed.
    Malicious = 2,
    /// Input could not be safely parsed or exceeded parser limits.
    Unparseable = 3,
}

impl Verdict {
    /// Returns a stable uppercase label for display and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Suspicious => "SUSPICIOUS",
            Self::Malicious => "MALICIOUS",
            Self::Unparseable => "UNPARSEABLE",
        }
    }

    fn from_u8(val: u8) -> Result<Self, IpcError> {
        match val {
            0 => Ok(Self::Clean),
            1 => Ok(Self::Suspicious),
            2 => Ok(Self::Malicious),
            3 => Ok(Self::Unparseable),
            _ => Err(IpcError::MalformedData("invalid Verdict discriminant")),
        }
    }
}

/// Individual detection or structural finding produced during inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Machine-readable rule or heuristic identifier (e.g. `PE.RWX_HIGH_ENTROPY`).
    pub code: String,
    /// Severity score contribution (0-100).
    pub severity: u8,
    /// Human-readable explanation for forensic transparency.
    pub detail: String,
}

/// Request sent from core/CLI to the sandboxed worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// Caller-assigned correlation ID.
    pub request_id: u64,
    /// Display path or identifier of the target file.
    pub path: String,
    /// Raw file bytes read by the caller.
    pub data: Vec<u8>,
}

/// Structured result returned by the sandboxed worker.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanResponse {
    /// Echoed correlation ID.
    pub request_id: u64,
    /// Overall risk verdict.
    pub verdict: Verdict,
    /// Aggregated risk score (0-100).
    pub risk_score: u8,
    /// Lowercase hex SHA-256 digest of the inspected bytes.
    pub sha256_hex: String,
    /// Overall Shannon entropy (0.0-8.0).
    pub entropy: f64,
    /// Whether the input starts with a valid PE structure.
    pub is_pe: bool,
    /// Ordered list of findings explaining the verdict.
    pub findings: Vec<Finding>,
}

/// Encodes a [`ScanRequest`] into a versioned, length-prefixed byte frame.
pub fn encode_request(req: &ScanRequest) -> Result<Vec<u8>, IpcError> {
    if req.path.len() > MAX_PATH_BYTES {
        return Err(IpcError::LimitExceeded(
            "request path exceeds MAX_PATH_BYTES",
        ));
    }
    if req.data.len() > MAX_SCAN_PAYLOAD_BYTES {
        return Err(IpcError::LimitExceeded(
            "request data exceeds MAX_SCAN_PAYLOAD_BYTES",
        ));
    }

    let path_bytes = req.path.as_bytes();
    let cap = 2 + 8 + 4 + path_bytes.len() + 4 + req.data.len();
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    buf.extend_from_slice(&req.request_id.to_le_bytes());
    buf.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(path_bytes);
    buf.extend_from_slice(&(req.data.len() as u32).to_le_bytes());
    buf.extend_from_slice(&req.data);
    Ok(buf)
}

/// Decodes and validates a [`ScanRequest`] from a raw frame.
pub fn decode_request(frame: &[u8]) -> Result<ScanRequest, IpcError> {
    let mut r = Reader::new(frame);
    let version = r.read_u16()?;
    if version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(version));
    }
    let request_id = r.read_u64()?;
    let path_len = r.read_u32()? as usize;
    if path_len > MAX_PATH_BYTES {
        return Err(IpcError::LimitExceeded(
            "request path exceeds MAX_PATH_BYTES",
        ));
    }
    let path_raw = r.read_bytes(path_len)?;
    let path = std::str::from_utf8(path_raw)
        .map_err(|_| IpcError::MalformedData("non-UTF8 path"))?
        .to_owned();

    let data_len = r.read_u32()? as usize;
    if data_len > MAX_SCAN_PAYLOAD_BYTES {
        return Err(IpcError::LimitExceeded(
            "request data exceeds MAX_SCAN_PAYLOAD_BYTES",
        ));
    }
    let data = r.read_bytes(data_len)?.to_vec();
    if !r.is_empty() {
        return Err(IpcError::MalformedData("trailing bytes in ScanRequest"));
    }

    Ok(ScanRequest {
        request_id,
        path,
        data,
    })
}

/// Encodes a [`ScanResponse`] into a versioned byte frame.
pub fn encode_response(resp: &ScanResponse) -> Result<Vec<u8>, IpcError> {
    if resp.findings.len() > MAX_FINDINGS {
        return Err(IpcError::LimitExceeded("too many findings"));
    }

    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    buf.extend_from_slice(&resp.request_id.to_le_bytes());
    buf.push(resp.verdict as u8);
    buf.push(resp.risk_score);
    buf.push(u8::from(resp.is_pe));
    buf.extend_from_slice(&resp.entropy.to_le_bytes());
    write_str(&mut buf, &resp.sha256_hex)?;
    buf.extend_from_slice(&(resp.findings.len() as u16).to_le_bytes());
    for finding in &resp.findings {
        write_str(&mut buf, &finding.code)?;
        buf.push(finding.severity);
        write_str(&mut buf, &finding.detail)?;
    }

    if buf.len() > MAX_RESPONSE_BYTES {
        return Err(IpcError::LimitExceeded(
            "response exceeds MAX_RESPONSE_BYTES",
        ));
    }
    Ok(buf)
}

/// Decodes and validates a [`ScanResponse`] from a raw frame.
pub fn decode_response(frame: &[u8]) -> Result<ScanResponse, IpcError> {
    if frame.len() > MAX_RESPONSE_BYTES {
        return Err(IpcError::LimitExceeded(
            "response exceeds MAX_RESPONSE_BYTES",
        ));
    }
    let mut r = Reader::new(frame);
    let version = r.read_u16()?;
    if version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(version));
    }
    let request_id = r.read_u64()?;
    let verdict = Verdict::from_u8(r.read_u8()?)?;
    let risk_score = r.read_u8()?;
    let is_pe = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(IpcError::MalformedData("invalid boolean byte")),
    };
    let entropy = r.read_f64()?;
    let sha256_hex = r.read_str(128)?;
    let count = r.read_u16()? as usize;
    if count > MAX_FINDINGS {
        return Err(IpcError::LimitExceeded("too many findings"));
    }
    let mut findings = Vec::with_capacity(count);
    for _ in 0..count {
        let code = r.read_str(256)?;
        let severity = r.read_u8()?;
        let detail = r.read_str(2048)?;
        findings.push(Finding {
            code,
            severity,
            detail,
        });
    }
    if !r.is_empty() {
        return Err(IpcError::MalformedData("trailing bytes in ScanResponse"));
    }

    Ok(ScanResponse {
        request_id,
        verdict,
        risk_score,
        sha256_hex,
        entropy,
        is_pe,
        findings,
    })
}

fn write_str(buf: &mut Vec<u8>, s: &str) -> Result<(), IpcError> {
    let bytes = s.as_bytes();
    if bytes.len() > u16::MAX as usize {
        return Err(IpcError::LimitExceeded("string exceeds u16::MAX"));
    }
    buf.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

struct Reader<'a> {
    slice: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(slice: &'a [u8]) -> Self {
        Self { slice }
    }

    fn is_empty(&self) -> bool {
        self.slice.is_empty()
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], IpcError> {
        if self.slice.len() < len {
            return Err(IpcError::Truncated);
        }
        let (head, tail) = self.slice.split_at(len);
        self.slice = tail;
        Ok(head)
    }

    fn read_u8(&mut self) -> Result<u8, IpcError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, IpcError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, IpcError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, IpcError> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f64(&mut self) -> Result<f64, IpcError> {
        let b = self.read_bytes(8)?;
        Ok(f64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_str(&mut self, max_len: usize) -> Result<String, IpcError> {
        let len = self.read_u16()? as usize;
        if len > max_len {
            return Err(IpcError::LimitExceeded("string exceeds field limit"));
        }
        let raw = self.read_bytes(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| IpcError::MalformedData("non-UTF8 string"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_request() {
        let req = ScanRequest {
            request_id: 42,
            path: "C:\\Windows\\System32\\notepad.exe".into(),
            data: b"MZ\x90\x00test".to_vec(),
        };
        let encoded = encode_request(&req).unwrap();
        let decoded = decode_request(&encoded).unwrap();
        assert_eq!(req, decoded);
    }

    #[test]
    fn roundtrip_response() {
        let resp = ScanResponse {
            request_id: 42,
            verdict: Verdict::Suspicious,
            risk_score: 55,
            sha256_hex: "0".repeat(64),
            entropy: 7.42,
            is_pe: true,
            findings: vec![Finding {
                code: "PE.HIGH_ENTROPY".into(),
                severity: 55,
                detail: "Packed section detected".into(),
            }],
        };
        let encoded = encode_response(&resp).unwrap();
        let decoded = decode_response(&encoded).unwrap();
        assert_eq!(resp, decoded);
    }

    #[test]
    fn rejects_unsupported_version_and_truncation() {
        let mut bad = vec![99, 0];
        bad.extend_from_slice(&[0u8; 20]);
        assert_eq!(decode_request(&bad), Err(IpcError::UnsupportedVersion(99)));
        assert_eq!(decode_request(&[1, 0]), Err(IpcError::Truncated));
    }
}
