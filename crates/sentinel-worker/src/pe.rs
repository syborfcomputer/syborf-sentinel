//! Bounds-checked Portable Executable (PE32 / PE32+) parser.
//!
//! Designed strictly for sandboxed Ring 3 inspection with zero panics on
//! truncated, malformed, or adversarial section layouts.

/// Maximum number of PE sections accepted before rejecting as malformed.
pub const MAX_PE_SECTIONS: usize = 96;

/// `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (ASLR).
pub const DLL_CHAR_DYNAMIC_BASE: u16 = 0x0040;
/// `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (DEP/NX).
pub const DLL_CHAR_NX_COMPAT: u16 = 0x0100;
/// `IMAGE_FILE_DLL` characteristic bit.
pub const FILE_CHAR_DLL: u16 = 0x2000;

/// `IMAGE_SCN_MEM_EXECUTE`.
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_WRITE`.
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Errors returned when a `MZ`-prefixed input is structurally malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    NotPe,
    TruncatedHeader,
    ExcessiveSections(u16),
    InvalidSectionTable,
}

/// Metadata for a single PE section.
#[derive(Debug, Clone, PartialEq)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

impl PeSection {
    /// Returns true if the section is both writable and executable (RWX).
    pub fn is_rwx(&self) -> bool {
        (self.characteristics & SCN_MEM_EXECUTE) != 0
            && (self.characteristics & SCN_MEM_WRITE) != 0
    }
}

/// Parsed summary of a PE32 or PE32+ binary.
#[derive(Debug, Clone, PartialEq)]
pub struct PeInfo {
    pub is_64bit: bool,
    pub is_dll: bool,
    pub machine: u16,
    pub timestamp: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub has_overlay: bool,
    pub overlay_bytes: usize,
    pub sections: Vec<PeSection>,
}

/// Computes Shannon entropy (0.0 to 8.0) over `data`.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Attempts to parse `data` as a PE32 / PE32+ file.
///
/// Returns `Ok(None)` if `data` does not start with `MZ` (not a PE),
/// `Ok(Some(PeInfo))` on valid headers, or `Err(PeError)` if malformed.
pub fn parse_pe(data: &[u8]) -> Result<Option<PeInfo>, PeError> {
    if data.len() < 2 || &data[0..2] != b"MZ" {
        return Ok(None);
    }
    if data.len() < 64 {
        return Err(PeError::TruncatedHeader);
    }

    let lfanew = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
    let coff_start = lfanew.checked_add(4).ok_or(PeError::TruncatedHeader)?;
    let opt_start = coff_start.checked_add(20).ok_or(PeError::TruncatedHeader)?;
    if opt_start > data.len() {
        return Err(PeError::TruncatedHeader);
    }
    if &data[lfanew..coff_start] != b"PE\0\0" {
        return Err(PeError::NotPe);
    }

    let machine = read_u16(data, coff_start)?;
    let num_sections = read_u16(data, coff_start + 2)?;
    if num_sections as usize > MAX_PE_SECTIONS {
        return Err(PeError::ExcessiveSections(num_sections));
    }
    let timestamp = read_u32(data, coff_start + 4)?;
    let opt_size = read_u16(data, coff_start + 16)? as usize;
    let file_chars = read_u16(data, coff_start + 18)?;

    let sec_table = opt_start
        .checked_add(opt_size)
        .ok_or(PeError::TruncatedHeader)?;
    if sec_table > data.len() || opt_size < 72 {
        return Err(PeError::TruncatedHeader);
    }

    let magic = read_u16(data, opt_start)?;
    let is_64bit = match magic {
        0x010b => false,
        0x020b => true,
        _ => return Err(PeError::NotPe),
    };
    let subsystem = read_u16(data, opt_start + 68)?;
    let dll_characteristics = read_u16(data, opt_start + 70)?;

    let sec_bytes = (num_sections as usize)
        .checked_mul(40)
        .ok_or(PeError::InvalidSectionTable)?;
    let sec_end = sec_table
        .checked_add(sec_bytes)
        .ok_or(PeError::InvalidSectionTable)?;
    if sec_end > data.len() {
        return Err(PeError::InvalidSectionTable);
    }

    let mut sections = Vec::with_capacity(num_sections as usize);
    let mut max_raw_end = sec_end;

    for i in 0..(num_sections as usize) {
        let off = sec_table + i * 40;
        let name_raw = &data[off..off + 8];
        let end = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_raw[..end]).into_owned();
        let virtual_size = read_u32(data, off + 8)?;
        let raw_size = read_u32(data, off + 16)?;
        let raw_ptr = read_u32(data, off + 20)?;
        let characteristics = read_u32(data, off + 36)?;

        let entropy = if raw_size > 0 && raw_ptr > 0 {
            let start = raw_ptr as usize;
            let end = start.saturating_add(raw_size as usize).min(data.len());
            if start < data.len() && end > start {
                max_raw_end = max_raw_end.max(end);
                shannon_entropy(&data[start..end])
            } else {
                0.0
            }
        } else {
            0.0
        };

        sections.push(PeSection {
            name,
            virtual_size,
            raw_size,
            raw_ptr,
            characteristics,
            entropy,
        });
    }

    let overlay_bytes = data.len().saturating_sub(max_raw_end);
    Ok(Some(PeInfo {
        is_64bit,
        is_dll: (file_chars & FILE_CHAR_DLL) != 0,
        machine,
        timestamp,
        subsystem,
        dll_characteristics,
        has_overlay: overlay_bytes > 0,
        overlay_bytes,
        sections,
    }))
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, PeError> {
    let slice = data.get(off..off + 2).ok_or(PeError::TruncatedHeader)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, PeError> {
    let slice = data.get(off..off + 4).ok_or(PeError::TruncatedHeader)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
