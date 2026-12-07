//! Clean-file identity caching backed by NTFS FileId / USN metadata on Windows.
//!
//! Avoids re-scanning unmodified clean files so developer builds and idle
//! system overhead stay minimal.

use sentinel_ipc::Verdict;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Incremented whenever detection rules or heuristics change, invalidating old cache entries.
pub const CURRENT_RULE_VERSION: u32 = 1;

/// Unique file identity + modification metadata used to validate cache hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileKey {
    pub volume_serial: u64,
    pub file_id: u128,
}

/// Snapshot of file attributes used to detect any modification since the last scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub key: FileKey,
    pub file_size: u64,
    pub modified_ns: u128,
    pub usn: i64,
}

/// Cached scan result for a specific [`FileIdentity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    pub file_size: u64,
    pub modified_ns: u128,
    pub usn: i64,
    pub rule_version: u32,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub sha256_hex: String,
}

/// Runtime cache performance statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
}

/// In-memory + persistent clean-file cache.
pub struct CleanFileCache {
    store_path: Option<PathBuf>,
    entries: HashMap<FileKey, CacheEntry>,
    hits: u64,
    misses: u64,
}

impl FileIdentity {
    /// Extracts the file identity, size, timestamp, and (when available) NTFS USN.
    pub fn from_path(path: &Path) -> io::Result<Self> {
        let meta = fs::metadata(path)?;
        let file_size = meta.len();
        let modified_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        #[cfg(windows)]
        {
            if let Ok((volume_serial, file_id, usn)) = win_query_identity(path) {
                return Ok(Self {
                    key: FileKey {
                        volume_serial,
                        file_id,
                    },
                    file_size,
                    modified_ns,
                    usn,
                });
            }
        }

        // Fallback key derived from canonical path FNV-1a hash when volume IDs are unavailable.
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let hash = fnv1a_128(canonical.to_string_lossy().as_bytes());
        Ok(Self {
            key: FileKey {
                volume_serial: 0,
                file_id: hash,
            },
            file_size,
            modified_ns,
            usn: 0,
        })
    }
}

impl CleanFileCache {
    /// Creates an empty in-memory cache with no backing file.
    pub fn in_memory() -> Self {
        Self {
            store_path: None,
            entries: HashMap::new(),
            hits: 0,
            misses: 0,
        }
    }

    /// Loads an existing cache from `store_path`, or initializes an empty one if absent.
    pub fn load_or_create(store_path: PathBuf) -> io::Result<Self> {
        let mut cache = Self {
            store_path: Some(store_path.clone()),
            entries: HashMap::new(),
            hits: 0,
            misses: 0,
        };
        if store_path.is_file() {
            cache.load_from_disk(&store_path)?;
        }
        Ok(cache)
    }

    /// Default per-user cache location (`%LOCALAPPDATA%\SyborfSentinel\clean_cache.tsv`).
    pub fn default_path() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("SyborfSentinel").join("clean_cache.tsv")
    }

    /// Looks up `id` in the cache. Returns `Some(&CacheEntry)` only if size, mtime,
    /// USN, and rule version all match the current state.
    pub fn lookup(&mut self, id: &FileIdentity) -> Option<&CacheEntry> {
        let valid = match self.entries.get(&id.key) {
            Some(e) => {
                e.file_size == id.file_size
                    && e.modified_ns == id.modified_ns
                    && e.usn == id.usn
                    && e.rule_version == CURRENT_RULE_VERSION
                    && e.verdict == Verdict::Clean
            }
            None => false,
        };

        if valid {
            self.hits += 1;
            self.entries.get(&id.key)
        } else {
            self.misses += 1;
            None
        }
    }

    /// Inserts or updates a cache entry for `id`.
    pub fn insert(
        &mut self,
        id: &FileIdentity,
        verdict: Verdict,
        risk_score: u8,
        sha256_hex: String,
    ) {
        self.entries.insert(
            id.key,
            CacheEntry {
                file_size: id.file_size,
                modified_ns: id.modified_ns,
                usn: id.usn,
                rule_version: CURRENT_RULE_VERSION,
                verdict,
                risk_score,
                sha256_hex,
            },
        );
    }

    /// Clears all entries and removes the backing file if configured.
    pub fn clear(&mut self) -> io::Result<()> {
        self.entries.clear();
        self.hits = 0;
        self.misses = 0;
        if let Some(path) = &self.store_path {
            if path.is_file() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// Returns current cache statistics.
    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            hits: self.hits,
            misses: self.misses,
        }
    }

    /// Persists the cache atomically to disk if `store_path` is set.
    pub fn save(&self) -> io::Result<()> {
        let Some(path) = &self.store_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tsv.tmp");
        {
            let mut f = File::create(&tmp)?;
            writeln!(f, "#syborf-sentinel-cache-v1")?;
            for (k, v) in &self.entries {
                writeln!(
                    f,
                    "{:016x}\t{:032x}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    k.volume_serial,
                    k.file_id,
                    v.file_size,
                    v.modified_ns,
                    v.usn,
                    v.rule_version,
                    v.verdict as u8,
                    v.risk_score,
                    v.sha256_hex
                )?;
            }
            f.flush()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    fn load_from_disk(&mut self, path: &Path) -> io::Result<()> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        for line in reader.lines() {
            let line = line?;
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 9 {
                continue;
            }
            let Ok(volume_serial) = u64::from_str_radix(parts[0], 16) else {
                continue;
            };
            let Ok(file_id) = u128::from_str_radix(parts[1], 16) else {
                continue;
            };
            let Ok(file_size) = parts[2].parse::<u64>() else {
                continue;
            };
            let Ok(modified_ns) = parts[3].parse::<u128>() else {
                continue;
            };
            let Ok(usn) = parts[4].parse::<i64>() else {
                continue;
            };
            let Ok(rule_version) = parts[5].parse::<u32>() else {
                continue;
            };
            let Ok(verdict_byte) = parts[6].parse::<u8>() else {
                continue;
            };
            let verdict = match verdict_byte {
                0 => Verdict::Clean,
                1 => Verdict::Suspicious,
                2 => Verdict::Malicious,
                3 => Verdict::Unparseable,
                _ => continue,
            };
            let Ok(risk_score) = parts[7].parse::<u8>() else {
                continue;
            };
            let sha256_hex = parts[8].to_owned();
            if sha256_hex.len() != 64 {
                continue;
            }
            self.entries.insert(
                FileKey {
                    volume_serial,
                    file_id,
                },
                CacheEntry {
                    file_size,
                    modified_ns,
                    usn,
                    rule_version,
                    verdict,
                    risk_score,
                    sha256_hex,
                },
            );
        }
        Ok(())
    }
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for &b in bytes {
        hash ^= u128::from(b);
        hash = hash.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    hash
}

#[cfg(windows)]
fn win_query_identity(path: &Path) -> io::Result<(u64, u128, i64)> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    const FILE_ID_INFO_CLASS: u32 = 18;
    const FSCTL_READ_FILE_USN_DATA: u32 = 0x0009_00eb;
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut core::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        fn GetFileInformationByHandleEx(
            h_file: *mut core::ffi::c_void,
            file_information_class: u32,
            lp_file_information: *mut core::ffi::c_void,
            dw_buffer_size: u32,
        ) -> i32;
        fn DeviceIoControl(
            h_device: *mut core::ffi::c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *mut core::ffi::c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut core::ffi::c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    const INVALID_HANDLE: *mut core::ffi::c_void = -1isize as *mut core::ffi::c_void;

    // Open with minimal metadata-read access (FILE_READ_ATTRIBUTES = 0x80).
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let raw_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0x0080, // FILE_READ_ATTRIBUTES
            FILE_SHARE_ALL,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        )
    };
    let handle = if raw_handle == INVALID_HANDLE {
        let f = File::open(path)?;
        let h = f.as_raw_handle() as *mut core::ffi::c_void;
        let res = query_handle_info(h);
        drop(f);
        return res;
    } else {
        raw_handle
    };

    let res = query_handle_info(handle);
    unsafe {
        CloseHandle(handle);
    }
    return res;

    fn query_handle_info(handle: *mut core::ffi::c_void) -> io::Result<(u64, u128, i64)> {
        let mut info = FileIdInfo {
            volume_serial_number: 0,
            file_id: [0u8; 16],
        };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_ID_INFO_CLASS,
                (&mut info as *mut FileIdInfo).cast(),
                core::mem::size_of::<FileIdInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let file_id = u128::from_le_bytes(info.file_id);

        // Best-effort USN query (requires NTFS + read data/attr permissions; 0 if unavailable).
        let mut usn_buf = [0u8; 512];
        let mut bytes_ret: u32 = 0;
        let usn_ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_READ_FILE_USN_DATA,
                core::ptr::null_mut(),
                0,
                usn_buf.as_mut_ptr().cast(),
                usn_buf.len() as u32,
                &mut bytes_ret,
                core::ptr::null_mut(),
            )
        };
        let usn = if usn_ok != 0 && (bytes_ret as usize) >= 32 {
            // USN_RECORD_V2 stores Usn (i64) at byte offset 24..32.
            i64::from_le_bytes([
                usn_buf[24],
                usn_buf[25],
                usn_buf[26],
                usn_buf[27],
                usn_buf[28],
                usn_buf[29],
                usn_buf[30],
                usn_buf[31],
            ])
        } else {
            0
        };

        Ok((info.volume_serial_number, file_id, usn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_hit_and_invalidation_on_modification() {
        let mut cache = CleanFileCache::in_memory();
        let id = FileIdentity {
            key: FileKey {
                volume_serial: 0x1122_3344,
                file_id: 99,
            },
            file_size: 1024,
            modified_ns: 5000,
            usn: 12345,
        };

        assert!(cache.lookup(&id).is_none());
        cache.insert(&id, Verdict::Clean, 0, "a".repeat(64));
        assert!(cache.lookup(&id).is_some());

        // Modifying size or USN must invalidate the cached entry.
        let modified_usn = FileIdentity { usn: 12346, ..id };
        assert!(cache.lookup(&modified_usn).is_none());

        let modified_size = FileIdentity {
            file_size: 2048,
            ..id
        };
        assert!(cache.lookup(&modified_size).is_none());
    }

    #[test]
    fn cache_does_not_skip_suspicious_or_malicious_verdicts() {
        let mut cache = CleanFileCache::in_memory();
        let id = FileIdentity {
            key: FileKey {
                volume_serial: 1,
                file_id: 2,
            },
            file_size: 100,
            modified_ns: 200,
            usn: 1,
        };
        cache.insert(&id, Verdict::Suspicious, 50, "b".repeat(64));
        assert!(cache.lookup(&id).is_none());
    }

    #[test]
    fn disk_persistence_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "sentinel_cache_test_{}.tsv",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        let id = FileIdentity {
            key: FileKey {
                volume_serial: 0xABCD,
                file_id: 0x1234_5678,
            },
            file_size: 4096,
            modified_ns: 999_999,
            usn: 77,
        };

        {
            let mut cache = CleanFileCache::load_or_create(tmp.clone()).unwrap();
            cache.insert(&id, Verdict::Clean, 0, "c".repeat(64));
            cache.save().unwrap();
        }

        {
            let mut reloaded = CleanFileCache::load_or_create(tmp.clone()).unwrap();
            let hit = reloaded.lookup(&id);
            assert!(hit.is_some());
            assert_eq!(hit.unwrap().sha256_hex, "c".repeat(64));
            reloaded.clear().unwrap();
        }
        assert!(!tmp.exists());
    }
}
