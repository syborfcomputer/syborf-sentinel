//! Core orchestration tying together clean-file caching and sandboxed scanning.

use crate::broker::{SandboxProfile, WorkerBroker};
use crate::cache::{CacheStats, CleanFileCache, FileIdentity};
use sentinel_ipc::{ScanRequest, ScanResponse, MAX_SCAN_PAYLOAD_BYTES};
use sentinel_worker::scanner;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Outcome of inspecting a single file through [`CoreEngine`].
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    pub response: ScanResponse,
    pub cache_hit: bool,
    pub isolated_worker: bool,
    pub sandbox_profile: Option<SandboxProfile>,
}

/// Coordinates clean-file cache lookups, bounded file reads, and isolated worker scans.
pub struct CoreEngine {
    cache: CleanFileCache,
    broker: Option<WorkerBroker>,
    next_request_id: u64,
}

impl CoreEngine {
    /// Initializes a [`CoreEngine`] with the provided cache and optional isolated worker.
    pub fn new(cache: CleanFileCache, broker: Option<WorkerBroker>) -> Self {
        Self {
            cache,
            broker,
            next_request_id: 1,
        }
    }

    /// Scans `path`, using the clean-file cache unless `use_cache` is `false`.
    pub fn scan_file(&mut self, path: &Path, use_cache: bool) -> io::Result<ScanOutcome> {
        let req_id = self.next_request_id;
        self.next_request_id += 1;

        let identity = FileIdentity::from_path(path)?;
        if use_cache {
            if let Some(hit) = self.cache.lookup(&identity) {
                return Ok(ScanOutcome {
                    response: ScanResponse {
                        request_id: req_id,
                        verdict: hit.verdict,
                        risk_score: hit.risk_score,
                        sha256_hex: hit.sha256_hex.clone(),
                        entropy: 0.0,
                        is_pe: false,
                        findings: Vec::new(),
                    },
                    cache_hit: true,
                    isolated_worker: false,
                    sandbox_profile: None,
                });
            }
        }

        if identity.file_size as usize > MAX_SCAN_PAYLOAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("file exceeds {MAX_SCAN_PAYLOAD_BYTES} byte scan limit"),
            ));
        }

        let mut f = File::open(path)?;
        let mut data = Vec::with_capacity(identity.file_size as usize);
        f.read_to_end(&mut data)?;

        let display = path.display().to_string();
        let (response, isolated_worker, sandbox_profile) = if let Some(broker) = &mut self.broker {
            let req = ScanRequest {
                request_id: req_id,
                path: display,
                data,
            };
            let resp = broker.scan(&req)?;
            (resp, true, broker.sandbox_profile())
        } else {
            (scanner::analyze_bytes(req_id, &display, &data), false, None)
        };

        if use_cache {
            self.cache.insert(
                &identity,
                response.verdict,
                response.risk_score,
                response.sha256_hex.clone(),
            );
        }

        Ok(ScanOutcome {
            response,
            cache_hit: false,
            isolated_worker,
            sandbox_profile,
        })
    }

    /// Persists the clean-file cache to disk.
    pub fn flush_cache(&self) -> io::Result<()> {
        self.cache.save()
    }

    /// Returns current cache statistics.
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    /// Returns true if an isolated `sentinel-worker` binary is configured.
    pub fn has_isolated_worker(&self) -> bool {
        self.broker.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_ipc::Verdict;
    use std::io::Write;

    #[test]
    fn second_scan_hits_clean_cache() {
        let tmp = std::env::temp_dir().join(format!(
            "sentinel_engine_test_{}.txt",
            std::process::id()
        ));
        {
            let mut f = File::create(&tmp).unwrap();
            f.write_all(b"harmless developer build artifact").unwrap();
        }

        let mut engine = CoreEngine::new(CleanFileCache::in_memory(), None);

        let first = engine.scan_file(&tmp, true).unwrap();
        assert!(!first.cache_hit);
        assert_eq!(first.response.verdict, Verdict::Clean);

        let second = engine.scan_file(&tmp, true).unwrap();
        assert!(second.cache_hit);
        assert_eq!(second.response.verdict, Verdict::Clean);
        assert_eq!(engine.cache_stats().hits, 1);
        assert_eq!(engine.cache_stats().misses, 1);

        let _ = std::fs::remove_file(&tmp);
    }
}
