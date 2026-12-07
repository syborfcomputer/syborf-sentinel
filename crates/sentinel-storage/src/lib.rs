//! Storage Engine for Syborf Sentinel™.
//!
//! Implements the Repository pattern backed by SQLite (`winsqlite3.dll` on Windows,
//! `libsqlite3` on Unix) with a safe file-backed fallback when a system SQLite
//! shared library is absent. All queries use parameterized prepared statements.

use sentinel_events::{EventType, SecurityEvent};
use sentinel_rules::DetectionResult;
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::raw::{c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Persisted security event row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEvent {
    pub id: i64,
    pub event: SecurityEvent,
}

/// Persisted detection row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDetection {
    pub id: i64,
    pub timestamp: u64,
    pub rule_id: String,
    pub severity: String,
    pub score: u8,
    pub classification: String,
    pub process_name: String,
    pub path: String,
    pub detail: String,
}

/// Persisted quarantine record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRecord {
    pub id: i64,
    pub timestamp: u64,
    pub original_path: String,
    pub vault_path: String,
    pub sha256_hex: String,
    pub mode: String,
    pub reason: String,
}

/// Repository abstraction over events, detections, policies, and quarantine history.
pub trait StorageRepository {
    fn save_event(&self, event: &SecurityEvent) -> io::Result<()>;
    fn save_detection(&self, event: &SecurityEvent, detection: &DetectionResult) -> io::Result<()>;
    fn query_events(&self, limit: usize) -> io::Result<Vec<StoredEvent>>;
    fn query_detections(&self, limit: usize) -> io::Result<Vec<StoredDetection>>;
    fn save_policy(&self, name: &str, json_body: &str, applied_at: u64) -> io::Result<()>;
    fn load_latest_policy(&self) -> io::Result<Option<String>>;
    fn save_quarantine_record(&self, record: &QuarantineRecord) -> io::Result<()>;
    fn query_quarantine(&self, limit: usize) -> io::Result<Vec<QuarantineRecord>>;
    fn backend_name(&self) -> &'static str;
}

/// Thread-safe SQLite repository with automatic fallback if `libsqlite3` is unavailable.
pub struct SqliteRepository {
    backend: Mutex<Backend>,
}

enum Backend {
    Sqlite(SqliteConn),
    Fallback(FallbackStore),
}

impl SqliteRepository {
    /// Default per-user database path (`%LOCALAPPDATA%\SyborfSentinel\sentinel.db`).
    pub fn default_path() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("SyborfSentinel").join("sentinel.db")
    }

    /// Opens or creates the database at `db_path`, initializing schema tables.
    pub fn open(db_path: PathBuf) -> io::Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }

        match SqliteConn::open(&db_path) {
            Ok(conn) => {
                conn.init_schema()?;
                Ok(Self {
                    backend: Mutex::new(Backend::Sqlite(conn)),
                })
            }
            Err(_) => {
                let fallback = FallbackStore::open(db_path.with_extension("jsonl"))?;
                Ok(Self {
                    backend: Mutex::new(Backend::Fallback(fallback)),
                })
            }
        }
    }
}

impl StorageRepository for SqliteRepository {
    fn save_event(&self, event: &SecurityEvent) -> io::Result<()> {
        let mut guard = self.backend.lock().expect("storage lock poisoned");
        match &mut *guard {
            Backend::Sqlite(c) => c.save_event(event),
            Backend::Fallback(f) => f.save_event(event),
        }
    }

    fn save_detection(&self, event: &SecurityEvent, detection: &DetectionResult) -> io::Result<()> {
        let mut guard = self.backend.lock().expect("storage lock poisoned");
        match &mut *guard {
            Backend::Sqlite(c) => c.save_detection(event, detection),
            Backend::Fallback(f) => f.save_detection(event, detection),
        }
    }

    fn query_events(&self, limit: usize) -> io::Result<Vec<StoredEvent>> {
        let guard = self.backend.lock().expect("storage lock poisoned");
        match &*guard {
            Backend::Sqlite(c) => c.query_events(limit),
            Backend::Fallback(f) => f.query_events(limit),
        }
    }

    fn query_detections(&self, limit: usize) -> io::Result<Vec<StoredDetection>> {
        let guard = self.backend.lock().expect("storage lock poisoned");
        match &*guard {
            Backend::Sqlite(c) => c.query_detections(limit),
            Backend::Fallback(f) => f.query_detections(limit),
        }
    }

    fn save_policy(&self, name: &str, json_body: &str, applied_at: u64) -> io::Result<()> {
        let mut guard = self.backend.lock().expect("storage lock poisoned");
        match &mut *guard {
            Backend::Sqlite(c) => c.save_policy(name, json_body, applied_at),
            Backend::Fallback(f) => f.save_policy(name, json_body, applied_at),
        }
    }

    fn load_latest_policy(&self) -> io::Result<Option<String>> {
        let guard = self.backend.lock().expect("storage lock poisoned");
        match &*guard {
            Backend::Sqlite(c) => c.load_latest_policy(),
            Backend::Fallback(f) => f.load_latest_policy(),
        }
    }

    fn save_quarantine_record(&self, record: &QuarantineRecord) -> io::Result<()> {
        let mut guard = self.backend.lock().expect("storage lock poisoned");
        match &mut *guard {
            Backend::Sqlite(c) => c.save_quarantine_record(record),
            Backend::Fallback(f) => f.save_quarantine_record(record),
        }
    }

    fn query_quarantine(&self, limit: usize) -> io::Result<Vec<QuarantineRecord>> {
        let guard = self.backend.lock().expect("storage lock poisoned");
        match &*guard {
            Backend::Sqlite(c) => c.query_quarantine(limit),
            Backend::Fallback(f) => f.query_quarantine(limit),
        }
    }

    fn backend_name(&self) -> &'static str {
        let guard = self.backend.lock().expect("storage lock poisoned");
        match &*guard {
            Backend::Sqlite(_) => "sqlite3",
            Backend::Fallback(_) => "jsonl-fallback",
        }
    }
}

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_TRANSIENT: isize = -1;

type FnOpen = unsafe extern "C" fn(*const c_char, *mut *mut c_void) -> c_int;
type FnClose = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnExec = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_void,
    *mut c_void,
    *mut *mut c_char,
) -> c_int;
type FnPrepare = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    c_int,
    *mut *mut c_void,
    *mut *const c_char,
) -> c_int;
type FnBindText = unsafe extern "C" fn(*mut c_void, c_int, *const c_char, c_int, isize) -> c_int;
type FnBindInt64 = unsafe extern "C" fn(*mut c_void, c_int, i64) -> c_int;
type FnStep = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnColText = unsafe extern "C" fn(*mut c_void, c_int) -> *const u8;
type FnColInt64 = unsafe extern "C" fn(*mut c_void, c_int) -> i64;
type FnFinalize = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnFree = unsafe extern "C" fn(*mut c_void);

struct SqliteApi {
    _lib: DynLib,
    open: FnOpen,
    close: FnClose,
    exec: FnExec,
    prepare_v2: FnPrepare,
    bind_text: FnBindText,
    bind_int64: FnBindInt64,
    step: FnStep,
    column_text: FnColText,
    column_int64: FnColInt64,
    finalize: FnFinalize,
    free: FnFree,
}

impl SqliteApi {
    fn load() -> io::Result<Self> {
        let lib = DynLib::open_sqlite()?;
        unsafe {
            Ok(Self {
                open: core::mem::transmute::<*const c_void, FnOpen>(lib.sym("sqlite3_open")?),
                close: core::mem::transmute::<*const c_void, FnClose>(lib.sym("sqlite3_close")?),
                exec: core::mem::transmute::<*const c_void, FnExec>(lib.sym("sqlite3_exec")?),
                prepare_v2: core::mem::transmute::<*const c_void, FnPrepare>(
                    lib.sym("sqlite3_prepare_v2")?,
                ),
                bind_text: core::mem::transmute::<*const c_void, FnBindText>(
                    lib.sym("sqlite3_bind_text")?,
                ),
                bind_int64: core::mem::transmute::<*const c_void, FnBindInt64>(
                    lib.sym("sqlite3_bind_int64")?,
                ),
                step: core::mem::transmute::<*const c_void, FnStep>(lib.sym("sqlite3_step")?),
                column_text: core::mem::transmute::<*const c_void, FnColText>(
                    lib.sym("sqlite3_column_text")?,
                ),
                column_int64: core::mem::transmute::<*const c_void, FnColInt64>(
                    lib.sym("sqlite3_column_int64")?,
                ),
                finalize: core::mem::transmute::<*const c_void, FnFinalize>(
                    lib.sym("sqlite3_finalize")?,
                ),
                free: core::mem::transmute::<*const c_void, FnFree>(lib.sym("sqlite3_free")?),
                _lib: lib,
            })
        }
    }
}

struct SqliteConn {
    api: SqliteApi,
    db: *mut c_void,
}

// SAFETY: Access to SqliteConn is serialized by SqliteRepository's Mutex.
unsafe impl Send for SqliteConn {}

impl Drop for SqliteConn {
    fn drop(&mut self) {
        if !self.db.is_null() {
            unsafe {
                (self.api.close)(self.db);
            }
            self.db = core::ptr::null_mut();
        }
    }
}

struct StmtGuard<'a> {
    api: &'a SqliteApi,
    stmt: *mut c_void,
}

impl Drop for StmtGuard<'_> {
    fn drop(&mut self) {
        if !self.stmt.is_null() {
            unsafe {
                (self.api.finalize)(self.stmt);
            }
        }
    }
}

impl SqliteConn {
    fn open(path: &Path) -> io::Result<Self> {
        let api = SqliteApi::load()?;
        let c_path = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid path NUL byte"))?;
        let mut db: *mut c_void = core::ptr::null_mut();
        let rc = unsafe { (api.open)(c_path.as_ptr(), &mut db) };
        if rc != SQLITE_OK || db.is_null() {
            if !db.is_null() {
                unsafe {
                    (api.close)(db);
                }
            }
            return Err(io::Error::other(format!("sqlite3_open failed: {rc}")));
        }
        Ok(Self { api, db })
    }

    fn exec_sql(&self, sql: &str) -> io::Result<()> {
        let c_sql = CString::new(sql)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SQL NUL byte"))?;
        let mut err_msg: *mut c_char = core::ptr::null_mut();
        let rc = unsafe {
            (self.api.exec)(
                self.db,
                c_sql.as_ptr(),
                core::ptr::null(),
                core::ptr::null_mut(),
                &mut err_msg,
            )
        };
        if rc != SQLITE_OK {
            let msg = if !err_msg.is_null() {
                let s = unsafe { CStr::from_ptr(err_msg) }
                    .to_string_lossy()
                    .into_owned();
                unsafe {
                    (self.api.free)(err_msg.cast());
                }
                s
            } else {
                format!("sqlite error {rc}")
            };
            return Err(io::Error::other(msg));
        }
        Ok(())
    }

    fn init_schema(&self) -> io::Result<()> {
        self.exec_sql(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp INTEGER NOT NULL,
                 event_type TEXT NOT NULL,
                 process_id INTEGER NOT NULL,
                 process_name TEXT NOT NULL,
                 path TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS detections (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp INTEGER NOT NULL,
                 rule_id TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 score INTEGER NOT NULL,
                 classification TEXT NOT NULL,
                 process_name TEXT NOT NULL,
                 path TEXT NOT NULL,
                 detail TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS policies (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL,
                 json_body TEXT NOT NULL,
                 applied_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS quarantine (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp INTEGER NOT NULL,
                 original_path TEXT NOT NULL,
                 vault_path TEXT NOT NULL,
                 sha256_hex TEXT NOT NULL,
                 mode TEXT NOT NULL,
                 reason TEXT NOT NULL
             );",
        )
    }

    fn prepare(&self, sql: &str) -> io::Result<StmtGuard<'_>> {
        let c_sql = CString::new(sql)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SQL"))?;
        let mut stmt: *mut c_void = core::ptr::null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.db,
                c_sql.as_ptr(),
                -1,
                &mut stmt,
                core::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(io::Error::other(format!("sqlite3_prepare_v2 failed: {rc}")));
        }
        Ok(StmtGuard {
            api: &self.api,
            stmt,
        })
    }

    fn bind_str(&self, stmt: *mut c_void, idx: c_int, val: &str) -> io::Result<()> {
        let c_val = CString::new(val.replace('\0', ""))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bind string error"))?;
        let rc = unsafe { (self.api.bind_text)(stmt, idx, c_val.as_ptr(), -1, SQLITE_TRANSIENT) };
        if rc != SQLITE_OK {
            return Err(io::Error::other(format!("sqlite3_bind_text failed: {rc}")));
        }
        Ok(())
    }

    fn bind_i64(&self, stmt: *mut c_void, idx: c_int, val: i64) -> io::Result<()> {
        let rc = unsafe { (self.api.bind_int64)(stmt, idx, val) };
        if rc != SQLITE_OK {
            return Err(io::Error::other(format!("sqlite3_bind_int64 failed: {rc}")));
        }
        Ok(())
    }

    fn col_str(&self, stmt: *mut c_void, col: c_int) -> String {
        let ptr = unsafe { (self.api.column_text)(stmt, col) };
        if ptr.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(ptr.cast()) }
                .to_string_lossy()
                .into_owned()
        }
    }

    fn save_event(&self, event: &SecurityEvent) -> io::Result<()> {
        let norm = event.normalized();
        let g = self.prepare(
            "INSERT INTO events (timestamp, event_type, process_id, process_name, path) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        self.bind_i64(g.stmt, 1, norm.timestamp as i64)?;
        self.bind_str(g.stmt, 2, norm.event_type.as_str())?;
        self.bind_i64(g.stmt, 3, i64::from(norm.process_id))?;
        self.bind_str(g.stmt, 4, &norm.process_name)?;
        self.bind_str(g.stmt, 5, &norm.path)?;
        let rc = unsafe { (self.api.step)(g.stmt) };
        if rc != SQLITE_DONE {
            return Err(io::Error::other(format!("insert event failed: {rc}")));
        }
        Ok(())
    }

    fn save_detection(&self, event: &SecurityEvent, det: &DetectionResult) -> io::Result<()> {
        let norm = event.normalized();
        let g = self.prepare(
            "INSERT INTO detections (timestamp, rule_id, severity, score, classification, process_name, path, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        self.bind_i64(g.stmt, 1, norm.timestamp as i64)?;
        self.bind_str(g.stmt, 2, &det.rule_id)?;
        self.bind_str(g.stmt, 3, det.severity.as_str())?;
        self.bind_i64(g.stmt, 4, i64::from(det.score))?;
        self.bind_str(g.stmt, 5, det.classification.as_str())?;
        self.bind_str(g.stmt, 6, &norm.process_name)?;
        self.bind_str(g.stmt, 7, &norm.path)?;
        self.bind_str(g.stmt, 8, &det.detail)?;
        let rc = unsafe { (self.api.step)(g.stmt) };
        if rc != SQLITE_DONE {
            return Err(io::Error::other(format!("insert detection failed: {rc}")));
        }
        Ok(())
    }

    fn query_events(&self, limit: usize) -> io::Result<Vec<StoredEvent>> {
        let g = self.prepare(
            "SELECT id, timestamp, event_type, process_id, process_name, path FROM events ORDER BY id DESC LIMIT ?1",
        )?;
        self.bind_i64(g.stmt, 1, limit.max(1) as i64)?;
        let mut out = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(g.stmt) };
            if rc == SQLITE_ROW {
                let id = unsafe { (self.api.column_int64)(g.stmt, 0) };
                let timestamp = unsafe { (self.api.column_int64)(g.stmt, 1) } as u64;
                let et_str = self.col_str(g.stmt, 2);
                let event_type = EventType::parse(&et_str).unwrap_or(EventType::ProcessCreate);
                let process_id = unsafe { (self.api.column_int64)(g.stmt, 3) } as u32;
                let process_name = self.col_str(g.stmt, 4);
                let path = self.col_str(g.stmt, 5);
                out.push(StoredEvent {
                    id,
                    event: SecurityEvent {
                        timestamp,
                        event_type,
                        process_id,
                        process_name,
                        path,
                    },
                });
            } else if rc == SQLITE_DONE {
                break;
            } else {
                return Err(io::Error::other(format!("query_events failed: {rc}")));
            }
        }
        Ok(out)
    }

    fn query_detections(&self, limit: usize) -> io::Result<Vec<StoredDetection>> {
        let g = self.prepare(
            "SELECT id, timestamp, rule_id, severity, score, classification, process_name, path, detail FROM detections ORDER BY id DESC LIMIT ?1",
        )?;
        self.bind_i64(g.stmt, 1, limit.max(1) as i64)?;
        let mut out = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(g.stmt) };
            if rc == SQLITE_ROW {
                out.push(StoredDetection {
                    id: unsafe { (self.api.column_int64)(g.stmt, 0) },
                    timestamp: unsafe { (self.api.column_int64)(g.stmt, 1) } as u64,
                    rule_id: self.col_str(g.stmt, 2),
                    severity: self.col_str(g.stmt, 3),
                    score: unsafe { (self.api.column_int64)(g.stmt, 4) } as u8,
                    classification: self.col_str(g.stmt, 5),
                    process_name: self.col_str(g.stmt, 6),
                    path: self.col_str(g.stmt, 7),
                    detail: self.col_str(g.stmt, 8),
                });
            } else if rc == SQLITE_DONE {
                break;
            } else {
                return Err(io::Error::other(format!("query_detections failed: {rc}")));
            }
        }
        Ok(out)
    }

    fn save_policy(&self, name: &str, json_body: &str, applied_at: u64) -> io::Result<()> {
        let g =
            self.prepare("INSERT INTO policies (name, json_body, applied_at) VALUES (?1, ?2, ?3)")?;
        self.bind_str(g.stmt, 1, name)?;
        self.bind_str(g.stmt, 2, json_body)?;
        self.bind_i64(g.stmt, 3, applied_at as i64)?;
        let rc = unsafe { (self.api.step)(g.stmt) };
        if rc != SQLITE_DONE {
            return Err(io::Error::other(format!("insert policy failed: {rc}")));
        }
        Ok(())
    }

    fn load_latest_policy(&self) -> io::Result<Option<String>> {
        let g = self.prepare("SELECT json_body FROM policies ORDER BY id DESC LIMIT 1")?;
        let rc = unsafe { (self.api.step)(g.stmt) };
        if rc == SQLITE_ROW {
            Ok(Some(self.col_str(g.stmt, 0)))
        } else if rc == SQLITE_DONE {
            Ok(None)
        } else {
            Err(io::Error::other(format!("load_latest_policy failed: {rc}")))
        }
    }

    fn save_quarantine_record(&self, r: &QuarantineRecord) -> io::Result<()> {
        let g = self.prepare(
            "INSERT INTO quarantine (timestamp, original_path, vault_path, sha256_hex, mode, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        self.bind_i64(g.stmt, 1, r.timestamp as i64)?;
        self.bind_str(g.stmt, 2, &r.original_path)?;
        self.bind_str(g.stmt, 3, &r.vault_path)?;
        self.bind_str(g.stmt, 4, &r.sha256_hex)?;
        self.bind_str(g.stmt, 5, &r.mode)?;
        self.bind_str(g.stmt, 6, &r.reason)?;
        let rc = unsafe { (self.api.step)(g.stmt) };
        if rc != SQLITE_DONE {
            return Err(io::Error::other(format!("insert quarantine failed: {rc}")));
        }
        Ok(())
    }

    fn query_quarantine(&self, limit: usize) -> io::Result<Vec<QuarantineRecord>> {
        let g = self.prepare(
            "SELECT id, timestamp, original_path, vault_path, sha256_hex, mode, reason FROM quarantine ORDER BY id DESC LIMIT ?1",
        )?;
        self.bind_i64(g.stmt, 1, limit.max(1) as i64)?;
        let mut out = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(g.stmt) };
            if rc == SQLITE_ROW {
                out.push(QuarantineRecord {
                    id: unsafe { (self.api.column_int64)(g.stmt, 0) },
                    timestamp: unsafe { (self.api.column_int64)(g.stmt, 1) } as u64,
                    original_path: self.col_str(g.stmt, 2),
                    vault_path: self.col_str(g.stmt, 3),
                    sha256_hex: self.col_str(g.stmt, 4),
                    mode: self.col_str(g.stmt, 5),
                    reason: self.col_str(g.stmt, 6),
                });
            } else if rc == SQLITE_DONE {
                break;
            } else {
                return Err(io::Error::other(format!("query_quarantine failed: {rc}")));
            }
        }
        Ok(out)
    }
}

struct DynLib {
    handle: *mut c_void,
}

unsafe impl Send for DynLib {}

impl Drop for DynLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            #[cfg(windows)]
            unsafe {
                FreeLibrary(self.handle);
            }
            #[cfg(not(windows))]
            unsafe {
                dlclose(self.handle);
            }
        }
    }
}

impl DynLib {
    #[cfg(windows)]
    fn open_sqlite() -> io::Result<Self> {
        let name: Vec<u16> = "winsqlite3.dll\0".encode_utf16().collect();
        let h = unsafe { LoadLibraryW(name.as_ptr()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle: h })
    }

    #[cfg(not(windows))]
    fn open_sqlite() -> io::Result<Self> {
        const RTLD_LAZY: c_int = 1;
        for candidate in ["libsqlite3.so.0", "libsqlite3.so", "libsqlite3.dylib"] {
            if let Ok(c) = CString::new(candidate) {
                let h = unsafe { dlopen(c.as_ptr(), RTLD_LAZY) };
                if !h.is_null() {
                    return Ok(Self { handle: h });
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "libsqlite3 shared library not found",
        ))
    }

    fn sym(&self, name: &str) -> io::Result<*const c_void> {
        let c = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid symbol"))?;
        #[cfg(windows)]
        let ptr = unsafe { GetProcAddress(self.handle, c.as_ptr()) };
        #[cfg(not(windows))]
        let ptr = unsafe { dlsym(self.handle, c.as_ptr()) };
        if ptr.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing sqlite3 symbol: {name}"),
            ));
        }
        Ok(ptr)
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *const c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
}

#[cfg(not(windows))]
extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *const c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

struct FallbackStore {
    path: PathBuf,
    events: Vec<StoredEvent>,
    detections: Vec<StoredDetection>,
    policies: Vec<String>,
    quarantine: Vec<QuarantineRecord>,
}

impl FallbackStore {
    fn open(path: PathBuf) -> io::Result<Self> {
        let mut store = Self {
            path: path.clone(),
            events: Vec::new(),
            detections: Vec::new(),
            policies: Vec::new(),
            quarantine: Vec::new(),
        };
        if path.is_file() {
            let f = File::open(&path)?;
            for line in BufReader::new(f).lines() {
                let line = line?;
                if let Some(rest) = line.strip_prefix("EVENT\t") {
                    if let Ok(ev) = SecurityEvent::from_json(rest) {
                        let id = (store.events.len() + 1) as i64;
                        store.events.push(StoredEvent { id, event: ev });
                    }
                } else if let Some(rest) = line.strip_prefix("POLICY\t") {
                    store.policies.push(rest.to_owned());
                }
            }
        }
        Ok(store)
    }

    fn append_line(&self, line: &str) -> io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")
    }

    fn save_event(&mut self, event: &SecurityEvent) -> io::Result<()> {
        let norm = event.normalized();
        let id = (self.events.len() + 1) as i64;
        self.append_line(&format!("EVENT\t{}", norm.to_json()))?;
        self.events.push(StoredEvent { id, event: norm });
        Ok(())
    }

    fn save_detection(&mut self, event: &SecurityEvent, det: &DetectionResult) -> io::Result<()> {
        let norm = event.normalized();
        let id = (self.detections.len() + 1) as i64;
        self.detections.push(StoredDetection {
            id,
            timestamp: norm.timestamp,
            rule_id: det.rule_id.clone(),
            severity: det.severity.as_str().into(),
            score: det.score,
            classification: det.classification.as_str().into(),
            process_name: norm.process_name,
            path: norm.path,
            detail: det.detail.clone(),
        });
        Ok(())
    }

    fn query_events(&self, limit: usize) -> io::Result<Vec<StoredEvent>> {
        Ok(self.events.iter().rev().take(limit).cloned().collect())
    }

    fn query_detections(&self, limit: usize) -> io::Result<Vec<StoredDetection>> {
        Ok(self.detections.iter().rev().take(limit).cloned().collect())
    }

    fn save_policy(&mut self, _name: &str, json_body: &str, _applied_at: u64) -> io::Result<()> {
        let single_line = json_body.replace(['\r', '\n'], " ");
        self.append_line(&format!("POLICY\t{single_line}"))?;
        self.policies.push(single_line);
        Ok(())
    }

    fn load_latest_policy(&self) -> io::Result<Option<String>> {
        Ok(self.policies.last().cloned())
    }

    fn save_quarantine_record(&mut self, r: &QuarantineRecord) -> io::Result<()> {
        let mut rec = r.clone();
        rec.id = (self.quarantine.len() + 1) as i64;
        self.quarantine.push(rec);
        Ok(())
    }

    fn query_quarantine(&self, limit: usize) -> io::Result<Vec<QuarantineRecord>> {
        Ok(self.quarantine.iter().rev().take(limit).cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_rules::{RuleLoader, RuleRegistry};

    #[test]
    fn sqlite_repository_saves_and_queries_records() {
        let tmp =
            std::env::temp_dir().join(format!("sentinel_storage_test_{}.db", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(tmp.with_extension("db-wal"));
        let _ = fs::remove_file(tmp.with_extension("db-shm"));

        let repo = SqliteRepository::open(tmp.clone()).unwrap();
        let ev = SecurityEvent::now(
            EventType::ScriptExecute,
            1337,
            "PowerShell.exe",
            "powershell.exe -EncodedCommand SQBFAFgA",
        );
        repo.save_event(&ev).unwrap();

        let reg = RuleLoader::load_default_rules();
        let hits = reg.evaluate_event(&ev);
        assert!(!hits.is_empty());
        let (_sev, _score) = RuleRegistry::summarize(&hits);
        repo.save_detection(&ev, &hits[0]).unwrap();

        repo.save_policy("default", "{\"powershell\":\"strict\"}", 100)
            .unwrap();
        repo.save_quarantine_record(&QuarantineRecord {
            id: 0,
            timestamp: 100,
            original_path: "C:\\Temp\\bad.exe".into(),
            vault_path: "C:\\Vault\\bad.quarantine".into(),
            sha256_hex: "a".repeat(64),
            mode: "Simulation".into(),
            reason: "RULE.ENCODED_POWERSHELL".into(),
        })
        .unwrap();

        let events = repo.query_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event.process_name, "powershell.exe");

        let detections = repo.query_detections(10).unwrap();
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].rule_id, "RULE.ENCODED_POWERSHELL");

        assert_eq!(
            repo.load_latest_policy().unwrap().as_deref(),
            Some("{\"powershell\":\"strict\"}")
        );
        assert_eq!(repo.query_quarantine(10).unwrap().len(), 1);

        drop(repo);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(tmp.with_extension("db-wal"));
        let _ = fs::remove_file(tmp.with_extension("db-shm"));
    }
}
