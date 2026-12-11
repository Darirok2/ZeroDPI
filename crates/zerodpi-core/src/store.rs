//! Native Windows SQLite (`winsqlite3.dll` 3.53+) persistent cache for strategies,
//! per-ISP fitness evaluations, and watch history — zero extra crates required.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs;
use std::path::Path;
use std::ptr::null_mut;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use zerodpi_engine::StrategyGenome;

use crate::probe::ScanReport;

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

#[inline]
fn sqlite_transient() -> *const c_void {
    (-1isize) as *const c_void
}

type FnSqliteLibversion = unsafe extern "C" fn() -> *const c_char;
type FnSqliteOpenV2 =
    unsafe extern "C" fn(*const c_char, *mut *mut c_void, c_int, *const c_char) -> c_int;
type FnSqliteCloseV2 = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnSqliteExec = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_void,
    *mut c_void,
    *mut *mut c_char,
) -> c_int;
type FnSqliteFree = unsafe extern "C" fn(*mut c_void);
type FnSqliteErrmsg = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type FnSqlitePrepareV2 = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    c_int,
    *mut *mut c_void,
    *mut *const c_char,
) -> c_int;
type FnSqliteBindText =
    unsafe extern "C" fn(*mut c_void, c_int, *const c_char, c_int, *const c_void) -> c_int;
type FnSqliteBindInt64 = unsafe extern "C" fn(*mut c_void, c_int, i64) -> c_int;
type FnSqliteBindDouble = unsafe extern "C" fn(*mut c_void, c_int, f64) -> c_int;
type FnSqliteStep = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnSqliteColumnText = unsafe extern "C" fn(*mut c_void, c_int) -> *const u8;
type FnSqliteColumnBytes = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnSqliteColumnInt64 = unsafe extern "C" fn(*mut c_void, c_int) -> i64;
type FnSqliteColumnDouble = unsafe extern "C" fn(*mut c_void, c_int) -> f64;
type FnSqliteFinalize = unsafe extern "C" fn(*mut c_void) -> c_int;

#[cfg(windows)]
struct WinSqliteApi {
    module: windows_sys::Win32::Foundation::HMODULE,
    libversion: FnSqliteLibversion,
    open_v2: FnSqliteOpenV2,
    close_v2: FnSqliteCloseV2,
    exec: FnSqliteExec,
    free: FnSqliteFree,
    errmsg: FnSqliteErrmsg,
    prepare_v2: FnSqlitePrepareV2,
    bind_text: FnSqliteBindText,
    bind_int64: FnSqliteBindInt64,
    bind_double: FnSqliteBindDouble,
    step: FnSqliteStep,
    column_text: FnSqliteColumnText,
    column_bytes: FnSqliteColumnBytes,
    column_int64: FnSqliteColumnInt64,
    column_double: FnSqliteColumnDouble,
    finalize: FnSqliteFinalize,
}

#[cfg(windows)]
unsafe impl Send for WinSqliteApi {}
#[cfg(windows)]
unsafe impl Sync for WinSqliteApi {}

#[cfg(windows)]
impl WinSqliteApi {
    fn load() -> Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        };

        let sys_root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let sqlite_path = sys_root.join("System32").join("winsqlite3.dll");
        let wide: Vec<u16> = sqlite_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let module =
            unsafe { LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            let err = std::io::Error::last_os_error();
            bail!(
                "LoadLibraryExW({}, SYSTEM32) failed: {err}",
                sqlite_path.display()
            );
        }

        unsafe fn sym<T>(
            module: windows_sys::Win32::Foundation::HMODULE,
            name: &[u8],
        ) -> Result<T> {
            let p = unsafe { GetProcAddress(module, name.as_ptr()) }.with_context(|| {
                format!(
                    "missing winsqlite3 symbol {:?}",
                    CStr::from_bytes_with_nul(name)
                )
            })?;
            Ok(unsafe { std::mem::transmute_copy(&p) })
        }

        unsafe {
            Ok(Self {
                module,
                libversion: sym(module, b"sqlite3_libversion\0")?,
                open_v2: sym(module, b"sqlite3_open_v2\0")?,
                close_v2: sym(module, b"sqlite3_close_v2\0")?,
                exec: sym(module, b"sqlite3_exec\0")?,
                free: sym(module, b"sqlite3_free\0")?,
                errmsg: sym(module, b"sqlite3_errmsg\0")?,
                prepare_v2: sym(module, b"sqlite3_prepare_v2\0")?,
                bind_text: sym(module, b"sqlite3_bind_text\0")?,
                bind_int64: sym(module, b"sqlite3_bind_int64\0")?,
                bind_double: sym(module, b"sqlite3_bind_double\0")?,
                step: sym(module, b"sqlite3_step\0")?,
                column_text: sym(module, b"sqlite3_column_text\0")?,
                column_bytes: sym(module, b"sqlite3_column_bytes\0")?,
                column_int64: sym(module, b"sqlite3_column_int64\0")?,
                column_double: sym(module, b"sqlite3_column_double\0")?,
                finalize: sym(module, b"sqlite3_finalize\0")?,
            })
        }
    }
}

#[cfg(windows)]
impl Drop for WinSqliteApi {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::FreeLibrary;
        if !self.module.is_null() {
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

struct StmtGuard<'a> {
    api: &'a WinSqliteApi,
    stmt: *mut c_void,
}

impl<'a> Drop for StmtGuard<'a> {
    fn drop(&mut self) {
        if !self.stmt.is_null() {
            unsafe {
                let _ = (self.api.finalize)(self.stmt);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedEvaluation {
    pub genome_hash: String,
    pub isp_key: String,
    pub fitness: f64,
    pub success_ratio: f64,
    pub evaluated_at_unix: i64,
    pub report: ScanReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedStrategy {
    pub genome: StrategyGenome,
    pub genome_hash: String,
    pub isp_key: String,
    pub fitness: f64,
    pub success_ratio: f64,
    pub complexity: usize,
    pub evaluated_at_unix: i64,
    pub report: ScanReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchSample {
    pub id: i64,
    pub ts_utc: String,
    pub strategy_name: String,
    pub genome_hash: Option<String>,
    pub isp_key: String,
    pub fitness: f64,
    pub success_ratio: f64,
    pub needs_tunnel_count: usize,
}

pub struct CacheStore {
    api: WinSqliteApi,
    db: *mut c_void,
}

unsafe impl Send for CacheStore {}

impl CacheStore {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create db dir {}", parent.display()))?;
        }

        let api = WinSqliteApi::load()?;
        let path_str = db_path.to_string_lossy().into_owned();
        let c_path = CString::new(path_str).context("db path contains NUL byte")?;
        let mut db: *mut c_void = null_mut();

        let rc = unsafe {
            (api.open_v2)(
                c_path.as_ptr(),
                &mut db,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                null_mut(),
            )
        };
        if rc != SQLITE_OK || db.is_null() {
            bail!(
                "sqlite3_open_v2({}) failed with code {rc}",
                db_path.display()
            );
        }

        let store = Self { api, db };
        store.exec_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=3000;
             CREATE TABLE IF NOT EXISTS strategies (
                 genome_hash TEXT PRIMARY KEY,
                 id TEXT NOT NULL,
                 name TEXT NOT NULL,
                 complexity INTEGER NOT NULL,
                 genome_json TEXT NOT NULL,
                 created_at_unix INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS evaluations (
                 genome_hash TEXT NOT NULL,
                 isp_key TEXT NOT NULL,
                 fitness REAL NOT NULL,
                 success_ratio REAL NOT NULL,
                 evaluated_at_unix INTEGER NOT NULL,
                 report_json TEXT NOT NULL,
                 PRIMARY KEY (genome_hash, isp_key)
             );
             CREATE INDEX IF NOT EXISTS idx_eval_isp_fitness
                 ON evaluations (isp_key, fitness DESC);
             CREATE TABLE IF NOT EXISTS watch_history (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts_utc TEXT NOT NULL,
                 strategy_name TEXT NOT NULL,
                 genome_hash TEXT,
                 isp_key TEXT NOT NULL,
                 fitness REAL NOT NULL,
                 success_ratio REAL NOT NULL,
                 needs_tunnel_count INTEGER NOT NULL
             );",
        )?;
        Ok(store)
    }

    pub fn sqlite_version(&self) -> String {
        unsafe {
            let ptr = (self.api.libversion)();
            if ptr.is_null() {
                "unknown".to_string()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }

    pub fn get_cached_eval(
        &self,
        genome_hash: &str,
        isp_key: &str,
        max_age_hours: i64,
    ) -> Result<Option<CachedEvaluation>> {
        let min_ts = if max_age_hours > 0 {
            Utc::now().timestamp() - max_age_hours * 3600
        } else {
            0
        };

        let guard = self.prepare(
            "SELECT fitness, success_ratio, evaluated_at_unix, report_json
             FROM evaluations
             WHERE genome_hash = ?1 AND isp_key = ?2 AND evaluated_at_unix >= ?3
             LIMIT 1",
        )?;
        self.bind_text(&guard, 1, genome_hash)?;
        self.bind_text(&guard, 2, isp_key)?;
        self.bind_i64(&guard, 3, min_ts)?;

        let rc = unsafe { (self.api.step)(guard.stmt) };
        if rc == SQLITE_DONE {
            return Ok(None);
        }
        if rc != SQLITE_ROW {
            bail!("sqlite3_step(get_cached_eval) failed: {}", self.last_err());
        }

        let fitness = unsafe { (self.api.column_double)(guard.stmt, 0) };
        let success_ratio = unsafe { (self.api.column_double)(guard.stmt, 1) };
        let evaluated_at_unix = unsafe { (self.api.column_int64)(guard.stmt, 2) };
        let report_json = self.col_text(&guard, 3)?;
        let report: ScanReport = serde_json::from_str(&report_json)
            .context("failed to deserialize cached ScanReport")?;

        Ok(Some(CachedEvaluation {
            genome_hash: genome_hash.to_string(),
            isp_key: isp_key.to_string(),
            fitness,
            success_ratio,
            evaluated_at_unix,
            report,
        }))
    }

    /// Inserts or updates a strategy definition in SQLite (without touching evaluations).
    pub fn upsert_strategy(&self, genome: &StrategyGenome) -> Result<()> {
        let hash = genome.canonical_hash();
        let now = Utc::now().timestamp();
        let genome_json = serde_json::to_string(genome)?;

        let s_guard = self.prepare(
            "INSERT INTO strategies (genome_hash, id, name, complexity, genome_json, created_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(genome_hash) DO UPDATE SET
                 id = excluded.id,
                 name = excluded.name,
                 complexity = excluded.complexity,
                 genome_json = excluded.genome_json",
        )?;
        self.bind_text(&s_guard, 1, &hash)?;
        self.bind_text(&s_guard, 2, &genome.id)?;
        self.bind_text(&s_guard, 3, &genome.name)?;
        self.bind_i64(&s_guard, 4, genome.complexity_score() as i64)?;
        self.bind_text(&s_guard, 5, &genome_json)?;
        self.bind_i64(&s_guard, 6, now)?;
        self.step_done(&s_guard, "save_strategy")
    }

    pub fn save_evaluation(
        &self,
        genome: &StrategyGenome,
        isp_key: &str,
        report: &ScanReport,
    ) -> Result<()> {
        self.upsert_strategy(genome)?;
        let hash = genome.canonical_hash();
        let now = Utc::now().timestamp();
        let report_json = serde_json::to_string(report)?;

        let e_guard = self.prepare(
            "INSERT INTO evaluations (genome_hash, isp_key, fitness, success_ratio, evaluated_at_unix, report_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(genome_hash, isp_key) DO UPDATE SET
                 fitness = excluded.fitness,
                 success_ratio = excluded.success_ratio,
                 evaluated_at_unix = excluded.evaluated_at_unix,
                 report_json = excluded.report_json",
        )?;
        self.bind_text(&e_guard, 1, &hash)?;
        self.bind_text(&e_guard, 2, isp_key)?;
        self.bind_f64(&e_guard, 3, report.fitness)?;
        self.bind_f64(&e_guard, 4, report.raw_success_ratio)?;
        self.bind_i64(&e_guard, 5, now)?;
        self.bind_text(&e_guard, 6, &report_json)?;
        self.step_done(&e_guard, "save_evaluation")?;

        Ok(())
    }

    pub fn latest_real_isp_key(&self) -> Result<Option<String>> {
        let guard = self.prepare(
            "SELECT isp_key
             FROM evaluations
             WHERE isp_key != 'dryrun-sim'
             ORDER BY evaluated_at_unix DESC
             LIMIT 1",
        )?;
        let rc = unsafe { (self.api.step)(guard.stmt) };
        if rc == SQLITE_DONE {
            return Ok(None);
        }
        if rc != SQLITE_ROW {
            bail!(
                "sqlite3_step(latest_real_isp_key) failed: {}",
                self.last_err()
            );
        }
        Ok(Some(self.col_text(&guard, 0)?))
    }

    pub fn top_strategies(&self, isp_key: &str, limit: usize) -> Result<Vec<RankedStrategy>> {
        let guard = self.prepare(
            "SELECT s.genome_json, s.genome_hash, s.complexity, e.fitness, e.success_ratio, e.evaluated_at_unix, e.report_json
             FROM evaluations e
             JOIN strategies s ON s.genome_hash = e.genome_hash
             WHERE e.isp_key = ?1
             ORDER BY e.fitness DESC, s.complexity ASC
             LIMIT ?2",
        )?;
        self.bind_text(&guard, 1, isp_key)?;
        self.bind_i64(&guard, 2, limit as i64)?;

        let mut out = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(guard.stmt) };
            if rc == SQLITE_DONE {
                break;
            }
            if rc != SQLITE_ROW {
                bail!("sqlite3_step(top_strategies) failed: {}", self.last_err());
            }
            let genome_json = self.col_text(&guard, 0)?;
            let genome_hash = self.col_text(&guard, 1)?;
            let complexity = unsafe { (self.api.column_int64)(guard.stmt, 2) } as usize;
            let fitness = unsafe { (self.api.column_double)(guard.stmt, 3) };
            let success_ratio = unsafe { (self.api.column_double)(guard.stmt, 4) };
            let evaluated_at_unix = unsafe { (self.api.column_int64)(guard.stmt, 5) };
            let report_json = self.col_text(&guard, 6)?;

            let genome: StrategyGenome = serde_json::from_str(&genome_json)?;
            let report: ScanReport = serde_json::from_str(&report_json)?;
            out.push(RankedStrategy {
                genome,
                genome_hash,
                isp_key: isp_key.to_string(),
                fitness,
                success_ratio,
                complexity,
                evaluated_at_unix,
                report,
            });
        }
        Ok(out)
    }

    pub fn get_strategy(&self, id_or_hash_prefix: &str) -> Result<Option<StrategyGenome>> {
        let like_pattern = format!("{id_or_hash_prefix}%");
        let guard = self.prepare(
            "SELECT genome_json
             FROM strategies
             WHERE id = ?1 OR genome_hash = ?1 OR genome_hash LIKE ?2
             LIMIT 1",
        )?;
        self.bind_text(&guard, 1, id_or_hash_prefix)?;
        self.bind_text(&guard, 2, &like_pattern)?;

        let rc = unsafe { (self.api.step)(guard.stmt) };
        if rc == SQLITE_DONE {
            return Ok(None);
        }
        if rc != SQLITE_ROW {
            bail!("sqlite3_step(get_strategy) failed: {}", self.last_err());
        }
        let json = self.col_text(&guard, 0)?;
        let g: StrategyGenome = serde_json::from_str(&json)?;
        Ok(Some(g))
    }

    pub fn record_watch_sample(
        &self,
        strategy_name: &str,
        genome_hash: Option<&str>,
        isp_key: &str,
        report: &ScanReport,
    ) -> Result<()> {
        let guard = self.prepare(
            "INSERT INTO watch_history (ts_utc, strategy_name, genome_hash, isp_key, fitness, success_ratio, needs_tunnel_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        self.bind_text(&guard, 1, &report.timestamp)?;
        self.bind_text(&guard, 2, strategy_name)?;
        self.bind_text(&guard, 3, genome_hash.unwrap_or(""))?;
        self.bind_text(&guard, 4, isp_key)?;
        self.bind_f64(&guard, 5, report.fitness)?;
        self.bind_f64(&guard, 6, report.raw_success_ratio)?;
        self.bind_i64(&guard, 7, report.needs_tunnel.len() as i64)?;
        self.step_done(&guard, "record_watch_sample")
    }

    pub fn recent_watch_history(&self, limit: usize) -> Result<Vec<WatchSample>> {
        let guard = self.prepare(
            "SELECT id, ts_utc, strategy_name, genome_hash, isp_key, fitness, success_ratio, needs_tunnel_count
             FROM watch_history
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        self.bind_i64(&guard, 1, limit as i64)?;

        let mut out = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(guard.stmt) };
            if rc == SQLITE_DONE {
                break;
            }
            if rc != SQLITE_ROW {
                bail!(
                    "sqlite3_step(recent_watch_history) failed: {}",
                    self.last_err()
                );
            }
            let id = unsafe { (self.api.column_int64)(guard.stmt, 0) };
            let ts_utc = self.col_text(&guard, 1)?;
            let strategy_name = self.col_text(&guard, 2)?;
            let raw_hash = self.col_text(&guard, 3)?;
            let genome_hash = if raw_hash.is_empty() {
                None
            } else {
                Some(raw_hash)
            };
            let isp_key = self.col_text(&guard, 4)?;
            let fitness = unsafe { (self.api.column_double)(guard.stmt, 5) };
            let success_ratio = unsafe { (self.api.column_double)(guard.stmt, 6) };
            let needs_tunnel_count = unsafe { (self.api.column_int64)(guard.stmt, 7) } as usize;

            out.push(WatchSample {
                id,
                ts_utc,
                strategy_name,
                genome_hash,
                isp_key,
                fitness,
                success_ratio,
                needs_tunnel_count,
            });
        }
        out.reverse();
        Ok(out)
    }

    fn exec_batch(&self, sql: &str) -> Result<()> {
        let c_sql = CString::new(sql).context("SQL contains NUL byte")?;
        let mut errmsg: *mut c_char = null_mut();
        let rc = unsafe {
            (self.api.exec)(self.db, c_sql.as_ptr(), null_mut(), null_mut(), &mut errmsg)
        };
        if rc != SQLITE_OK {
            let msg = if errmsg.is_null() {
                self.last_err()
            } else {
                let s = unsafe { CStr::from_ptr(errmsg) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { (self.api.free)(errmsg as *mut c_void) };
                s
            };
            bail!("sqlite3_exec failed ({rc}): {msg}");
        }
        Ok(())
    }

    fn prepare(&self, sql: &str) -> Result<StmtGuard<'_>> {
        let mut stmt: *mut c_void = null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.db,
                sql.as_ptr() as *const c_char,
                sql.len() as c_int,
                &mut stmt,
                null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            bail!("sqlite3_prepare_v2 failed ({rc}): {}", self.last_err());
        }
        Ok(StmtGuard {
            api: &self.api,
            stmt,
        })
    }

    fn bind_text(&self, guard: &StmtGuard<'_>, idx: c_int, val: &str) -> Result<()> {
        let rc = unsafe {
            (self.api.bind_text)(
                guard.stmt,
                idx,
                val.as_ptr() as *const c_char,
                val.len() as c_int,
                sqlite_transient(),
            )
        };
        if rc != SQLITE_OK {
            bail!("sqlite3_bind_text({idx}) failed ({rc})");
        }
        Ok(())
    }

    fn bind_i64(&self, guard: &StmtGuard<'_>, idx: c_int, val: i64) -> Result<()> {
        let rc = unsafe { (self.api.bind_int64)(guard.stmt, idx, val) };
        if rc != SQLITE_OK {
            bail!("sqlite3_bind_int64({idx}) failed ({rc})");
        }
        Ok(())
    }

    fn bind_f64(&self, guard: &StmtGuard<'_>, idx: c_int, val: f64) -> Result<()> {
        let rc = unsafe { (self.api.bind_double)(guard.stmt, idx, val) };
        if rc != SQLITE_OK {
            bail!("sqlite3_bind_double({idx}) failed ({rc})");
        }
        Ok(())
    }

    fn step_done(&self, guard: &StmtGuard<'_>, op: &str) -> Result<()> {
        let rc = unsafe { (self.api.step)(guard.stmt) };
        if rc != SQLITE_DONE {
            bail!("sqlite3_step({op}) failed ({rc}): {}", self.last_err());
        }
        Ok(())
    }

    fn col_text(&self, guard: &StmtGuard<'_>, col: c_int) -> Result<String> {
        unsafe {
            let ptr = (self.api.column_text)(guard.stmt, col);
            let len = (self.api.column_bytes)(guard.stmt, col) as usize;
            if ptr.is_null() || len == 0 {
                return Ok(String::new());
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            Ok(String::from_utf8_lossy(slice).into_owned())
        }
    }

    fn last_err(&self) -> String {
        unsafe {
            let ptr = (self.api.errmsg)(self.db);
            if ptr.is_null() {
                "unknown sqlite error".to_string()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }
}

impl Drop for CacheStore {
    fn drop(&mut self) {
        if !self.db.is_null() {
            unsafe {
                let _ = (self.api.close_v2)(self.db);
            }
        }
    }
}
