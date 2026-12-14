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

use crate::bandit::{BanditArmStats, TimeOfDayBucket, compute_bandit_reward, update_arm_posterior};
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

#[cfg(not(windows))]
#[allow(dead_code)]
struct WinSqliteApi {
    module: *mut c_void,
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

#[cfg(not(windows))]
unsafe impl Send for WinSqliteApi {}
#[cfg(not(windows))]
unsafe impl Sync for WinSqliteApi {}

#[cfg(unix)]
#[link(name = "dl")]
unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

#[cfg(unix)]
impl WinSqliteApi {
    fn load() -> Result<Self> {
        const RTLD_NOW: c_int = 2;
        let candidates: [&[u8]; 3] = [
            b"libsqlite3.so.0\0",
            b"libsqlite3.so\0",
            b"libsqlite3.dylib\0",
        ];
        let mut module: *mut c_void = null_mut();
        for cand in candidates {
            module = unsafe { dlopen(cand.as_ptr().cast(), RTLD_NOW) };
            if !module.is_null() {
                break;
            }
        }
        if module.is_null() {
            bail!(
                "dlopen(libsqlite3.so.0 / libsqlite3.so) failed; install libsqlite3 on Unix hosts"
            );
        }

        unsafe fn sym<T>(module: *mut c_void, name: &[u8]) -> Result<T> {
            let p = unsafe { dlsym(module, name.as_ptr().cast()) };
            if p.is_null() {
                bail!(
                    "missing libsqlite3 symbol {:?}",
                    CStr::from_bytes_with_nul(name)
                );
            }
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

#[cfg(unix)]
impl Drop for WinSqliteApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                let _ = dlclose(self.module);
            }
        }
    }
}

#[cfg(not(any(windows, unix)))]
impl WinSqliteApi {
    fn load() -> Result<Self> {
        bail!("SQLite dynamic loader requires Windows winsqlite3.dll or Unix libsqlite3 runtime")
    }
}

#[cfg(not(any(windows, unix)))]
impl Drop for WinSqliteApi {
    fn drop(&mut self) {}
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvalSource {
    Live,
    Sim,
}

impl EvalSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Sim => "sim",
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
                 source TEXT NOT NULL DEFAULT 'live',
                 engine_version TEXT NOT NULL DEFAULT 'legacy',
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
             );
             CREATE TABLE IF NOT EXISTS watch_bandit_arms (
                 isp_key TEXT NOT NULL,
                 time_bucket TEXT NOT NULL,
                 genome_hash TEXT NOT NULL,
                 alpha REAL NOT NULL,
                 beta REAL NOT NULL,
                 pulls INTEGER NOT NULL,
                 avg_fitness REAL NOT NULL,
                 updated_at_unix INTEGER NOT NULL,
                 PRIMARY KEY (isp_key, time_bucket, genome_hash)
             );",
        )?;
        store.ensure_evaluations_source_column()?;
        store.exec_batch(
            "CREATE INDEX IF NOT EXISTS idx_eval_isp_source_fitness
                 ON evaluations (isp_key, source, fitness DESC);",
        )?;
        Ok(store)
    }

    fn ensure_evaluations_source_column(&self) -> Result<()> {
        let guard = self.prepare("PRAGMA table_info(evaluations)")?;
        let mut has_source = false;
        let mut has_engine_version = false;
        loop {
            let rc = unsafe { (self.api.step)(guard.stmt) };
            if rc == SQLITE_DONE {
                break;
            }
            if rc != SQLITE_ROW {
                bail!("PRAGMA table_info(evaluations) failed: {}", self.last_err());
            }
            let col = self.col_text(&guard, 1)?;
            if col.eq_ignore_ascii_case("source") {
                has_source = true;
            } else if col.eq_ignore_ascii_case("engine_version") {
                has_engine_version = true;
            }
        }
        drop(guard);
        if !has_source {
            self.exec_batch(
                "ALTER TABLE evaluations ADD COLUMN source TEXT NOT NULL DEFAULT 'live';
                 UPDATE evaluations SET source = 'sim' WHERE isp_key = 'dryrun-sim';",
            )?;
        }
        if !has_engine_version {
            self.exec_batch(
                "ALTER TABLE evaluations ADD COLUMN engine_version TEXT NOT NULL DEFAULT 'legacy';",
            )?;
        }
        Ok(())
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
        self.get_cached_eval_for_source(genome_hash, isp_key, max_age_hours, EvalSource::Live)
    }

    pub fn get_cached_eval_for_source(
        &self,
        genome_hash: &str,
        isp_key: &str,
        max_age_hours: i64,
        source: EvalSource,
    ) -> Result<Option<CachedEvaluation>> {
        let min_ts = if max_age_hours > 0 {
            Utc::now().timestamp() - max_age_hours * 3600
        } else {
            0
        };

        let guard = self.prepare(
            "SELECT fitness, success_ratio, evaluated_at_unix, report_json
             FROM evaluations
             WHERE genome_hash = ?1 AND isp_key = ?2 AND evaluated_at_unix >= ?3 AND source = ?4 AND engine_version = ?5
             LIMIT 1",
        )?;
        self.bind_text(&guard, 1, genome_hash)?;
        self.bind_text(&guard, 2, isp_key)?;
        self.bind_i64(&guard, 3, min_ts)?;
        self.bind_text(&guard, 4, source.as_str())?;
        self.bind_text(&guard, 5, env!("CARGO_PKG_VERSION"))?;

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
        self.save_evaluation_with_source(genome, isp_key, report, EvalSource::Live)
    }

    pub fn save_evaluation_with_source(
        &self,
        genome: &StrategyGenome,
        isp_key: &str,
        report: &ScanReport,
        source: EvalSource,
    ) -> Result<()> {
        self.upsert_strategy(genome)?;
        let hash = genome.canonical_hash();
        let now = Utc::now().timestamp();
        let report_json = serde_json::to_string(report)?;

        let e_guard = self.prepare(
            "INSERT INTO evaluations (genome_hash, isp_key, fitness, success_ratio, evaluated_at_unix, report_json, source, engine_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(genome_hash, isp_key) DO UPDATE SET
                 fitness = excluded.fitness,
                 success_ratio = excluded.success_ratio,
                 evaluated_at_unix = excluded.evaluated_at_unix,
                 report_json = excluded.report_json,
                 source = excluded.source,
                 engine_version = excluded.engine_version
             WHERE evaluations.source != 'live' OR excluded.source = 'live'",
        )?;
        self.bind_text(&e_guard, 1, &hash)?;
        self.bind_text(&e_guard, 2, isp_key)?;
        self.bind_f64(&e_guard, 3, report.fitness)?;
        self.bind_f64(&e_guard, 4, report.raw_success_ratio)?;
        self.bind_i64(&e_guard, 5, now)?;
        self.bind_text(&e_guard, 6, &report_json)?;
        self.bind_text(&e_guard, 7, source.as_str())?;
        self.bind_text(&e_guard, 8, env!("CARGO_PKG_VERSION"))?;
        self.step_done(&e_guard, "save_evaluation")?;

        Ok(())
    }

    pub fn latest_real_isp_key(&self) -> Result<Option<String>> {
        let guard = self.prepare(
            "SELECT isp_key
             FROM evaluations
             WHERE isp_key != 'dryrun-sim' AND source = 'live'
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
        self.top_strategies_for_source(isp_key, limit, EvalSource::Live)
    }

    /// Queries top live strategies for a composite `(asn, net_profile)` key, falling back
    /// to the legacy base `isp_key` if no profile-specific evaluations exist yet.
    pub fn top_strategies_for_profile(
        &self,
        composite_isp_key: &str,
        limit: usize,
    ) -> Result<Vec<RankedStrategy>> {
        let rows = self.top_strategies(composite_isp_key, limit)?;
        if !rows.is_empty() {
            return Ok(rows);
        }
        if let (base, Some(_)) = crate::isp::split_isp_profile_key(composite_isp_key) {
            return self.top_strategies(base, limit);
        }
        Ok(rows)
    }

    /// Filtered variant of [`Self::top_strategies_for_profile`] supporting `max_age_secs`
    /// and `exclude_hash_prefix` with legacy base-key fallback.
    pub fn top_strategies_filtered_for_profile(
        &self,
        composite_isp_key: &str,
        limit: usize,
        max_age_secs: Option<i64>,
        exclude_hash_prefix: Option<&str>,
    ) -> Result<Vec<RankedStrategy>> {
        let rows = self.top_strategies_filtered(
            composite_isp_key,
            limit,
            max_age_secs,
            exclude_hash_prefix,
        )?;
        if !rows.is_empty() {
            return Ok(rows);
        }
        if let (base, Some(_)) = crate::isp::split_isp_profile_key(composite_isp_key) {
            return self.top_strategies_filtered(base, limit, max_age_secs, exclude_hash_prefix);
        }
        Ok(rows)
    }

    pub fn top_strategies_for_source(
        &self,
        isp_key: &str,
        limit: usize,
        source: EvalSource,
    ) -> Result<Vec<RankedStrategy>> {
        self.top_strategies_query(isp_key, limit, source, 0, None)
    }

    pub fn top_strategies_filtered(
        &self,
        isp_key: &str,
        limit: usize,
        max_age_secs: Option<i64>,
        exclude_hash_prefix: Option<&str>,
    ) -> Result<Vec<RankedStrategy>> {
        let min_ts = match max_age_secs {
            Some(secs) if secs > 0 => Utc::now().timestamp() - secs,
            _ => 0,
        };
        self.top_strategies_query(
            isp_key,
            limit,
            EvalSource::Live,
            min_ts,
            exclude_hash_prefix,
        )
    }

    fn top_strategies_query(
        &self,
        isp_key: &str,
        limit: usize,
        source: EvalSource,
        min_ts: i64,
        exclude_hash_prefix: Option<&str>,
    ) -> Result<Vec<RankedStrategy>> {
        let fetch_limit = if exclude_hash_prefix.is_some() {
            limit.saturating_add(8)
        } else {
            limit
        };
        let guard = self.prepare(
            "SELECT s.genome_json, s.genome_hash, s.complexity, e.fitness, e.success_ratio, e.evaluated_at_unix, e.report_json
             FROM evaluations e
             JOIN strategies s ON s.genome_hash = e.genome_hash
             WHERE e.isp_key = ?1 AND e.source = ?2 AND e.evaluated_at_unix >= ?3 AND e.engine_version = ?4
             ORDER BY e.fitness DESC, s.complexity ASC
             LIMIT ?5",
        )?;
        self.bind_text(&guard, 1, isp_key)?;
        self.bind_text(&guard, 2, source.as_str())?;
        self.bind_i64(&guard, 3, min_ts)?;
        self.bind_text(&guard, 4, env!("CARGO_PKG_VERSION"))?;
        self.bind_i64(&guard, 5, fetch_limit as i64)?;

        let excl_lower = exclude_hash_prefix
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty());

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
            if let Some(ref excl) = excl_lower
                && genome_hash.to_ascii_lowercase().starts_with(excl)
            {
                continue;
            }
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
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    pub fn get_strategy(&self, id_or_hash_prefix: &str) -> Result<Option<StrategyGenome>> {
        let query = id_or_hash_prefix.trim();
        if query.is_empty() {
            return Ok(None);
        }

        // 1. Exact id or full genome_hash lookup first
        {
            let guard = self.prepare(
                "SELECT genome_json
                 FROM strategies
                 WHERE id = ?1 OR genome_hash = ?1
                 LIMIT 1",
            )?;
            self.bind_text(&guard, 1, query)?;
            let rc = unsafe { (self.api.step)(guard.stmt) };
            if rc == SQLITE_ROW {
                let json = self.col_text(&guard, 0)?;
                let g: StrategyGenome = serde_json::from_str(&json)?;
                return Ok(Some(g));
            }
            if rc != SQLITE_DONE {
                bail!(
                    "sqlite3_step(get_strategy exact) failed: {}",
                    self.last_err()
                );
            }
        }

        // 2. Prefix hash match requires >= 6 characters and escaped LIKE wildcards
        if query.chars().count() < 6 {
            return Ok(None);
        }
        let escaped = escape_like_prefix(query);
        let like_pattern = format!("{escaped}%");
        let guard = self.prepare(
            "SELECT genome_json
             FROM strategies
             WHERE genome_hash LIKE ?1 ESCAPE '\\'
             LIMIT 5",
        )?;
        self.bind_text(&guard, 1, &like_pattern)?;

        let mut matches: Vec<StrategyGenome> = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(guard.stmt) };
            if rc == SQLITE_DONE {
                break;
            }
            if rc != SQLITE_ROW {
                bail!(
                    "sqlite3_step(get_strategy prefix) failed: {}",
                    self.last_err()
                );
            }
            let json = self.col_text(&guard, 0)?;
            matches.push(serde_json::from_str(&json)?);
        }

        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.into_iter().next()),
            n => bail!(
                "ambiguous strategy hash prefix '{query}' matched {n} entries; provide a longer prefix"
            ),
        }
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

    pub fn record_bandit_outcome(
        &self,
        isp_key: &str,
        bucket: TimeOfDayBucket,
        genome_hash: &str,
        fitness: f64,
        threshold: f64,
        network_down: bool,
    ) -> Result<Option<BanditArmStats>> {
        let Some(reward) = compute_bandit_reward(fitness, threshold, network_down) else {
            return Ok(None);
        };
        let clean_isp = isp_key.trim();
        let clean_hash = genome_hash.trim();
        if clean_isp.is_empty() || clean_hash.is_empty() {
            return Ok(None);
        }

        let bucket_str = bucket.as_str();
        let existing = {
            let guard = self.prepare(
                "SELECT alpha, beta, pulls, avg_fitness
                 FROM watch_bandit_arms
                 WHERE isp_key = ?1 AND time_bucket = ?2 AND genome_hash = ?3
                 LIMIT 1",
            )?;
            self.bind_text(&guard, 1, clean_isp)?;
            self.bind_text(&guard, 2, bucket_str)?;
            self.bind_text(&guard, 3, clean_hash)?;

            let rc = unsafe { (self.api.step)(guard.stmt) };
            if rc == SQLITE_ROW {
                let alpha = unsafe { (self.api.column_double)(guard.stmt, 0) };
                let beta = unsafe { (self.api.column_double)(guard.stmt, 1) };
                let pulls = unsafe { (self.api.column_int64)(guard.stmt, 2) }.max(0) as u64;
                let avg_fitness = unsafe { (self.api.column_double)(guard.stmt, 3) };
                Some((alpha, beta, pulls, avg_fitness))
            } else if rc == SQLITE_DONE {
                None
            } else {
                bail!(
                    "sqlite3_step(record_bandit_outcome select) failed: {}",
                    self.last_err()
                );
            }
        };

        let (prev_alpha, prev_beta, prev_pulls, prev_avg) = existing.unwrap_or((1.0, 1.0, 0, 0.0));
        let (alpha, beta) = update_arm_posterior(prev_alpha, prev_beta, reward);
        let pulls = prev_pulls.saturating_add(1);
        let avg_fitness = if prev_pulls == 0 {
            fitness
        } else {
            ((prev_avg * prev_pulls as f64) + fitness) / (pulls as f64)
        };
        let updated_at_unix = Utc::now().timestamp();

        let upsert = self.prepare(
            "INSERT INTO watch_bandit_arms (isp_key, time_bucket, genome_hash, alpha, beta, pulls, avg_fitness, updated_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(isp_key, time_bucket, genome_hash) DO UPDATE SET
                 alpha = excluded.alpha,
                 beta = excluded.beta,
                 pulls = excluded.pulls,
                 avg_fitness = excluded.avg_fitness,
                 updated_at_unix = excluded.updated_at_unix",
        )?;
        self.bind_text(&upsert, 1, clean_isp)?;
        self.bind_text(&upsert, 2, bucket_str)?;
        self.bind_text(&upsert, 3, clean_hash)?;
        self.bind_f64(&upsert, 4, alpha)?;
        self.bind_f64(&upsert, 5, beta)?;
        self.bind_i64(&upsert, 6, pulls as i64)?;
        self.bind_f64(&upsert, 7, avg_fitness)?;
        self.bind_i64(&upsert, 8, updated_at_unix)?;
        self.step_done(&upsert, "record_bandit_outcome")?;

        Ok(Some(BanditArmStats {
            isp_key: clean_isp.to_string(),
            time_bucket: bucket,
            genome_hash: clean_hash.to_string(),
            alpha,
            beta,
            pulls,
            avg_fitness,
            updated_at_unix,
        }))
    }

    pub fn list_bandit_arms(
        &self,
        isp_key: &str,
        bucket: Option<TimeOfDayBucket>,
    ) -> Result<Vec<BanditArmStats>> {
        let rows = self.list_bandit_arms_exact(isp_key, bucket)?;
        if !rows.is_empty() {
            return Ok(rows);
        }
        if let (base, Some(_)) = crate::isp::split_isp_profile_key(isp_key) {
            return self.list_bandit_arms_exact(base, bucket);
        }
        Ok(rows)
    }

    fn list_bandit_arms_exact(
        &self,
        isp_key: &str,
        bucket: Option<TimeOfDayBucket>,
    ) -> Result<Vec<BanditArmStats>> {
        let guard = match bucket {
            Some(b) => {
                let g = self.prepare(
                    "SELECT isp_key, time_bucket, genome_hash, alpha, beta, pulls, avg_fitness, updated_at_unix
                     FROM watch_bandit_arms
                     WHERE isp_key = ?1 AND time_bucket = ?2
                     ORDER BY pulls DESC, updated_at_unix DESC",
                )?;
                self.bind_text(&g, 1, isp_key)?;
                self.bind_text(&g, 2, b.as_str())?;
                g
            }
            None => {
                let g = self.prepare(
                    "SELECT isp_key, time_bucket, genome_hash, alpha, beta, pulls, avg_fitness, updated_at_unix
                     FROM watch_bandit_arms
                     WHERE isp_key = ?1
                     ORDER BY time_bucket ASC, pulls DESC, updated_at_unix DESC",
                )?;
                self.bind_text(&g, 1, isp_key)?;
                g
            }
        };

        let mut out = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(guard.stmt) };
            if rc == SQLITE_DONE {
                break;
            }
            if rc != SQLITE_ROW {
                bail!("sqlite3_step(list_bandit_arms) failed: {}", self.last_err());
            }
            let row_isp = self.col_text(&guard, 0)?;
            let bucket_raw = self.col_text(&guard, 1)?;
            let genome_hash = self.col_text(&guard, 2)?;
            let alpha = unsafe { (self.api.column_double)(guard.stmt, 3) };
            let beta = unsafe { (self.api.column_double)(guard.stmt, 4) };
            let pulls = unsafe { (self.api.column_int64)(guard.stmt, 5) }.max(0) as u64;
            let avg_fitness = unsafe { (self.api.column_double)(guard.stmt, 6) };
            let updated_at_unix = unsafe { (self.api.column_int64)(guard.stmt, 7) };

            out.push(BanditArmStats {
                isp_key: row_isp,
                time_bucket: TimeOfDayBucket::from_str_lossy(&bucket_raw),
                genome_hash,
                alpha,
                beta,
                pulls,
                avg_fitness,
                updated_at_unix,
            });
        }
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

fn escape_like_prefix(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, FoolingMode};

    fn make_genome(id: &str, name: &str, repeats: u8) -> StrategyGenome {
        StrategyGenome {
            id: id.to_string(),
            name: name.to_string(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Fake],
                fooling: vec![FoolingMode::BadSeq],
                repeats,
                ..Default::default()
            }],
        }
    }

    fn make_report(fitness: f64) -> ScanReport {
        ScanReport {
            timestamp: Utc::now().to_rfc3339(),
            interface_mode: "system".to_string(),
            direct_if_index: None,
            fitness,
            raw_success_ratio: fitness,
            latency_penalty: 0.0,
            complexity_penalty: 0.0,
            domains: vec![],
            needs_tunnel: vec![],
            invalid_policy: false,
            network_down: false,
            avg_throughput_mbps: None,
            throughput_penalty: 0.0,
            broken_ipv6_detected: false,
            whitelist_suspected: false,
            diagnosis_summary: vec![],
        }
    }

    #[test]
    fn test_eval_source_isolates_sim_from_live_and_filters_degraded() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("cache.db");
        let store = CacheStore::open(&db).unwrap();

        let g_live = make_genome("g-live", "Live Strategy", 2);
        let g_sim = make_genome("g-sim", "Sim Strategy", 5);

        store
            .save_evaluation_with_source(
                &g_live,
                "AS12345_Test",
                &make_report(0.88),
                EvalSource::Live,
            )
            .unwrap();
        // Attempting to overwrite a live row with a sim row must NOT overwrite live!
        store
            .save_evaluation_with_source(
                &g_live,
                "AS12345_Test",
                &make_report(0.99),
                EvalSource::Sim,
            )
            .unwrap();
        // Pure sim strategy must NOT appear in top_strategies (live only)
        store
            .save_evaluation_with_source(
                &g_sim,
                "AS12345_Test",
                &make_report(0.98),
                EvalSource::Sim,
            )
            .unwrap();

        let top_live = store.top_strategies("AS12345_Test", 10).unwrap();
        assert_eq!(top_live.len(), 1);
        assert_eq!(top_live[0].genome.id, "g-live");
        assert!((top_live[0].fitness - 0.88).abs() < 1e-6);

        let prefix = &g_live.canonical_hash()[..12];
        let filtered = store
            .top_strategies_filtered("AS12345_Test", 10, Some(3600), Some(prefix))
            .unwrap();
        assert!(filtered.is_empty(), "degraded active hash must be excluded");
    }

    #[test]
    fn test_get_strategy_rejects_like_wildcards_short_prefixes_and_ambiguity() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("cache.db");
        let store = CacheStore::open(&db).unwrap();

        let g1 = make_genome("s1", "First", 1);
        let g2 = make_genome("s2", "Second", 2);
        store.upsert_strategy(&g1).unwrap();
        store.upsert_strategy(&g2).unwrap();

        // Exact short id works (< 6 chars)
        assert_eq!(store.get_strategy("s1").unwrap().unwrap().id, "s1");

        // Wildcard characters must not match all rows
        assert!(store.get_strategy("%%%%%%").unwrap().is_none());
        assert!(store.get_strategy("______").unwrap().is_none());

        // Short non-id hash prefix (< 6 chars) must return None
        assert!(
            store
                .get_strategy(&g1.canonical_hash()[..5])
                .unwrap()
                .is_none()
        );

        // Full / 12-char unique hash prefix matches cleanly
        assert_eq!(
            store
                .get_strategy(&g1.canonical_hash()[..12])
                .unwrap()
                .unwrap()
                .id,
            "s1"
        );

        // Two strategies sharing a hash prefix trigger ambiguity error
        let g1_json = serde_json::to_string(&g1).unwrap();
        let g2_json = serde_json::to_string(&g2).unwrap();
        let s1 = store
            .prepare("INSERT INTO strategies (genome_hash, id, name, complexity, genome_json, created_at_unix) VALUES (?1, ?2, ?3, 1, ?4, 1000)")
            .unwrap();
        store.bind_text(&s1, 1, "abcdef1111111111").unwrap();
        store.bind_text(&s1, 2, "ambig-1").unwrap();
        store.bind_text(&s1, 3, "Ambig 1").unwrap();
        store.bind_text(&s1, 4, &g1_json).unwrap();
        store.step_done(&s1, "insert ambig1").unwrap();

        let s2 = store
            .prepare("INSERT INTO strategies (genome_hash, id, name, complexity, genome_json, created_at_unix) VALUES (?1, ?2, ?3, 2, ?4, 1000)")
            .unwrap();
        store.bind_text(&s2, 1, "abcdef2222222222").unwrap();
        store.bind_text(&s2, 2, "ambig-2").unwrap();
        store.bind_text(&s2, 3, "Ambig 2").unwrap();
        store.bind_text(&s2, 4, &g2_json).unwrap();
        store.step_done(&s2, "insert ambig2").unwrap();

        assert!(store.get_strategy("abcdef").is_err());
    }

    #[test]
    fn test_engine_version_isolates_stale_cached_evaluations() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("cache.db");
        let store = CacheStore::open(&db).unwrap();

        let g = make_genome("stale-v", "Old Version", 2);
        let hash = g.canonical_hash();
        store
            .save_evaluation_with_source(&g, "AS12345_Test", &make_report(0.95), EvalSource::Live)
            .unwrap();
        assert!(
            store
                .get_cached_eval_for_source(&hash, "AS12345_Test", 24, EvalSource::Live)
                .unwrap()
                .is_some()
        );

        let upd = store
            .prepare(
                "UPDATE evaluations SET engine_version = '0.0.1-legacy' WHERE genome_hash = ?1",
            )
            .unwrap();
        store.bind_text(&upd, 1, &hash).unwrap();
        store.step_done(&upd, "downgrade_version").unwrap();

        assert!(
            store
                .get_cached_eval_for_source(&hash, "AS12345_Test", 24, EvalSource::Live)
                .unwrap()
                .is_none(),
            "stale engine_version cache row must not be returned"
        );
        assert!(store.top_strategies("AS12345_Test", 5).unwrap().is_empty());
    }

    #[test]
    fn test_profile_cache_keys_isolate_and_fallback_to_legacy_base() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("cache.db");
        let store = CacheStore::open(&db).unwrap();

        let g_eth = make_genome("g-eth", "Ethernet Winner", 1);
        let g_tether = make_genome("g-tether", "Tether Winner", 3);
        let g_legacy = make_genome("g-legacy", "Legacy Winner", 2);

        store
            .save_evaluation(&g_eth, "as64500#home_ethernet", &make_report(0.95))
            .unwrap();
        store
            .save_evaluation(&g_tether, "as64500#mobile_tether", &make_report(0.89))
            .unwrap();
        store
            .save_evaluation(&g_legacy, "as64500", &make_report(0.82))
            .unwrap();

        let eth_top = store
            .top_strategies_for_profile("as64500#home_ethernet", 5)
            .unwrap();
        assert_eq!(eth_top.len(), 1);
        assert_eq!(eth_top[0].genome.id, "g-eth");
        assert_eq!(eth_top[0].isp_key, "as64500#home_ethernet");

        let tether_top = store
            .top_strategies_for_profile("as64500#mobile_tether", 5)
            .unwrap();
        assert_eq!(tether_top.len(), 1);
        assert_eq!(tether_top[0].genome.id, "g-tether");
        assert_eq!(tether_top[0].isp_key, "as64500#mobile_tether");

        // Saving the same genome under another profile must not overwrite the first profile
        store
            .save_evaluation(&g_eth, "as64500#mobile_tether", &make_report(0.40))
            .unwrap();
        let eth_after = store
            .top_strategies_for_profile("as64500#home_ethernet", 5)
            .unwrap();
        assert!((eth_after[0].fitness - 0.95).abs() < 1e-6);

        // Absent profile falls back cleanly to legacy base `as64500`
        let wifi_fallback = store
            .top_strategies_for_profile("as64500#home_wifi", 5)
            .unwrap();
        assert_eq!(wifi_fallback.len(), 1);
        assert_eq!(wifi_fallback[0].genome.id, "g-legacy");
        assert_eq!(wifi_fallback[0].isp_key, "as64500");

        let filtered_fallback = store
            .top_strategies_filtered_for_profile("as64500#home_wifi", 5, Some(3600), None)
            .unwrap();
        assert_eq!(filtered_fallback.len(), 1);
        assert_eq!(filtered_fallback[0].genome.id, "g-legacy");
    }

    #[test]
    fn test_bandit_arms_sqlite_roundtrip_bucket_isolation_and_legacy_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("cache.db");
        let store = CacheStore::open(&db).unwrap();

        // Outage must not record or mutate any arm
        assert!(
            store
                .record_bandit_outcome(
                    "as64500#home_ethernet",
                    TimeOfDayBucket::EveningPeak,
                    "hash_a",
                    0.0,
                    0.75,
                    true,
                )
                .unwrap()
                .is_none()
        );

        let a1 = store
            .record_bandit_outcome(
                "as64500#home_ethernet",
                TimeOfDayBucket::EveningPeak,
                "hash_a",
                0.92,
                0.75,
                false,
            )
            .unwrap()
            .expect("arm recorded");
        assert_eq!(a1.pulls, 1);
        assert!((a1.avg_fitness - 0.92).abs() < 1e-6);

        let a2 = store
            .record_bandit_outcome(
                "as64500#home_ethernet",
                TimeOfDayBucket::EveningPeak,
                "hash_a",
                0.88,
                0.75,
                false,
            )
            .unwrap()
            .expect("arm updated");
        assert_eq!(a2.pulls, 2);
        assert!((a2.avg_fitness - 0.90).abs() < 1e-6);

        // Separate bucket for same genome remains isolated
        store
            .record_bandit_outcome(
                "as64500#home_ethernet",
                TimeOfDayBucket::Day,
                "hash_a",
                0.35,
                0.75,
                false,
            )
            .unwrap();

        let eve_arms = store
            .list_bandit_arms("as64500#home_ethernet", Some(TimeOfDayBucket::EveningPeak))
            .unwrap();
        assert_eq!(eve_arms.len(), 1);
        assert_eq!(eve_arms[0].pulls, 2);
        assert!(eve_arms[0].posterior_mean() > 0.65);

        let day_arms = store
            .list_bandit_arms("as64500#home_ethernet", Some(TimeOfDayBucket::Day))
            .unwrap();
        assert_eq!(day_arms.len(), 1);
        assert_eq!(day_arms[0].pulls, 1);
        assert!(day_arms[0].posterior_mean() < 0.60);

        let all_eth = store
            .list_bandit_arms("as64500#home_ethernet", None)
            .unwrap();
        assert_eq!(all_eth.len(), 2);

        // Legacy base fallback when composite profile has no bandit arms yet
        store
            .record_bandit_outcome(
                "as64500",
                TimeOfDayBucket::Night,
                "hash_legacy",
                0.94,
                0.75,
                false,
            )
            .unwrap();
        let fallback = store
            .list_bandit_arms("as64500#home_wifi", Some(TimeOfDayBucket::Night))
            .unwrap();
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].isp_key, "as64500");
        assert_eq!(fallback[0].genome_hash, "hash_legacy");
    }
}
