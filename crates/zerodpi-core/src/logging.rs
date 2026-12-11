use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::Utc;

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryStats {
    pub working_set_kb: u64,
    pub peak_working_set_kb: u64,
}

impl MemoryStats {
    pub fn working_set_mb(self) -> f64 {
        self.working_set_kb as f64 / 1024.0
    }

    pub fn peak_working_set_mb(self) -> f64 {
        self.peak_working_set_kb as f64 / 1024.0
    }
}

#[cfg(windows)]
pub fn current_memory_stats() -> MemoryStats {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) };
    if ok == 0 {
        return MemoryStats::default();
    }
    MemoryStats {
        working_set_kb: (pmc.WorkingSetSize as u64) / 1024,
        peak_working_set_kb: (pmc.PeakWorkingSetSize as u64) / 1024,
    }
}

#[cfg(not(windows))]
pub fn current_memory_stats() -> MemoryStats {
    MemoryStats::default()
}

/// Thread-safe, strictly metadata-only audit logger.
/// Writes structured timestamped lines into `logs/<YYYY-MM-DD>/<action>_<HHMMSS>.log`.
pub struct AuditLogger {
    path: PathBuf,
    writer: Mutex<BufWriter<File>>,
}

impl AuditLogger {
    pub fn new(logs_dir: &Path, action: &str) -> Result<Self> {
        let now = Utc::now();
        let date_dir = logs_dir.join(now.format("%Y-%m-%d").to_string());
        fs::create_dir_all(&date_dir)
            .with_context(|| format!("failed to create log dir {}", date_dir.display()))?;

        let sanitized_action: String = action
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let filename = format!("{}_{}.log", sanitized_action, now.format("%H%M%S"));
        let path = date_dir.join(filename);
        let file = File::create(&path)
            .with_context(|| format!("failed to create audit log {}", path.display()))?;

        let logger = Self {
            path,
            writer: Mutex::new(BufWriter::with_capacity(16 * 1024, file)),
        };
        logger.info("audit", &format!("session_start action={sanitized_action}"));
        logger.log_memory("audit");
        Ok(logger)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn info(&self, component: &str, msg: &str) {
        self.write_line("INFO", component, msg);
    }

    pub fn warn(&self, component: &str, msg: &str) {
        self.write_line("WARN", component, msg);
    }

    pub fn error(&self, component: &str, msg: &str) {
        self.write_line("ERROR", component, msg);
    }

    pub fn log_memory(&self, component: &str) {
        let mem = current_memory_stats();
        self.info(
            component,
            &format!(
                "memory working_kb={} peak_kb={} working_mb={:.2} peak_mb={:.2}",
                mem.working_set_kb,
                mem.peak_working_set_kb,
                mem.working_set_mb(),
                mem.peak_working_set_mb()
            ),
        );
    }

    pub fn flush(&self) {
        if let Ok(mut guard) = self.writer.lock() {
            let _ = guard.flush();
        }
    }

    fn write_line(&self, level: &str, component: &str, msg: &str) {
        let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        if let Ok(mut guard) = self.writer.lock() {
            let _ = writeln!(guard, "[{ts}] [{level}] [{component}] {msg}");
            let _ = guard.flush();
        }
    }
}

impl Drop for AuditLogger {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_logger_writes_metadata_and_memory_stats() {
        let dir = tempfile::tempdir().expect("tempdir");
        let logger = AuditLogger::new(dir.path(), "unit-test").expect("create audit logger");
        logger.info("engine", "action=test_probe host=example.com verdict=OK");
        logger.log_memory("engine");
        logger.flush();

        let log_path = logger.path().to_path_buf();
        drop(logger);

        let content = fs::read_to_string(&log_path).expect("read audit log");
        assert!(content.contains("session_start action=unit-test"));
        assert!(content.contains("action=test_probe host=example.com verdict=OK"));
        assert!(content.contains("memory working_kb="));

        let mem = current_memory_stats();
        assert!(mem.working_set_kb > 0);
    }
}
