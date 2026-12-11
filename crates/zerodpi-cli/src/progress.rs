//! Live console progress printers, 1-second activity heartbeats, progress bars & ETA.
//!
//! All live updates go to `stderr` with immediate flush so `--json` stdout stays clean.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use zerodpi_core::{EvolutionProgressEvent, ScanProgressEvent};

const SPINNER: [char; 4] = ['|', '/', '-', '\\'];

pub fn format_bar(done: usize, total: usize, width: usize) -> String {
    let w = width.max(2);
    if total == 0 {
        return format!("[{}]", "-".repeat(w));
    }
    let ratio = (done as f64 / total as f64).clamp(0.0, 1.0);
    let filled = ((ratio * w as f64).round() as usize).min(w);
    let empty = w.saturating_sub(filled);
    format!("[{}{}]", "#".repeat(filled), "-".repeat(empty))
}

pub fn format_eta_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}с")
    } else {
        let mins = secs / 60;
        let rem = secs % 60;
        format!("{mins}м {rem:02}с")
    }
}

pub fn status_line(msg: &str) {
    let mut err = io::stderr();
    let _ = writeln!(err, "{msg}");
    let _ = err.flush();
}

pub fn status_inline_step(msg: &str) {
    let mut err = io::stderr();
    let _ = write!(err, "{msg} ");
    let _ = err.flush();
}

pub fn status_step_done(msg: &str) {
    let mut err = io::stderr();
    let _ = writeln!(err, "{msg}");
    let _ = err.flush();
}

#[cfg(windows)]
fn console_width() -> usize {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo, GetStdHandle, STD_ERROR_HANDLE,
    };
    unsafe {
        let h = GetStdHandle(STD_ERROR_HANDLE);
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return 80;
        }
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
        if GetConsoleScreenBufferInfo(h, &mut info) != 0 {
            let w = (info.srWindow.Right - info.srWindow.Left + 1) as isize;
            if w > 0 {
                return (w as usize).max(40);
            }
        }
        80
    }
}

#[cfg(not(windows))]
fn console_width() -> usize {
    80
}

fn write_inline(last_len: &mut usize, text: &str) {
    let max_cols = console_width().saturating_sub(1).max(30);
    let clipped = truncate_chars(text, max_cols);
    let mut err = io::stderr();
    let _ = write!(err, "\r\x1b[2K{clipped}");
    let _ = err.flush();
    *last_len = clipped.chars().count();
}

pub fn clear_inline_raw(last_len: &mut usize) {
    if *last_len > 0 {
        let mut err = io::stderr();
        let _ = write!(err, "\r\x1b[2K");
        let _ = err.flush();
        *last_len = 0;
    }
}

fn write_line_clearing(last_len: &mut usize, text: &str) {
    clear_inline_raw(last_len);
    let mut err = io::stderr();
    let _ = writeln!(err, "{text}");
    let _ = err.flush();
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('~');
        out
    }
}

pub struct ScanProgressPrinter {
    prefix: Option<String>,
    tick: usize,
    last_inline_len: usize,
}

impl ScanProgressPrinter {
    pub fn new_full() -> Self {
        Self {
            prefix: None,
            tick: 0,
            last_inline_len: 0,
        }
    }

    pub fn new_compact(prefix: String) -> Self {
        Self {
            prefix: Some(prefix),
            tick: 0,
            last_inline_len: 0,
        }
    }

    pub fn on_event(&mut self, ev: ScanProgressEvent<'_>) {
        match ev {
            ScanProgressEvent::Started {
                total_targets,
                repeats,
            } => {
                if self.prefix.is_none() {
                    write_line_clearing(
                        &mut self.last_inline_len,
                        &format!(
                            "[ZeroDPI] Проверка {total_targets} доменов (повторов на домен: {repeats})..."
                        ),
                    );
                }
            }
            ScanProgressEvent::DomainDone {
                completed,
                total,
                elapsed_ms,
                report,
            } => {
                if let Some(pref) = &self.prefix {
                    let spin = SPINNER[self.tick % SPINNER.len()];
                    self.tick = self.tick.wrapping_add(1);
                    let sec = elapsed_ms as f64 / 1000.0;
                    let line = format!(
                        "  [{spin}] {pref} | домены {completed}/{total} ({sec:.1}с) | последний: {} [{}]",
                        truncate_chars(&report.host, 24),
                        report.status.label()
                    );
                    write_inline(&mut self.last_inline_len, &line);
                } else {
                    let line = format!(
                        "  [{completed}/{total}] {:<28} {:<12} {:>4} ms",
                        truncate_chars(&report.host, 27),
                        report.status.label(),
                        report.median_latency_ms
                    );
                    write_line_clearing(&mut self.last_inline_len, &line);
                }
            }
            ScanProgressEvent::Heartbeat {
                completed,
                total,
                elapsed_secs,
                active_hosts,
            } => {
                let spin = SPINNER[self.tick % SPINNER.len()];
                self.tick = self.tick.wrapping_add(1);
                let active_str = if active_hosts.is_empty() {
                    "завершение...".to_string()
                } else {
                    active_hosts
                        .iter()
                        .take(2)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let line = if let Some(pref) = &self.prefix {
                    format!(
                        "  [{spin}] {pref} | домены {completed}/{total} | {elapsed_secs}с | активно: {active_str}"
                    )
                } else {
                    format!(
                        "  [{spin}] Работаю... готово {completed}/{total} | прошло {elapsed_secs}с | активно: {active_str}"
                    )
                };
                write_inline(&mut self.last_inline_len, &line);
            }
            ScanProgressEvent::Cancelled { completed, total } => {
                write_line_clearing(
                    &mut self.last_inline_len,
                    &format!("[ZeroDPI] Проверка прервана пользователем ({completed}/{total})."),
                );
            }
        }
    }

    pub fn finish(&mut self) {
        clear_inline_raw(&mut self.last_inline_len);
    }
}

pub struct EvolutionProgressPrinter {
    live_eval_count: usize,
    live_eval_ms_sum: u64,
    last_inline_len: usize,
    current_label: Option<Arc<Mutex<String>>>,
}

impl EvolutionProgressPrinter {
    pub fn new(current_label: Option<Arc<Mutex<String>>>) -> Self {
        Self {
            live_eval_count: 0,
            live_eval_ms_sum: 0,
            last_inline_len: 0,
            current_label,
        }
    }

    pub fn on_event(&mut self, ev: EvolutionProgressEvent<'_>) {
        match ev {
            EvolutionProgressEvent::Started {
                isp_key,
                pop_size,
                max_gens,
            } => {
                write_line_clearing(
                    &mut self.last_inline_len,
                    &format!(
                        "[Эволюция] ISP: {isp_key} | Популяция: {pop_size} | Поколений: до {max_gens}"
                    ),
                );
            }
            EvolutionProgressEvent::GenerationStart {
                generation,
                max_gens,
                pop_size,
            } => {
                write_line_clearing(
                    &mut self.last_inline_len,
                    &format!("\n=== Поколение {generation}/{max_gens} (стратегий: {pop_size}) ==="),
                );
            }
            EvolutionProgressEvent::Evaluating {
                generation,
                max_gens,
                idx,
                pop_size,
                genome_name,
                hash12,
            } => {
                if let Some(slot) = &self.current_label
                    && let Ok(mut guard) = slot.lock()
                {
                    *guard = format!(
                        "Пок. {generation}/{max_gens} [{idx}/{pop_size}] {}",
                        truncate_chars(genome_name, 22)
                    );
                }
                let line = format!(
                    "  [>] {idx:>2}/{pop_size} Проверка: {} ({hash12})...",
                    truncate_chars(genome_name, 28)
                );
                write_inline(&mut self.last_inline_len, &line);
            }
            EvolutionProgressEvent::CandidateDone {
                generation: _,
                max_gens: _,
                idx,
                pop_size,
                genome_name,
                hash12,
                fitness,
                success_ratio,
                from_cache,
                elapsed_ms,
                best_so_far,
            } => {
                if !from_cache {
                    self.live_eval_count += 1;
                    self.live_eval_ms_sum += elapsed_ms;
                }
                let avg_ms = if self.live_eval_count > 0 {
                    self.live_eval_ms_sum as f64 / self.live_eval_count as f64
                } else {
                    0.0
                };
                let rem_in_gen = pop_size.saturating_sub(idx);
                let eta_part = if !from_cache && rem_in_gen > 0 && avg_ms >= 50.0 {
                    let eta_secs = ((rem_in_gen as f64 * avg_ms) / 1000.0).round() as u64;
                    format!(" | ETA пок.: ~{}", format_eta_secs(eta_secs))
                } else {
                    String::new()
                };

                let bar = format_bar(idx, pop_size, 10);
                let src = if from_cache { "CACHE" } else { "LIVE " };
                let secs = elapsed_ms as f64 / 1000.0;
                let ok_pct = success_ratio * 100.0;
                let line = format!(
                    "  {bar} {idx:>2}/{pop_size} | {src} | fit={fitness:.4} ok={ok_pct:>3.0}% | {secs:>4.1}с | best={best_so_far:.4}{eta_part} | {} ({hash12})",
                    truncate_chars(genome_name, 26)
                );
                write_line_clearing(&mut self.last_inline_len, &line);
            }
            EvolutionProgressEvent::GenerationDone {
                stat,
                max_gens,
                elapsed_secs,
            } => {
                let line = format!(
                    "--- Итог пок. {}/{max_gens}: лучший={:.4} ({}), средний={:.4} | кэш={}, новых={} | прошло {} ---",
                    stat.generation,
                    stat.best_fitness,
                    truncate_chars(&stat.best_name, 26),
                    stat.mean_fitness,
                    stat.cache_hits,
                    stat.new_evals,
                    format_eta_secs(elapsed_secs)
                );
                write_line_clearing(&mut self.last_inline_len, &line);
            }
            EvolutionProgressEvent::Cancelled { generation } => {
                write_line_clearing(
                    &mut self.last_inline_len,
                    &format!(
                        "[Эволюция] Остановлено по Ctrl+C на поколении {generation}. Сохраняю лучшие найденные результаты..."
                    ),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bar() {
        assert_eq!(format_bar(0, 10, 10), "[----------]");
        assert_eq!(format_bar(5, 10, 10), "[#####-----]");
        assert_eq!(format_bar(10, 10, 10), "[##########]");
        assert_eq!(format_bar(3, 0, 6), "[------]");
    }

    #[test]
    fn test_format_eta_secs() {
        assert_eq!(format_eta_secs(0), "0с");
        assert_eq!(format_eta_secs(45), "45с");
        assert_eq!(format_eta_secs(125), "2м 05с");
    }
}
