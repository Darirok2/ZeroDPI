//! Interactive user-friendly wizard mode (`zerodpi.exe` / `ZeroDPI.bat`),
//! while keeping every PRO CLI subcommand 100% non-interactive and intact.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use zerodpi_core::{
    AppConfig, AuditLogger, CacheStore, DomainStatus, DryRunEvaluator, EvolutionProgressEvent,
    ReportContext, ScanProgressEvent, TargetsConfig, append_local_youtube_ggc_targets,
    atomic_write, generate_html_report, run_evolution_with_progress, run_scan_with_progress,
    set_hub_auto_report,
};
use zerodpi_dns::{
    DnsProxyConfig, DnsProxyStats, DnsUpstreamKind, flush_system_dns_cache, run_dns_proxy,
};
use zerodpi_engine::{StrategyGenome, import_zapret_seeds};
use zerodpi_tgproxy::{
    TgProxyConfig, TgProxyStats, build_tg_socks_links, check_all_telegram_dcs, run_tg_proxy,
};

use crate::backup::{
    create_backup, execute_rollback, find_latest_original_zapret_backup, list_backups,
    load_backup_manifest,
};
use crate::hub_client;
use crate::progress::{
    EvolutionProgressPrinter, ScanProgressPrinter, status_inline_step, status_step_done,
};
use crate::updater::{self, RELEASES_LATEST_URL, UpdateStatus};
use crate::watcher::{WatchOptions, parse_duration_str, run_watch_loop};
use crate::win::ipc_pipe::IpcResponse;
use crate::win::net_watch::resolve_isp_profile_key;
use crate::win::process::{elevate_self_runas, find_running_processes, is_elevated_admin};
use crate::win::scm::{
    START_TYPE_AUTO, START_TYPE_MANUAL, ZAPRET_SERVICE_NAME, ZERODPI_SERVICE_NAME, delete_service,
    is_zapret_hijacked_by_zerodpi, query_service_running, read_service_registry_snapshot,
    service_exists, set_service_start_type, start_type_label_ru, stop_service,
};
use crate::win::uri::register_zerodpi_uri_scheme_hkcu;
use crate::{
    clean_domain_and_port, current_active_strategy_pair, print_dc_probe_table,
    print_evolution_summary, print_scan_report, run_apply_command, run_doctor_command,
    run_export_tunnel_command, run_import_sync_cli, run_live_evolution, run_relay_cli,
    run_reload_cli, run_router_cli, run_stats_cli, run_sync_qr_cli, run_test_domain_command,
};

pub async fn run_wizard(
    config_path: &Path,
    targets_path: &Path,
    status_only: bool,
    no_update_check: bool,
    no_elevate: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let mut app_cfg = AppConfig::load_or_default(config_path)?;
    let targets_cfg = TargetsConfig::load_or_default(targets_path)?;
    let resolved_targets = targets_cfg.resolved_targets(&app_cfg.zapret_dir);

    audit.info(
        "wizard",
        &format!(
            "opened status_only={status_only} no_update_check={no_update_check} no_elevate={no_elevate}"
        ),
    );

    if status_only {
        print_status_banner(&app_cfg, Path::new("backups"), None);
        print_menu(app_cfg.hub.auto_report);
        return Ok(());
    }

    if !no_elevate
        && !is_elevated_admin()
        && std::env::var("ZERODPI_NO_ELEVATE").as_deref() != Ok("1")
    {
        let args = build_elevated_wizard_args(config_path, targets_path, no_update_check);
        match elevate_self_runas(&args) {
            Ok(true) => {
                audit.info("wizard", "uac_auto_elevated");
                println!(
                    "Запрос прав Администратора (UAC) принят — открывается повышенное окно..."
                );
                return Ok(());
            }
            Ok(false) => {
                audit.warn("wizard", "uac_declined_fallback");
                println!(
                    "[Предупреждение] Права Администратора не получены — запуск в ограниченном режиме (диагностика / Telegram WS-Proxy доступны)."
                );
            }
            Err(err) => {
                audit.warn("wizard", &format!("uac_auto_elevate_err: {err:#}"));
                println!(
                    "[Предупреждение] Не удалось запросить права Администратора ({err:#}) — запуск в ограниченном режиме."
                );
            }
        }
    }

    let mut update_status = if !no_update_check && app_cfg.hub.check_updates {
        let st =
            updater::check_for_updates_with_hub(app_cfg.hub.url.as_deref(), Duration::from_secs(3))
                .await;
        match &st {
            UpdateStatus::UpdateAvailable {
                current, latest, ..
            } => {
                audit.info(
                    "update",
                    &format!("wizard_startup=available current={current} latest={latest}"),
                );
            }
            UpdateStatus::UpToDate { current, latest } => {
                audit.info(
                    "update",
                    &format!("wizard_startup=up_to_date current={current} latest={latest}"),
                );
            }
            UpdateStatus::Failed { error, .. } => {
                audit.warn("update", &format!("wizard_startup=failed err={error}"));
            }
        }
        Some(st)
    } else {
        None
    };

    loop {
        println!();
        print_status_banner(&app_cfg, Path::new("backups"), update_status.as_ref());
        print_menu(app_cfg.hub.auto_report);

        let input = prompt_line("Выберите действие [0-9, I, D, T, U]: ")?;
        if is_import_shortcut(&input) {
            audit.info("wizard", "menu_choice=import");
            if let Err(err) = handle_import_share_code(&app_cfg, audit).await {
                audit.error("wizard", &format!("import_err: {err:#}"));
                eprintln!("\n[Ошибка импорта] {err:#}");
            }
            continue;
        }
        if is_tools_shortcut(&input) {
            audit.info("wizard", "menu_choice=tools");
            if let Err(err) = handle_tools_submenu(&app_cfg, audit).await {
                audit.error("wizard", &format!("tools_err: {err:#}"));
                eprintln!("\n[Ошибка] {err:#}");
            }
            continue;
        }
        if is_tgproxy_shortcut(&input) {
            audit.info("wizard", "menu_choice=tg_proxy");
            if let Err(err) = handle_tgproxy_submenu(audit).await {
                audit.error("wizard", &format!("tgproxy_err: {err:#}"));
                eprintln!("\n[Ошибка Telegram WS-Proxy] {err:#}");
            }
            continue;
        }
        if is_update_shortcut(&input) {
            audit.info("wizard", "menu_choice=update");
            status_inline_step("\n[U] Проверка обновлений ZeroDPI (zerodpi.space / GitHub)...");
            let st = updater::check_for_updates_with_hub(
                app_cfg.hub.url.as_deref(),
                Duration::from_secs(6),
            )
            .await;
            let (is_available, open_url) = match &st {
                UpdateStatus::UpdateAvailable {
                    current,
                    latest,
                    release_url,
                } => {
                    status_step_done("НОВАЯ ВЕРСИЯ");
                    audit.info(
                        "update",
                        &format!("manual=available current={current} latest={latest}"),
                    );
                    println!(
                        "     Доступна новая версия ZeroDPI v{latest} (установлена v{current})!\n     URL: {release_url}"
                    );
                    (true, release_url.clone())
                }
                UpdateStatus::UpToDate { current, latest } => {
                    status_step_done("АКТУАЛЬНА");
                    audit.info(
                        "update",
                        &format!("manual=up_to_date current={current} latest={latest}"),
                    );
                    println!(
                        "     Установлена актуальная версия ZeroDPI v{current} (последний релиз: v{latest}).\n     Страница релизов: {RELEASES_LATEST_URL}"
                    );
                    (false, RELEASES_LATEST_URL.to_string())
                }
                UpdateStatus::Failed { current, error } => {
                    status_step_done("ОШИБКА");
                    audit.warn(
                        "update",
                        &format!("manual=failed current={current} err={error}"),
                    );
                    println!(
                        "     Не удалось проверить обновления для v{current}: {error}\n     Страница релизов: {RELEASES_LATEST_URL}"
                    );
                    (false, RELEASES_LATEST_URL.to_string())
                }
            };
            update_status = Some(st);
            if is_available {
                let apply_now = prompt_line(
                    "Скачать и безопасно установить обновление (SHA-256 + откат .bak)? [Y/n]: ",
                )?;
                if parse_yes_no(&apply_now, true) {
                    match updater::run_self_update(&app_cfg, true, true, false, audit).await {
                        Ok(()) => {
                            println!("Перезапустите ZeroDPI, чтобы запустить обновлённую версию.");
                            continue;
                        }
                        Err(err) => {
                            audit.error("update", &format!("wizard_self_update_err: {err:#}"));
                            eprintln!("[Ошибка обновления] {err:#}");
                        }
                    }
                }
            }
            let open = prompt_line("Открыть страницу релизов в браузере? [y/N]: ")?;
            if parse_yes_no(&open, false) {
                if is_safe_release_url(&open_url, app_cfg.hub.url.as_deref()) {
                    let _ = crate::win::process::open_shell_target(std::ffi::OsStr::new(&open_url));
                } else {
                    audit.warn("update", "blocked_unsafe_release_url");
                    eprintln!("Отклонено открытие небезопасного URL обновления.");
                }
            }
            continue;
        }
        let Some(choice) = parse_menu_choice(&input) else {
            println!("Неизвестный пункт '{input}'. Введите 0-9, I, D, T или U.");
            continue;
        };

        audit.info("wizard", &format!("menu_choice={choice}"));

        match choice {
            0 => {
                println!("Выход из ZeroDPI.");
                break;
            }
            1 => {
                println!(
                    "\n[1] Запуск диагностики (YouTube, GGC, Discord, STUN, Cloudflare) поверх текущей службы..."
                );
                let mut scan_targets = resolved_targets.clone();
                append_local_youtube_ggc_targets(&mut scan_targets, &app_cfg, Some(audit)).await;
                let mut printer = ScanProgressPrinter::new_full();
                let mut cb = |ev: ScanProgressEvent<'_>| printer.on_event(ev);
                let report = run_scan_with_progress(
                    &app_cfg,
                    &scan_targets,
                    0,
                    None,
                    Some(2),
                    Some(audit),
                    None,
                    Some(&mut cb),
                )
                .await;
                printer.finish();
                println!();
                print_scan_report(&report, &app_cfg, 2);
                print_friendly_scan_hint(&report);
                let (s_name, s_hash) = current_active_strategy_pair();
                hub_client::maybe_auto_report_scan(
                    &report,
                    "auto_scan",
                    &s_name,
                    &s_hash,
                    &app_cfg,
                    false,
                    false,
                    audit,
                )
                .await;
            }
            2 => match handle_guided_evolve(&app_cfg, &resolved_targets, audit).await {
                Ok(true) => break,
                Ok(false) => {}
                Err(err) => {
                    audit.error("wizard", &format!("evolve_err: {err:#}"));
                    eprintln!("\n[Ошибка] {err:#}");
                }
            },
            3 => {
                if let Err(err) = handle_pick_and_apply(&app_cfg, audit).await {
                    audit.error("wizard", &format!("apply_err: {err:#}"));
                    eprintln!("\n[Ошибка] {err:#}");
                }
            }
            4 => {
                if let Err(err) = handle_guided_rollback(audit) {
                    audit.error("wizard", &format!("rollback_err: {err:#}"));
                    eprintln!("\n[Ошибка] {err:#}");
                }
            }
            5 => {
                if let Err(err) = handle_guided_watch(&app_cfg, &resolved_targets, audit).await {
                    audit.error("wizard", &format!("watch_err: {err:#}"));
                    eprintln!("\n[Ошибка] {err:#}");
                }
            }
            6 => {
                if let Err(err) = handle_report_and_open(&app_cfg, audit).await {
                    audit.error("wizard", &format!("report_err: {err:#}"));
                    eprintln!("\n[Ошибка] {err:#}");
                }
            }
            7 => {
                status_inline_step("\n[7] Создание резервной копии настроек zapret...");
                match create_backup(
                    &app_cfg.zapret_dir,
                    Path::new("backups"),
                    "zapret",
                    Some(audit),
                ) {
                    Ok(bdir) => match load_backup_manifest(&bdir) {
                        Ok(m) => {
                            status_step_done("OK");
                            println!(
                                "     Папка: {}\n     Файлов .bat/.cmd: {}, списков: {}, служба: {:?}",
                                bdir.display(),
                                m.bat_files.len(),
                                m.list_files.len(),
                                m.service_snapshot.strategy_tag
                            );
                        }
                        Err(err) => {
                            status_step_done("FAIL");
                            eprintln!("\n[Ошибка] {err:#}");
                        }
                    },
                    Err(err) => {
                        status_step_done("FAIL");
                        audit.error("wizard", &format!("backup_err: {err:#}"));
                        eprintln!("\n[Ошибка] {err:#}");
                    }
                }
            }
            8 => {
                println!("\n{}", format_pro_cheatsheet());
            }
            9 => {
                let next_val = !app_cfg.hub.auto_report;
                match set_hub_auto_report(config_path, next_val) {
                    Ok(()) => {
                        app_cfg.hub.auto_report = next_val;
                        audit.info("wizard", &format!("hub_auto_report={next_val}"));
                        println!(
                            "\n[OK] Автоотправка диагностик и стратегий на Hub: {}",
                            if next_val {
                                "ВКЛЮЧЕНА"
                            } else {
                                "ВЫКЛЮЧЕНА"
                            }
                        );
                    }
                    Err(err) => {
                        audit.error("wizard", &format!("hub_toggle_err: {err:#}"));
                        eprintln!("\n[Ошибка] Не удалось сохранить config.yaml: {err:#}");
                    }
                }
            }
            _ => {
                println!("Неизвестный пункт. Введите 0-9.");
            }
        }
    }

    Ok(())
}

fn print_status_banner(
    app_cfg: &AppConfig,
    backups_dir: &Path,
    update_status: Option<&UpdateStatus>,
) {
    let zd_exists = service_exists(ZERODPI_SERVICE_NAME);
    let zd_running = query_service_running(ZERODPI_SERVICE_NAME).unwrap_or(false);
    let zd_snap = read_service_registry_snapshot(ZERODPI_SERVICE_NAME).ok();
    let zd_strategy = zd_snap
        .as_ref()
        .and_then(|s| s.strategy_tag.as_deref())
        .unwrap_or("не задана");
    let zd_start = zd_snap
        .as_ref()
        .map(|s| start_type_label_ru(s.start_type))
        .unwrap_or("-");

    let zapret_exists = service_exists(ZAPRET_SERVICE_NAME);
    let snap = if zapret_exists {
        read_service_registry_snapshot(ZAPRET_SERVICE_NAME).ok()
    } else {
        None
    };
    let svc_running = zapret_exists && query_service_running(ZAPRET_SERVICE_NAME).unwrap_or(false);
    let zap_start = snap
        .as_ref()
        .map(|s| start_type_label_ru(s.start_type))
        .unwrap_or("-");
    let hijacked = is_zapret_hijacked_by_zerodpi();
    let strategy = snap
        .as_ref()
        .and_then(|s| s.strategy_tag.as_deref())
        .unwrap_or("не определена");
    let admin = is_elevated_admin();
    let games = find_running_processes(&app_cfg.safety.blocked_game_processes);

    let latest_backup = list_backups(backups_dir)
        .ok()
        .and_then(|v| v.into_iter().next())
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "нет".to_string());

    let best_cached = CacheStore::open(&app_cfg.storage.cache_db_path)
        .ok()
        .and_then(|store| {
            let isp_key = resolve_preferred_isp_sync(&store);
            store
                .top_strategies_for_profile(&isp_key, 1)
                .ok()
                .and_then(|v| v.into_iter().next())
                .map(|r| {
                    let h: String = r.genome_hash.chars().take(12).collect();
                    format!(
                        "{} (fitness={:.4}, {h}) [{isp_key}]",
                        r.genome.name, r.fitness
                    )
                })
        })
        .unwrap_or_else(|| "кэш пока пуст".to_string());

    println!("========================================================================");
    println!(
        "  ZeroDPI v{} — Умный подбор и самовосстановление обхода DPI",
        env!("CARGO_PKG_VERSION")
    );
    println!("========================================================================");
    if zd_exists {
        println!(
            "  Служба ZeroDPI: {} ({}) | Стратегия: {}",
            if zd_running {
                "РАБОТАЕТ"
            } else {
                "ОСТАНОВЛЕНА"
            },
            zd_start,
            zd_strategy
        );
    } else {
        println!("  Служба ZeroDPI: Не установлена (отдельная служба создаётся в [3])");
    }
    if zapret_exists {
        let zap_note = if hijacked {
            " [переключена ранее; авто-восстановится в winws при [3]/[4]]"
        } else {
            ""
        };
        println!(
            "  Служба zapret : {} ({}) | Стратегия: {}{}",
            if svc_running {
                "РАБОТАЕТ"
            } else {
                "ОСТАНОВЛЕНА"
            },
            zap_start,
            strategy,
            zap_note
        );
    } else {
        println!("  Служба zapret : Не установлена (автономный режим ZeroDPI)");
    }
    println!(
        "  Папка zapret  : {} ({})",
        app_cfg.zapret_dir.display(),
        app_cfg.zapret_dir_source.label_ru()
    );
    println!(
        "  Права Админа  : {}",
        if admin {
            "Да (доступны пауза служб, WinDivert и установка ZeroDPI)"
        } else {
            "Нет (доступны диагностика, бэкап, dry-run и отчёты)"
        }
    );
    println!(
        "  Игры (Riot)   : {}",
        if games.is_empty() {
            format!(
                "Чисто (GameFilter={} зафиксирован)",
                app_cfg.safety.game_filter_locked_port
            )
        } else {
            format!("ЗАПУЩЕНА ({}) — поиск заблокирован", games.join(", "))
        }
    );
    let hub_url = hub_client::resolve_hub_url_with_cfg(None, app_cfg.hub.url.as_deref());
    println!("  Последний бэкап: {}", latest_backup);
    println!("  Лучшая в кэше : {}", best_cached);
    println!(
        "  Отчёты на Hub : {}",
        if app_cfg.hub.auto_report {
            format!("ВКЛ (авто) | {hub_url}")
        } else {
            "ВЫКЛ ([9] чтобы включить)".to_string()
        }
    );
    let update_line = match update_status {
        Some(UpdateStatus::UpdateAvailable {
            current, latest, ..
        }) => {
            format!("ДОСТУПНА v{latest} (текущая v{current}) — нажмите [U]")
        }
        Some(UpdateStatus::UpToDate { current, .. }) => format!("Актуальна (v{current})"),
        Some(UpdateStatus::Failed { .. }) | None => "не проверено ([U] — проверить)".to_string(),
    };
    println!("  Обновление    : {}", update_line);
    println!("------------------------------------------------------------------------");
}

fn print_menu(auto_report: bool) {
    println!("  [1] Быстрая диагностика (проверить YouTube, Discord, Cloudflare)");
    println!("  [2] Автоподбор лучшего обхода (пауза активной службы -> поиск -> возврат)");
    println!("  [3] Установить/обновить службу ZeroDPI со стратегией из Топ-5");
    println!("  [4] Остановить/удалить ZeroDPI и вернуть оригинальный zapret (Rollback)");
    println!("  [5] Запустить фоновый мониторинг и самовосстановление (Watch)");
    println!("  [6] Сгенерировать и открыть HTML-отчёт");
    println!("  [7] Сделать резервную копию настроек zapret (Backup)");
    println!("  [8] PRO-режим (справка по всем консольным командам)");
    println!(
        "  [9] Автоотправка отчётов на Hub: {} (переключить)",
        if auto_report { "ВКЛ" } else { "ВЫКЛ" }
    );
    println!("  [I] Импортировать стратегию от друга / с сайта (zdpi1:...)");
    println!("  [D] Инструменты: Doctor, тест сайта, свои списки, экспорт в Happ");
    println!("  [T] Telegram WS-Proxy (встроенный SOCKS5 -> WebSocket без прав админа)");
    println!("  [U] Проверить обновления / открыть страницу скачивания");
    println!("  [0] Выход");
    println!("------------------------------------------------------------------------");
}

fn print_friendly_scan_hint(report: &zerodpi_core::ScanReport) {
    let dpi_blocked: Vec<&str> = report
        .domains
        .iter()
        .filter(|d| {
            matches!(
                d.status,
                DomainStatus::DpiBlocked | DomainStatus::Freeze16Kb | DomainStatus::PartialBypass
            )
        })
        .map(|d| d.host.as_str())
        .collect();
    let other_issues: Vec<(&str, &str)> = report
        .domains
        .iter()
        .filter(|d| {
            matches!(
                d.status,
                DomainStatus::DnsError
                    | DomainStatus::DnsSpoofed
                    | DomainStatus::ConnRefused
                    | DomainStatus::BrokenIpv6
                    | DomainStatus::MtuBlackhole
                    | DomainStatus::WhitelistSuspected
            )
        })
        .map(|d| (d.host.as_str(), d.status.diagnosis_ru()))
        .collect();

    println!();
    if let Some(mbps) = report.avg_throughput_mbps {
        println!("[Скорость] Средняя измеренная скорость загрузки: {mbps:.2} Мбит/с");
    }
    if report.broken_ipv6_detected {
        println!("[IPv6] Обнаружен сломанный IPv6 у провайдера — трафик переключён на IPv4.");
    }
    if report.whitelist_suspected {
        println!(
            "[Внимание] Подозрение на режим белых списков: Cloudflare и зарубежные узлы недоступны (релей WS не поможет)."
        );
    }
    if dpi_blocked.is_empty() && other_issues.is_empty() && report.needs_tunnel.is_empty() {
        println!("[Итог] Все проверенные домены открываются стабильно.");
    } else {
        if !dpi_blocked.is_empty() {
            println!(
                "[Итог] Проблемы DPI обнаружены на: {}. Рекомендуется пункт [2] (Автоподбор).",
                dpi_blocked.join(", ")
            );
        }
        for (host, reason) in other_issues {
            println!("[Диагноз] {host}: {reason}");
        }
        if !report.needs_tunnel.is_empty() {
            println!(
                "[Внимание] Эти домены заблокированы по IP (DPI-обход не поможет, нужен релей/VPN): {}",
                report.needs_tunnel.join(", ")
            );
        }
    }
}

async fn handle_guided_evolve(
    app_cfg: &AppConfig,
    resolved_targets: &[zerodpi_core::TargetSpec],
    audit: &AuditLogger,
) -> Result<bool> {
    let running_games = find_running_processes(&app_cfg.safety.blocked_game_processes);
    if !running_games.is_empty() {
        println!(
            "\n[Стоп] Сейчас запущена игра ({}). Закройте её перед запуском подбора стратегий.",
            running_games.join(", ")
        );
        return Ok(false);
    }

    if !is_elevated_admin() {
        println!("\n[Требуются права Администратора]");
        println!(
            "Чтобы временно приостановить службу `zapret` и перебирать стратегии через WinDivert, нужны права Администратора."
        );
        println!("  [1] Перезапустить ZeroDPI от имени Администратора");
        println!("  [2] Запустить безопасную симуляцию (--dry-run) без остановки zapret");
        println!("  [0] Назад в меню");

        let sub = prompt_line("Выбор [0-2]: ")?;
        match sub.trim() {
            "1" => return relaunch_as_admin(audit),
            "2" => {
                let store = CacheStore::open(&app_cfg.storage.cache_db_path)?;
                let mut eval = DryRunEvaluator::new(app_cfg.clone());
                let mut printer = EvolutionProgressPrinter::new(None);
                let mut cb = |ev: EvolutionProgressEvent<'_>| printer.on_event(ev);
                let summary = run_evolution_with_progress(
                    app_cfg,
                    resolved_targets,
                    &store,
                    &mut eval,
                    "dryrun-sim",
                    Some(24),
                    Some(6),
                    None,
                    Some(audit),
                    None,
                    Some(&mut cb),
                )?;
                println!();
                print_evolution_summary(&summary, &store, &app_cfg.storage.cache_db_path);
                return Ok(false);
            }
            _ => return Ok(false),
        }
    }

    println!("\n[План безопасного автоподбора]");
    println!("  1. Создаётся полный бэкап текущего `zapret` в backups\\.");
    println!("  2. Запускается сторож (__watchdog) и активная служба ставится на паузу.");
    println!(
        "  3. Эволюция перебирает стратегии через WinDivert (0 мс hot-swap, игры и Happ не трогаются)."
    );
    println!("  4. По завершении (или при Ctrl+C) исходная служба автоматически возвращается.");
    println!("  5. Ничего не применяется к системе без вашего отдельного подтверждения.");

    let confirm = prompt_line("Начать поиск? [Y/n]: ")?;
    if !parse_yes_no(&confirm, true) {
        println!("Отменено. Службы не трогались.");
        return Ok(false);
    }

    println!("Выберите глубину поиска:");
    println!("  [1] Быстрый (популяция 16, 4 поколения)");
    println!("  [2] Полный  (популяция 24, 8 поколений)");
    let mode = prompt_line("Режим [1-2, Enter=1]: ")?;
    let (pop, gens) = if mode.trim() == "2" {
        (Some(24), Some(8))
    } else {
        (Some(16), Some(4))
    };

    let store = CacheStore::open(&app_cfg.storage.cache_db_path)?;
    run_live_evolution(
        app_cfg,
        resolved_targets,
        &store,
        pop,
        gens,
        None,
        None,
        false,
        false,
        audit,
    )
    .await?;

    let isp_key = resolve_isp_profile_key(&app_cfg.storage, None).await;
    if let Ok(top) = store.top_strategies_for_profile(&isp_key, 1)
        && let Some(best) = top.first()
    {
        let hash12: String = best.genome_hash.chars().take(12).collect();
        let ans = prompt_line(&format!(
            "\nУстановить отдельную службу ZeroDPI со стратегией `{}` ({hash12}, fitness={:.4})? Оригинальный zapret не будет перезаписан. [Y/n]: ",
            best.genome.name, best.fitness
        ))?;
        if parse_yes_no(&ans, true) {
            prompt_zapret_action_and_apply(app_cfg, &hash12, audit).await?;
        } else {
            println!(
                "Службы оставлены без изменений. Позже можно установить через пункт [3] или `zerodpi apply {hash12} --apply`."
            );
        }
    }

    Ok(false)
}

async fn prompt_zapret_action_and_apply(
    app_cfg: &AppConfig,
    hash12: &str,
    audit: &AuditLogger,
) -> Result<()> {
    let zapret_installed = service_exists(ZAPRET_SERVICE_NAME);
    let zapret_running =
        zapret_installed && query_service_running(ZAPRET_SERVICE_NAME).unwrap_or(false);
    let zapret_autostart = zapret_installed
        && read_service_registry_snapshot(ZAPRET_SERVICE_NAME)
            .map(|s| s.start_type == START_TYPE_AUTO)
            .unwrap_or(false);
    let hijacked = zapret_installed && is_zapret_hijacked_by_zerodpi();

    let stop_zapret = if zapret_installed && (zapret_running || zapret_autostart || hijacked) {
        println!("\nОригинальная служба `zapret` сейчас активна или стоит в автозапуске.");
        println!("Чтобы два WinDivert-движка не конфликтовали друг с другом, выберите действие:");
        println!(
            "  [1] Остановить zapret (перевести в ручной запуск) и запустить отдельную службу ZeroDPI (Рекомендуется)"
        );
        println!("  [2] Не трогать zapret (оставить как есть) и запустить ZeroDPI поверх");
        println!("  [0] Отмена");
        let choice = prompt_line("Выбор [0-2, Enter=1]: ")?;
        match choice.trim() {
            "" | "1" => true,
            "2" => false,
            _ => {
                println!("Отменено.");
                return Ok(());
            }
        }
    } else {
        false
    };

    let auto_ans = prompt_line("Включить автозапуск службы ZeroDPI при старте Windows? [Y/n]: ")?;
    let autostart = parse_yes_no(&auto_ans, true);

    run_apply_command(
        app_cfg,
        &app_cfg.storage.cache_db_path,
        Path::new("backups"),
        hash12,
        true,
        false,
        Some(stop_zapret),
        autostart,
        audit,
    )
    .await
}

fn resolve_preferred_isp_sync(store: &CacheStore) -> String {
    if let Ok(Some(real_isp)) = store.latest_real_isp_key() {
        return real_isp;
    }
    "dryrun-sim".to_string()
}

async fn resolve_preferred_isp(store: &CacheStore, app_cfg: &AppConfig) -> String {
    if let Ok(Some(real_isp)) = store.latest_real_isp_key() {
        return real_isp;
    }
    if let Ok(top) = store.top_strategies("dryrun-sim", 1)
        && !top.is_empty()
    {
        return "dryrun-sim".to_string();
    }
    resolve_isp_profile_key(&app_cfg.storage, None).await
}

async fn handle_pick_and_apply(app_cfg: &AppConfig, audit: &AuditLogger) -> Result<()> {
    let store = CacheStore::open(&app_cfg.storage.cache_db_path)?;
    let isp_key = resolve_preferred_isp(&store, app_cfg).await;

    let top5 = store.top_strategies_for_profile(&isp_key, 5)?;
    let (chosen_name, hash12) = if top5.is_empty() {
        let lib = import_zapret_seeds(&app_cfg.zapret_dir)?;
        let preview: Vec<_> = lib.genomes.into_iter().take(10).collect();
        if preview.is_empty() {
            println!("\nНе найдены стратегии для установки.");
            return Ok(());
        }
        println!("\n=== Кэш пуст — выберите стартовую/встроенную стратегию ===");
        for (i, g) in preview.iter().enumerate() {
            let h12: String = g.canonical_hash().chars().take(12).collect();
            println!(
                "  [{}] {} | веток={} | сложность={} | {h12}",
                i + 1,
                g.name,
                g.branches.len(),
                g.complexity_score()
            );
        }
        println!("  [0] Назад");

        let pick = prompt_line(&format!("Выберите номер стратегии [0-{}]: ", preview.len()))?;
        let Ok(num) = pick.trim().parse::<usize>() else {
            return Ok(());
        };
        if num == 0 || num > preview.len() {
            return Ok(());
        }
        let chosen = &preview[num - 1];
        (
            chosen.name.clone(),
            chosen.canonical_hash().chars().take(12).collect::<String>(),
        )
    } else {
        println!("\n=== Топ-5 стратегий в кэше (ISP: {isp_key}) ===");
        for (i, item) in top5.iter().enumerate() {
            let h12: String = item.genome_hash.chars().take(12).collect();
            println!(
                "  [{}] {} | fitness={:.4} | успех={:.1}% | сложность={} | {h12}",
                i + 1,
                item.genome.name,
                item.fitness,
                item.success_ratio * 100.0,
                item.complexity
            );
        }
        println!("  [0] Назад");

        let pick = prompt_line("Выберите номер стратегии [0-5]: ")?;
        let Ok(num) = pick.trim().parse::<usize>() else {
            return Ok(());
        };
        if num == 0 || num > top5.len() {
            return Ok(());
        }

        let chosen = &top5[num - 1];
        (
            chosen.genome.name.clone(),
            chosen.genome_hash.chars().take(12).collect::<String>(),
        )
    };

    if !is_elevated_admin() {
        println!("\nНет прав Администратора — показываю только предпросмотр (--dry-run):");
        run_apply_command(
            app_cfg,
            &app_cfg.storage.cache_db_path,
            Path::new("backups"),
            &hash12,
            false,
            true,
            None,
            true,
            audit,
        )
        .await?;
        return Ok(());
    }

    let ans = prompt_line(&format!(
        "Установить отдельную службу ZeroDPI со стратегией `{}` ({hash12})? [Y/n]: ",
        chosen_name
    ))?;
    if parse_yes_no(&ans, true) {
        prompt_zapret_action_and_apply(app_cfg, &hash12, audit).await?;
    } else {
        println!("Отменено.");
    }
    Ok(())
}

fn handle_guided_rollback(audit: &AuditLogger) -> Result<()> {
    let backups_root = Path::new("backups");
    let target_backup = if let Some(orig) = find_latest_original_zapret_backup(backups_root)? {
        Some(orig)
    } else {
        list_backups(backups_root)?.into_iter().next()
    };

    let Some(backup_dir) = target_backup else {
        if !service_exists(ZERODPI_SERVICE_NAME) {
            println!("\nБэкапы в `backups/` и отдельная служба ZeroDPI не найдены.");
            return Ok(());
        }
        if !is_elevated_admin() {
            println!("\nДля управления службой ZeroDPI запустите ZeroDPI от имени Администратора.");
            return Ok(());
        }
        println!("\nОригинальный zapret отсутствует; управление отдельной службой ZeroDPI:");
        println!("  [1] Остановить службу ZeroDPI (перевести в ручной запуск)");
        println!("  [2] Полностью удалить службу ZeroDPI");
        println!("  [0] Назад");
        let choice = prompt_line("Выбор [0-2]: ")?;
        match choice.trim() {
            "1" => {
                let _ = stop_service(ZERODPI_SERVICE_NAME, std::time::Duration::from_secs(15));
                let _ = set_service_start_type(ZERODPI_SERVICE_NAME, START_TYPE_MANUAL);
                audit.info("rollback", "stopped ZeroDPI service (autonomous mode)");
                println!("[OK] Служба ZeroDPI остановлена и переведена в ручной запуск.");
            }
            "2" => {
                delete_service(ZERODPI_SERVICE_NAME)?;
                audit.info("rollback", "deleted ZeroDPI service (autonomous mode)");
                println!("[OK] Служба ZeroDPI полностью удалена.");
            }
            _ => println!("Отменено."),
        }
        return Ok(());
    };

    let manifest = load_backup_manifest(&backup_dir)?;
    println!(
        "\nЦелевой бэкап: {} | Служба: {} | Стратегия: {:?}",
        manifest.timestamp,
        manifest.service_snapshot.service_name,
        manifest.service_snapshot.strategy_tag
    );

    if !is_elevated_admin() {
        println!("Нет прав Администратора — выполняю безопасную проверку (--dry-run):");
        execute_rollback(
            backups_root,
            Some(&manifest.timestamp),
            true,
            false,
            Some(audit),
        )?;
        println!(
            "Проверка пройдена. Для реального отката запустите ZeroDPI от имени Администратора."
        );
        return Ok(());
    }

    println!("Выберите действие:");
    println!("  [1] Остановить ZeroDPI (перевести в ручной запуск) и вернуть оригинальный zapret");
    println!("  [2] Полностью удалить службу ZeroDPI и вернуть оригинальный zapret");
    println!("  [0] Назад");
    let choice = prompt_line("Выбор [0-2]: ")?;
    match choice.trim() {
        "1" => {
            let m = execute_rollback(
                backups_root,
                Some(&manifest.timestamp),
                false,
                false,
                Some(audit),
            )?;
            println!(
                "[OK] Служба ZeroDPI остановлена, `{}` восстановлен к {:?}.",
                m.service_snapshot.service_name, m.service_snapshot.strategy_tag
            );
        }
        "2" => {
            let m = execute_rollback(
                backups_root,
                Some(&manifest.timestamp),
                false,
                true,
                Some(audit),
            )?;
            println!(
                "[OK] Служба ZeroDPI удалена, `{}` восстановлен к {:?}.",
                m.service_snapshot.service_name, m.service_snapshot.strategy_tag
            );
        }
        _ => {
            println!("Откат отменён.");
        }
    }
    Ok(())
}

async fn handle_guided_watch(
    app_cfg: &AppConfig,
    resolved_targets: &[zerodpi_core::TargetSpec],
    audit: &AuditLogger,
) -> Result<()> {
    let interval_raw = prompt_line("\nИнтервал проверки [Enter = 20m]: ")?;
    let interval_str = if interval_raw.trim().is_empty() {
        "20m"
    } else {
        interval_raw.trim()
    };
    let interval = parse_duration_str(interval_str)?;

    println!("Запуск мониторинга каждые {interval_str}. Нажмите Ctrl+C для возврата/выхода.");
    let opts = WatchOptions {
        interval,
        threshold: 0.75,
        consecutive_limit: 2,
        once: false,
        dry_run: !is_elevated_admin(),
        isp_override: None,
        db_path: app_cfg.storage.cache_db_path.clone(),
        profile_ttl: Duration::from_secs(hub_client::DEFAULT_HUB_PROFILE_TTL_SECS as u64),
        probation_checks: 3,
        probation_interval: Duration::from_secs(45),
        lease_path: PathBuf::from("data/hub_profile_lease.json"),
    };
    run_watch_loop(app_cfg, resolved_targets, opts, audit).await
}

async fn handle_report_and_open(app_cfg: &AppConfig, audit: &AuditLogger) -> Result<()> {
    let store = CacheStore::open(&app_cfg.storage.cache_db_path)?;
    let isp_key = resolve_preferred_isp(&store, app_cfg).await;
    let (active_svc, active_strategy, running) =
        if query_service_running(ZERODPI_SERVICE_NAME).unwrap_or(false) {
            let s = read_service_registry_snapshot(ZERODPI_SERVICE_NAME).ok();
            let tag = s
                .as_ref()
                .and_then(|x| x.strategy_tag.clone())
                .unwrap_or_else(|| "zerodpi".to_string());
            (ZERODPI_SERVICE_NAME, tag, true)
        } else {
            let s = read_service_registry_snapshot(ZAPRET_SERVICE_NAME).ok();
            let tag = s
                .as_ref()
                .and_then(|x| x.strategy_tag.clone())
                .unwrap_or_else(|| "unknown".to_string());
            let r = query_service_running(ZAPRET_SERVICE_NAME).unwrap_or(false);
            (ZAPRET_SERVICE_NAME, tag, r)
        };
    let out = PathBuf::from("data/report.html");

    let ctx = ReportContext {
        app_cfg,
        store: &store,
        isp_key: &isp_key,
        active_service_name: active_svc,
        active_strategy_name: &active_strategy,
        active_service_running: running,
        latest_scan: None,
    };
    status_inline_step("\n[6] Генерация HTML-отчёта...");
    generate_html_report(&ctx, &out)?;
    status_step_done("OK");
    audit.info(
        "wizard",
        &format!("report_generated path={}", out.display()),
    );
    println!("Отчёт сохранён: {}", out.display());
    if app_cfg.hub.auto_report
        && let Ok(top) = store.top_strategies_for_profile(&isp_key, 1)
        && let Some(best) = top.first()
        && !best.report.domains.is_empty()
    {
        hub_client::maybe_auto_report_scan(
            &best.report,
            "manual_report",
            &active_strategy,
            &best.genome_hash,
            app_cfg,
            false,
            false,
            audit,
        )
        .await;
    }

    let open = prompt_line("Открыть отчёт в браузере? [Y/n]: ")?;
    if parse_yes_no(&open, true) {
        let _ = crate::win::process::open_shell_target(out.as_os_str());
    }
    Ok(())
}

pub(crate) fn is_safe_release_url(url: &str, configured_hub: Option<&str>) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '&' | '|' | '^' | '%' | '<' | '>' | '\\' | '`'
                )
        })
    {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if host == "github.com" || host == "zerodpi.space" || host.ends_with(".zerodpi.space") {
        return true;
    }
    if let Some(hub) = configured_hub
        && let Some(hub_rest) = hub.trim().strip_prefix("https://")
    {
        let hub_host = hub_rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !hub_host.is_empty() && host == hub_host {
            return true;
        }
    }
    false
}

fn quote_win_arg(arg: &str) -> String {
    if arg.is_empty() || arg.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"') {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

pub(crate) fn build_elevated_wizard_args(
    config_path: &Path,
    targets_path: &Path,
    no_update_check: bool,
) -> String {
    let mut args = String::from("wizard --no-elevate");
    if no_update_check {
        args.push_str(" --no-update-check");
    }
    if config_path != Path::new("config.yaml") {
        args.push_str(" --config ");
        args.push_str(&quote_win_arg(&config_path.to_string_lossy()));
    }
    if targets_path != Path::new("targets.yaml") {
        args.push_str(" --targets ");
        args.push_str(&quote_win_arg(&targets_path.to_string_lossy()));
    }
    args
}

fn relaunch_as_admin(audit: &AuditLogger) -> Result<bool> {
    match elevate_self_runas("wizard --no-elevate")? {
        true => {
            audit.info("wizard", "relaunch_as_admin");
            println!("Запрос UAC отправлен — работа продолжится в новом окне Администратора.");
            Ok(true)
        }
        false => {
            audit.warn("wizard", "relaunch_as_admin_declined");
            println!("Запрос UAC отклонён пользователем.");
            Ok(false)
        }
    }
}

fn prompt_line(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    Ok(line.trim().to_string())
}

pub fn parse_yes_no(input: &str, default_yes: bool) -> bool {
    let s = input.trim().to_lowercase();
    if s.is_empty() {
        return default_yes;
    }
    matches!(s.as_str(), "y" | "yes" | "д" | "да" | "1" | "true")
}

pub fn parse_menu_choice(input: &str) -> Option<u8> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    s.parse::<u8>().ok().filter(|&n| n <= 9)
}

pub fn is_update_shortcut(input: &str) -> bool {
    matches!(input.trim(), "u" | "U" | "г" | "Г")
}

pub fn is_import_shortcut(input: &str) -> bool {
    matches!(input.trim(), "i" | "I" | "ш" | "Ш")
}

pub fn is_tools_shortcut(input: &str) -> bool {
    matches!(input.trim(), "d" | "D" | "в" | "В")
}

pub fn is_tgproxy_shortcut(input: &str) -> bool {
    matches!(input.trim(), "t" | "T" | "е" | "Е")
}

async fn start_interactive_tg_proxy(
    bind_str: &str,
    relay_url: Option<String>,
    audit: &AuditLogger,
) -> Result<()> {
    let bind_addr: std::net::SocketAddr = bind_str
        .parse()
        .map_err(|e| anyhow::anyhow!("Некорректный адрес '{bind_str}': {e}"))?;
    let (tg_link, https_link) = build_tg_socks_links(bind_addr);
    let config = TgProxyConfig {
        bind_addr,
        split_client_hello: true,
        relay_url: relay_url.clone(),
        ..TgProxyConfig::default()
    };
    let stats = Arc::new(TgProxyStats::default());
    let (tx, rx) = tokio::sync::watch::channel(false);

    println!("\n========================================================================");
    println!("  Telegram WebSocket Proxy запущен (без прав Администратора)");
    println!("  SOCKS5      : {bind_addr}");
    if let Some(ref r) = relay_url {
        println!("  Relay       : {r}");
    }
    println!("  Ссылка TG   : {tg_link}");
    println!("  Браузер TG  : {https_link}");
    println!("  Откройте ссылку в Telegram, затем нажмите Enter (или Ctrl+C) для остановки...");
    println!("========================================================================");
    audit.info("tg-proxy", &format!("wizard_started listen={bind_addr}"));

    let proxy_handle = tokio::spawn({
        let stats = stats.clone();
        async move { run_tg_proxy(config, stats, rx).await }
    });

    tokio::select! {
        _ = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            let _ = io::stdin().read_line(&mut line);
        }) => {}
        _ = tokio::signal::ctrl_c() => {}
    }

    let _ = tx.send(true);
    match proxy_handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err.into()),
        Err(join_err) => bail!("Задача tg-proxy завершилась с ошибкой: {join_err}"),
    }

    let snap = stats.snapshot();
    audit.info(
        "tg-proxy",
        &format!(
            "wizard_stopped total={} ws={} direct={} tx={} rx={}",
            snap.total_connections,
            snap.tg_ws_tunneled,
            snap.direct_passthrough,
            snap.bytes_tx,
            snap.bytes_rx
        ),
    );
    println!(
        "[OK] Telegram WS-Proxy остановлен (всего={}, ws={}, tx={}B, rx={}B).",
        snap.total_connections, snap.tg_ws_tunneled, snap.bytes_tx, snap.bytes_rx
    );
    Ok(())
}

async fn handle_tgproxy_submenu(audit: &AuditLogger) -> Result<()> {
    loop {
        println!("\n[T] Telegram WS-Proxy (встроенный чистый Rust SOCKS5 -> WebSocket)");
        println!("  [1] Проверить доступность Telegram WS DC1–DC5");
        println!("  [2] Запустить локальный прокси на 127.0.0.1:14443");
        println!("  [3] Запустить с кастомным портом / --relay (wss://...)");
        println!("  [0] Назад");
        let sub = prompt_line("Выбор [0-3]: ")?;
        match sub.trim() {
            "0" | "" => break,
            "1" => {
                println!("\nПроверка Telegram WS DC1-DC5 (до 4 сек)...");
                let res = check_all_telegram_dcs(4000, None).await;
                print_dc_probe_table(&res);
            }
            "2" => {
                start_interactive_tg_proxy("127.0.0.1:14443", None, audit).await?;
            }
            "3" => {
                let addr_in = prompt_line("Адрес SOCKS5 [Enter=127.0.0.1:14443]: ")?;
                let bind_str = if addr_in.trim().is_empty() {
                    "127.0.0.1:14443"
                } else {
                    addr_in.trim()
                };
                let relay_in = prompt_line("Relay URL (wss://..., Enter=пропустить): ")?;
                let relay = if relay_in.trim().is_empty() {
                    None
                } else {
                    Some(relay_in.trim().to_string())
                };
                start_interactive_tg_proxy(bind_str, relay, audit).await?;
            }
            other => println!("Неизвестный пункт '{other}'."),
        }
    }
    Ok(())
}

async fn handle_import_share_code(app_cfg: &AppConfig, audit: &AuditLogger) -> Result<()> {
    let raw = prompt_line("\nВставьте код стратегии (zdpi1:...): ")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        println!("Импорт отменён.");
        return Ok(());
    }
    let genome = StrategyGenome::from_share_code(trimmed)
        .map_err(|e| anyhow::anyhow!("Некорректный код стратегии: {e}"))?;
    let store = CacheStore::open(&app_cfg.storage.cache_db_path)?;
    store.upsert_strategy(&genome)?;
    let hash12: String = genome.canonical_hash().chars().take(12).collect();
    audit.info(
        "wizard_import",
        &format!("name={} hash={hash12}", genome.name),
    );
    println!(
        "\n[OK] Стратегия '{}' ({hash12}, веток: {}, сложность: {}) сохранена в кэш.",
        genome.name,
        genome.branches.len(),
        genome.complexity_score()
    );

    if is_elevated_admin() {
        let apply_now = prompt_line(&format!(
            "Установить/обновить службу ZeroDPI со стратегией '{}' прямо сейчас? [y/N]: ",
            genome.name
        ))?;
        if parse_yes_no(&apply_now, false) {
            run_apply_command(
                app_cfg,
                &app_cfg.storage.cache_db_path,
                Path::new("backups"),
                &hash12,
                true,
                false,
                None,
                true,
                audit,
            )
            .await?;
        }
    } else {
        println!(
            "Чтобы применить стратегию к системе, запустите ZeroDPI от Администратора (пункт [3] или `zerodpi apply {hash12} --apply`)."
        );
    }
    Ok(())
}

async fn handle_tools_submenu(app_cfg: &AppConfig, audit: &AuditLogger) -> Result<()> {
    loop {
        println!("\n--- Инструменты и обслуживание ---");
        println!("  [1] Doctor — диагностика конфликтов (zapret, WinDivert, Hub, игры)");
        println!("  [2] Проверить конкретный сайт (zerodpi test <домен>)");
        println!("  [3] Добавить сайт в свой список обхода (lists\\list-general-user.txt)");
        println!("  [4] Добавить сайт в исключения (lists\\list-exclude-user.txt)");
        println!("  [5] Экспорт заблокированных по IP (needs_tunnel) для Happ / sing-box");
        println!("  [6] Зарегистрировать ссылки zerodpi://import/... в Windows");
        println!("  [7] Локальный DoH/DoT DNS-резолвер (очистка Type 65 / ECH)");
        println!("  [8] Живая статистика службы (zerodpi stats)");
        println!("  [9] Hot-reload списков без перезапуска службы (zerodpi reload)");
        println!("  [10] Relay / LAN Proxy для IpBlocked и раздачи в Wi-Fi (zerodpi relay)");
        println!("  [11] Гибрид DPI + личный VPN (zerodpi router / sing-box)");
        println!("  [12] QR-синхронизация (ПК ↔ Android ↔ Роутер: экспорт и импорт)");
        println!("  [0] Назад в главное меню");
        let sub = prompt_line("Выбор [0-12]: ")?;
        match sub.trim() {
            "0" | "" => break,
            "1" => run_doctor_command(app_cfg, audit).await?,
            "2" => {
                let dom = prompt_line("Введите домен (например, twitch.tv): ")?;
                if !dom.trim().is_empty() {
                    run_test_domain_command(&dom, app_cfg, 2, audit).await?;
                }
            }
            "3" => {
                let dom = prompt_line("Добавить домен в list-general-user.txt: ")?;
                if !dom.trim().is_empty() {
                    let (clean_dom, _) = match clean_domain_and_port(&dom) {
                        Ok(pair) => pair,
                        Err(e) => {
                            println!("[ERR] {e}");
                            continue;
                        }
                    };
                    if zerodpi_engine::is_hard_protected_domain(&clean_dom) {
                        println!(
                            "[ERR] Домен {clean_dom} защищён Bank/Gov/Riot LOCK — добавление в обход запрещено."
                        );
                        continue;
                    }
                    let ipc_res = crate::win::ipc_pipe::send_ipc_request(
                        None,
                        &crate::win::ipc_pipe::IpcRequest::AddUserDomain {
                            domain: clean_dom.clone(),
                            exclude: false,
                        },
                        std::time::Duration::from_secs(3),
                    );
                    let local_changed = append_user_hostlist_domain(
                        &app_cfg.zapret_dir,
                        "list-general-user.txt",
                        &clean_dom,
                    )?;
                    match ipc_res {
                        Ok(crate::win::ipc_pipe::IpcResponse::DomainUpdated {
                            generation, ..
                        }) => {
                            println!(
                                "[OK] Домен {clean_dom} добавлен в службу ZeroDPI и применён (поколение #{generation})."
                            );
                        }
                        Ok(IpcResponse::Error { message }) => {
                            println!(
                                "[WARN] IPC отклонил домен ({message}); локальный файл updated={local_changed}."
                            );
                        }
                        _ => {
                            if local_changed {
                                println!(
                                    "[OK] Домен добавлен локально. При следующем запуске/перезапуске службы будет обходиться."
                                );
                            } else {
                                println!("[INFO] Этот домен уже есть в списке.");
                            }
                        }
                    }
                }
            }
            "4" => {
                let dom = prompt_line("Добавить домен в list-exclude-user.txt: ")?;
                if !dom.trim().is_empty() {
                    let (clean_dom, _) = match clean_domain_and_port(&dom) {
                        Ok(pair) => pair,
                        Err(e) => {
                            println!("[ERR] {e}");
                            continue;
                        }
                    };
                    let ipc_res = crate::win::ipc_pipe::send_ipc_request(
                        None,
                        &crate::win::ipc_pipe::IpcRequest::AddUserDomain {
                            domain: clean_dom.clone(),
                            exclude: true,
                        },
                        std::time::Duration::from_secs(3),
                    );
                    let local_changed = append_user_hostlist_domain(
                        &app_cfg.zapret_dir,
                        "list-exclude-user.txt",
                        &clean_dom,
                    )?;
                    match ipc_res {
                        Ok(crate::win::ipc_pipe::IpcResponse::DomainUpdated {
                            generation, ..
                        }) => {
                            println!(
                                "[OK] Домен {clean_dom} добавлен в исключения службы и применён (поколение #{generation})."
                            );
                        }
                        Ok(IpcResponse::Error { message }) => {
                            println!(
                                "[WARN] IPC отклонил домен ({message}); локальный файл updated={local_changed}."
                            );
                        }
                        _ => {
                            if local_changed {
                                println!("[OK] Домен добавлен в локальные исключения.");
                            } else {
                                println!("[INFO] Этот домен уже есть в исключениях.");
                            }
                        }
                    }
                }
            }
            "5" => {
                let fmt = prompt_line("Формат [happ / singbox / txt, Enter=happ]: ")?;
                let fmt_use = if fmt.trim().is_empty() {
                    "happ"
                } else {
                    fmt.trim()
                };
                run_export_tunnel_command(app_cfg, None, None, fmt_use, None)?;
            }
            "6" => {
                let exe = std::env::current_exe()?;
                register_zerodpi_uri_scheme_hkcu(&exe)?;
                audit.info("wizard", "registered_zerodpi_uri_scheme");
                println!(
                    "[OK] Ссылки zerodpi://import/... зарегистрированы для текущего пользователя (HKCU)."
                );
            }
            "7" => {
                start_interactive_dns_proxy(audit).await?;
            }
            "8" => {
                if let Err(err) = run_stats_cli(None, false) {
                    println!("[INFO] {err}");
                }
            }
            "9" => {
                if let Err(err) = run_reload_cli(None, false, audit) {
                    println!("[INFO] {err}");
                }
            }
            "10" => {
                let lan_in =
                    prompt_line("Разрешить подключения из локальной Wi-Fi сети (--lan)? [Y/n]: ")?;
                let lan_mode = parse_yes_no(&lan_in, true);
                let default_listen = if lan_mode {
                    "0.0.0.0:1088"
                } else {
                    "127.0.0.1:1088"
                };
                let listen_in =
                    prompt_line(&format!("Адрес SOCKS5/HTTP [Enter={default_listen}]: "))?;
                let listen = if listen_in.trim().is_empty() {
                    default_listen.to_string()
                } else {
                    listen_in.trim().to_string()
                };
                let relay_in =
                    prompt_line("URL релея (wss://..., Enter=только прямой LAN bypass): ")?;
                let fallback_in =
                    prompt_line("Резервный URL релея вне Cloudflare (wss://..., Enter=нет): ")?;
                let relay_url = if relay_in.trim().is_empty() {
                    None
                } else {
                    Some(relay_in.trim().to_string())
                };
                let fallback_url = if fallback_in.trim().is_empty() {
                    None
                } else {
                    Some(fallback_in.trim().to_string())
                };
                let (lan_user, lan_pass) = if lan_mode {
                    let u_in = prompt_line("Логин для LAN-подключений [Enter=zerodpi]: ")?;
                    let user = if u_in.trim().is_empty() {
                        "zerodpi".to_string()
                    } else {
                        u_in.trim().to_string()
                    };
                    let p_in =
                        prompt_line("Пароль для LAN-подключений (Enter=сгенерировать случайно): ")?;
                    let pass = if p_in.trim().is_empty() {
                        let generated: String = zerodpi_engine::generate_nonce_hex()
                            .chars()
                            .take(16)
                            .collect();
                        println!("[INFO] Сгенерирован LAN-пароль: {generated}");
                        generated
                    } else {
                        p_in.trim().to_string()
                    };
                    (Some(user), Some(pass))
                } else {
                    (None, None)
                };
                if let Err(err) = run_relay_cli(
                    app_cfg,
                    None,
                    &listen,
                    relay_url.as_deref(),
                    fallback_url.as_deref(),
                    None,
                    None,
                    &[],
                    lan_mode,
                    lan_user.as_deref(),
                    lan_pass.as_deref(),
                    true,
                    false,
                    audit,
                )
                .await
                {
                    println!("[INFO] {err}");
                }
            }
            "11" => {
                let listen_in =
                    prompt_line("Адрес локального гибридного роутера [Enter=127.0.0.1:1090]: ")?;
                let listen = if listen_in.trim().is_empty() {
                    "127.0.0.1:1090".to_string()
                } else {
                    listen_in.trim().to_string()
                };
                let vpn_in =
                    prompt_line("Личный VPN URI (vless:// / ss:// / WireGuard, Enter=нет): ")?;
                let socks_in = prompt_line(
                    "Локальный upstream SOCKS5/HTTP для VPN-полосы (напр. 127.0.0.1:10808, Enter=нет): ",
                )?;
                let tg_in =
                    prompt_line("Локальный TG WS-Proxy (напр. 127.0.0.1:14443, Enter=нет): ")?;
                let sb_in = prompt_line(
                    "Экспортировать sing-box JSON в файл вместо запуска (путь, Enter=запустить прокси): ",
                )?;
                let sb_path = if sb_in.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(sb_in.trim()))
                };
                if let Err(err) = run_router_cli(
                    app_cfg,
                    None,
                    &listen,
                    if vpn_in.trim().is_empty() {
                        None
                    } else {
                        Some(vpn_in.trim())
                    },
                    if socks_in.trim().is_empty() {
                        None
                    } else {
                        Some(socks_in.trim())
                    },
                    if tg_in.trim().is_empty() {
                        None
                    } else {
                        Some(tg_in.trim())
                    },
                    sb_path.as_deref(),
                    false,
                    audit,
                )
                .await
                {
                    println!("[INFO] {err}");
                }
            }
            "12" => {
                let mode = prompt_line(
                    "[1] Показать QR-код / zdpi-sync1 для телефона/роутера | [2] Импортировать zdpi-sync1: ",
                )?;
                if mode.trim() == "2" {
                    let raw = prompt_line("Вставьте код zdpi-sync1:...: ")?;
                    if !raw.trim().is_empty()
                        && let Err(err) =
                            run_import_sync_cli(app_cfg, None, raw.trim(), false, false, audit)
                                .await
                    {
                        println!("[INFO] {err}");
                    }
                } else {
                    let svg_in = prompt_line(
                        "Сохранить QR в SVG (путь, Enter=только показать в консоли): ",
                    )?;
                    let svg_path = if svg_in.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(svg_in.trim()))
                    };
                    if let Err(err) = run_sync_qr_cli(
                        app_cfg,
                        None,
                        None,
                        svg_path.as_deref(),
                        false,
                        false,
                        audit,
                    ) {
                        println!("[INFO] {err}");
                    }
                }
            }
            other => println!("Неизвестный пункт '{other}'."),
        }
    }
    Ok(())
}

async fn start_interactive_dns_proxy(audit: &AuditLogger) -> Result<()> {
    let bind_in = prompt_line("Локальный UDP адрес [Enter=127.0.0.1:5353]: ")?;
    let bind_str = if bind_in.trim().is_empty() {
        "127.0.0.1:5353"
    } else {
        bind_in.trim()
    };
    let bind_addr: std::net::SocketAddr = bind_str
        .parse()
        .map_err(|e| anyhow::anyhow!("Некорректный адрес '{bind_str}': {e}"))?;

    let flush_in = prompt_line("Сбросить системный кэш DNS (ipconfig /flushdns)? [Y/n]: ")?;
    if parse_yes_no(&flush_in, true)
        && let Ok(msg) = flush_system_dns_cache()
    {
        println!("[DNS] {msg}");
    }

    let cfg = DnsProxyConfig {
        bind_addr,
        upstreams: vec![
            DnsUpstreamKind::cloudflare_doh(),
            DnsUpstreamKind::google_doh(),
        ],
        block_type65_ech: true,
        ..DnsProxyConfig::default()
    };
    let stats = Arc::new(DnsProxyStats::default());
    let (tx, rx) = tokio::sync::watch::channel(false);

    println!("\n========================================================================");
    println!("  Локальный DoH DNS-резолвер запущен: {bind_addr} (Cloudflare + Google DoH)");
    println!("  Type 65 (HTTPS/ECH): блокируются (NODATA) для защиты десинхронизации SNI.");
    println!("  Важно: DoH/DoT лечит подмену DNS, но не обходит блокировки по IP.");
    println!("  Нажмите Enter (или Ctrl+C) для остановки...");
    println!("========================================================================");
    audit.info("dns-proxy", &format!("wizard_started listen={bind_addr}"));

    let handle = tokio::spawn({
        let stats = stats.clone();
        async move { run_dns_proxy(cfg, stats, rx).await }
    });

    tokio::select! {
        _ = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            let _ = io::stdin().read_line(&mut line);
        }) => {}
        _ = tokio::signal::ctrl_c() => {}
    }

    let _ = tx.send(true);
    match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err.into()),
        Err(join_err) => bail!("Задача dns-proxy завершилась с ошибкой: {join_err}"),
    }

    let snap = stats.snapshot();
    println!(
        "[OK] DoH DNS-резолвер остановлен (запросов={}, cache={}, type65={}, upstream_ok={}).",
        snap.queries_total, snap.cache_hits, snap.type65_blocked, snap.upstream_ok
    );
    Ok(())
}

/// Appends a cleaned domain to `zapret_dir/lists/<filename>` without duplicating or deleting existing entries.
pub fn append_user_hostlist_domain(
    zapret_dir: &Path,
    filename: &str,
    domain_raw: &str,
) -> Result<bool> {
    let (host, _) = clean_domain_and_port(domain_raw)?;
    if host.contains(char::is_whitespace) {
        bail!("Некорректное имя домена: '{host}'");
    }
    let lists_dir = zapret_dir.join("lists");
    fs::create_dir_all(&lists_dir)?;
    let path = lists_dir.join(filename);
    let existing = fs::read_to_string(&path).unwrap_or_default();
    if existing
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case(&host))
    {
        return Ok(false);
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&host);
    updated.push('\n');
    atomic_write(&path, updated.as_bytes())?;
    Ok(true)
}

pub fn format_pro_cheatsheet() -> &'static str {
    "=== ZeroDPI PRO CLI Режим ===\n\
     zerodpi scan [--iface system|direct] [--repeats 3] [--json] [--no-hub-report]\n\
     zerodpi fingerprint [--timeout-ms 5000] [--json]\n\
     zerodpi tg-proxy [--listen 127.0.0.1:14443] [--relay wss://...] [--check-dcs] [--no-split] [--json]\n\
     zerodpi dns-proxy [--listen 127.0.0.1:5353] [--upstream cloudflare-doh,google-doh] [--allow-type65] [--flush-cache]\n\
     zerodpi relay [--listen 127.0.0.1:1088] [--relay-url wss://...] [--fallback-url wss://...] [--lan]\n\
     zerodpi router [--listen 127.0.0.1:1090] [--vpn-uri ...] [--upstream-socks ...] [--tg-proxy ...]\n\
     zerodpi sync-qr [--svg sync.svg] | zerodpi import-sync <zdpi-sync1:...>\n\
     zerodpi stats [--json] | zerodpi reload [--json]\n\
     zerodpi test <domain> [--repeats 2]\n\
     zerodpi doctor\n\
     zerodpi export-tunnel [--format happ|singbox|txt] [-o file]\n\
     zerodpi seeds --validate\n\
     zerodpi engine-check --benchmark-packets 10000\n\
     zerodpi evolve [--pop 24] [--gens 8] [--dry-run] [--no-hub-report]\n\
     zerodpi backup\n\
     zerodpi apply <id_or_hash> [--apply | --dry-run] [--stop-zapret | --keep-zapret] [--no-autostart]\n\
     zerodpi share [id_or_hash]\n\
     zerodpi import <zdpi1:...>\n\
     zerodpi register-uri [--unregister]\n\
     zerodpi handle-uri <zerodpi://import/...>\n\
     zerodpi hub top [--asn AS...] [--import-rank 1]\n\
     zerodpi hub submit [id_or_hash] --asn AS... --isp \"...\"\n\
     zerodpi check-update [--json]\n\
     zerodpi self-update [--apply] [--github-fallback] [--json]\n\
     zerodpi rollback [timestamp] [--remove-zerodpi] [--dry-run]\n\
     zerodpi uninstall-service [--restore-zapret]\n\
     zerodpi watch [--interval 20m] [--threshold 0.75] [--once] [--dry-run]\n\
     zerodpi report [-o data/report.html] [--no-hub-report]\n\
     zerodpi wizard [--status-only] [--no-update-check] [--no-elevate]"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_yes_no_ru_and_en() {
        assert!(parse_yes_no("y", false));
        assert!(parse_yes_no("Да", false));
        assert!(parse_yes_no("д", false));
        assert!(!parse_yes_no("n", true));
        assert!(!parse_yes_no("нет", true));
        assert!(!parse_yes_no("", false));
        assert!(parse_yes_no("", true));
    }

    #[test]
    fn test_parse_menu_choice() {
        assert_eq!(parse_menu_choice("0"), Some(0));
        assert_eq!(parse_menu_choice(" 2 "), Some(2));
        assert_eq!(parse_menu_choice("9"), Some(9));
        assert_eq!(parse_menu_choice("10"), None);
        assert_eq!(parse_menu_choice("abc"), None);
    }

    #[test]
    fn test_is_update_shortcut() {
        assert!(is_update_shortcut("u"));
        assert!(is_update_shortcut(" U "));
        assert!(is_update_shortcut("г"));
        assert!(!is_update_shortcut("9"));
        assert!(!is_update_shortcut(""));
        assert!(is_import_shortcut("i"));
        assert!(is_import_shortcut("Ш"));
        assert!(is_tools_shortcut("d"));
        assert!(is_tools_shortcut("В"));
        assert!(is_tgproxy_shortcut("t"));
        assert!(is_tgproxy_shortcut("Е"));
    }

    #[test]
    fn test_append_user_hostlist_domain_preserves_existing_and_dedups() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lists = dir.path().join("lists");
        fs::create_dir_all(&lists).unwrap();
        let file = lists.join("list-exclude-user.txt");
        fs::write(&file, "riotgames.com\nplayvalorant.com\n").unwrap();

        assert!(
            append_user_hostlist_domain(
                dir.path(),
                "list-exclude-user.txt",
                "https://Example.COM/path"
            )
            .unwrap()
        );
        assert!(
            !append_user_hostlist_domain(dir.path(), "list-exclude-user.txt", "example.com")
                .unwrap()
        );

        let content = fs::read_to_string(&file).unwrap();
        assert!(content.contains("riotgames.com"));
        assert!(content.contains("playvalorant.com"));
        assert!(content.contains("example.com"));
    }

    #[test]
    fn test_pro_cheatsheet_contains_all_commands() {
        let cs = format_pro_cheatsheet();
        for cmd in [
            "scan",
            "fingerprint",
            "tg-proxy",
            "dns-proxy",
            "relay",
            "router",
            "sync-qr",
            "import-sync",
            "stats",
            "reload",
            "test",
            "doctor",
            "export-tunnel",
            "seeds",
            "engine-check",
            "evolve",
            "backup",
            "apply",
            "register-uri",
            "handle-uri",
            "check-update",
            "self-update",
            "rollback",
            "watch",
            "report",
            "wizard",
        ] {
            assert!(cs.contains(cmd), "missing command {cmd} in cheatsheet");
        }
    }

    #[test]
    fn test_build_elevated_wizard_args() {
        assert_eq!(
            build_elevated_wizard_args(Path::new("config.yaml"), Path::new("targets.yaml"), false),
            "wizard --no-elevate"
        );
        assert_eq!(
            build_elevated_wizard_args(
                Path::new("my dir/cfg.yaml"),
                Path::new("custom-targets.yaml"),
                true
            ),
            "wizard --no-elevate --no-update-check --config \"my dir/cfg.yaml\" --targets custom-targets.yaml"
        );
    }

    #[test]
    fn test_is_safe_release_url() {
        assert!(is_safe_release_url(
            "https://github.com/Darirok2/ZeroDPI/releases/latest",
            None
        ));
        assert!(is_safe_release_url("https://zerodpi.space/releases", None));
        assert!(is_safe_release_url(
            "https://mirror.example.org/app",
            Some("https://mirror.example.org")
        ));
        assert!(!is_safe_release_url("http://github.com/test", None));
        assert!(!is_safe_release_url(
            "https://github.com/test&calc.exe",
            None
        ));
        assert!(!is_safe_release_url(
            "https://evil.example/payload.exe",
            None
        ));
        assert!(!is_safe_release_url("https://user@github.com/test", None));
    }
}
