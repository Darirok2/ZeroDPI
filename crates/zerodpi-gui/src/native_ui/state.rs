//! Application UI state, server event reconciliation, and pure formatting helpers.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use zerodpi_core::{QrEcLevel, QrMatrix, encode_qr};

use crate::native_ui::api_client::{
    ApiEvent, DiagExportResp, DiagLogsResp, DiscoveredStrat, ProbeResp, QrResp, RoutesResp,
    SettingsResp, StatusResp, TgDcProbeItem, TgwsResp, TraceResp, VpnNodeItem, VpnResp,
};
use crate::native_ui::widgets::{InputId, ScrollId, ScrollState, TabId, TextInputState, ToastKind};

#[derive(Debug, Clone)]
pub struct ToastState {
    pub msg: String,
    pub kind: ToastKind,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub title: String,
    pub body: String,
    pub confirm_label: String,
    pub action: &'static str,
    pub danger: bool,
}

pub struct AppState {
    pub tab: TabId,
    pub status: StatusResp,
    pub probe: ProbeResp,
    pub probe_mode_full: bool,
    pub routes: RoutesResp,
    pub route_lane_direct: bool,
    pub vpn: VpnResp,
    pub vpn_sort_by_ping: bool,
    pub vpn_reveal_secret: bool,
    pub vpn_picker_open: bool,
    pub vpn_country_filter: String,
    pub vpn_key_editor_open: bool,
    pub tgws: TgwsResp,
    pub tg_probe_map: HashMap<u8, TgDcProbeItem>,
    pub diag_logs: DiagLogsResp,
    pub diag_doctor_output: Option<String>,
    pub trace: TraceResp,
    pub diag_export: Option<DiagExportResp>,
    pub qr: QrResp,
    pub qr_matrix: Option<QrMatrix>,
    pub settings: SettingsResp,

    pub last_discovered: Vec<DiscoveredStrat>,
    pub last_discovered_from_cache: bool,
    pub last_active_strategy: String,
    pub last_active_hash: String,
    pub last_active_techniques: String,
    pub last_service_online: bool,
    pub applying_strategy_id: Option<String>,
    pub last_notified_probe_id: u64,

    pub hub_output: Option<String>,
    pub dry_run_output: Option<String>,
    pub rollback_output: Option<String>,
    pub singbox_output: Option<String>,
    pub update_output: Option<String>,
    pub ext_guide_open: bool,
    pub did_initial_update_check: bool,

    pub busy: HashSet<&'static str>,
    pub toast: Option<ToastState>,
    pub confirm_modal: Option<ConfirmModal>,

    pub focused_input: Option<InputId>,
    pub caret_visible: bool,
    pub route_domain_in: TextInputState,
    pub vpn_key_in: TextInputState,
    pub vpn_search_in: TextInputState,
    pub tg_relay_in: TextInputState,

    pub scrolls: HashMap<ScrollId, ScrollState>,
    pub probe_log_autoscroll: bool,
}

impl Default for AppState {
    fn default() -> Self {
        let mut s = Self {
            tab: TabId::Home,
            status: StatusResp::default(),
            probe: ProbeResp {
                lines: vec![
                    "Нажмите «Запустить автоподбор» (режим: Быстрый или Полный).".to_string(),
                ],
                status_line: "Готово к запуску автоподбора на вашей линии".to_string(),
                ..ProbeResp::default()
            },
            probe_mode_full: false,
            routes: RoutesResp::default(),
            route_lane_direct: false,
            vpn: VpnResp::default(),
            vpn_sort_by_ping: false,
            vpn_reveal_secret: false,
            vpn_picker_open: false,
            vpn_country_filter: String::new(),
            vpn_key_editor_open: false,
            tgws: TgwsResp {
                mtproto_link:
                    "tg://proxy?server=127.0.0.1&port=14443&secret=dd7a65726f6470697467777370726f7879"
                        .to_string(),
                socks_link: "tg://socks?server=127.0.0.1&port=14443".to_string(),
                ..TgwsResp::default()
            },
            tg_probe_map: HashMap::new(),
            diag_logs: DiagLogsResp::default(),
            diag_doctor_output: None,
            trace: TraceResp::default(),
            diag_export: None,
            qr: QrResp::default(),
            qr_matrix: None,
            settings: SettingsResp {
                version: env!("CARGO_PKG_VERSION").to_string(),
                discord_any_udp_port: true,
                ..SettingsResp::default()
            },
            last_discovered: Vec::new(),
            last_discovered_from_cache: false,
            last_active_strategy: String::new(),
            last_active_hash: String::new(),
            last_active_techniques: String::new(),
            last_service_online: false,
            applying_strategy_id: None,
            last_notified_probe_id: 0,
            hub_output: None,
            dry_run_output: None,
            rollback_output: None,
            singbox_output: None,
            update_output: None,
            ext_guide_open: false,
            did_initial_update_check: false,
            busy: HashSet::new(),
            toast: None,
            confirm_modal: None,
            focused_input: None,
            caret_visible: true,
            route_domain_in: TextInputState::new(false),
            vpn_key_in: TextInputState::new(true),
            vpn_search_in: TextInputState::new(false),
            tg_relay_in: TextInputState::new(false),
            scrolls: HashMap::new(),
            probe_log_autoscroll: true,
        };
        for id in [
            ScrollId::Main,
            ScrollId::ProbeLog,
            ScrollId::ProbeMatrix,
            ScrollId::RoutesList,
            ScrollId::SingboxOut,
            ScrollId::DiagLog,
            ScrollId::HubOut,
            ScrollId::RollbackOut,
            ScrollId::VpnDropdown,
        ] {
            s.scrolls.insert(id, ScrollState::default());
        }
        s
    }
}

impl AppState {
    pub fn show_toast(&mut self, msg: impl Into<String>, kind: ToastKind) {
        self.toast = Some(ToastState {
            msg: msg.into(),
            kind,
            expires_at: Instant::now() + Duration::from_millis(3600),
        });
    }

    pub fn expire_toast_if_needed(&mut self) -> bool {
        if let Some(ref t) = self.toast
            && Instant::now() >= t.expires_at
        {
            self.toast = None;
            return true;
        }
        false
    }

    pub fn input_mut(&mut self, id: InputId) -> &mut TextInputState {
        match id {
            InputId::RouteDomain => &mut self.route_domain_in,
            InputId::VpnKey => &mut self.vpn_key_in,
            InputId::VpnSearch => &mut self.vpn_search_in,
            InputId::TgRelay => &mut self.tg_relay_in,
        }
    }

    pub fn input(&self, id: InputId) -> &TextInputState {
        match id {
            InputId::RouteDomain => &self.route_domain_in,
            InputId::VpnKey => &self.vpn_key_in,
            InputId::VpnSearch => &self.vpn_search_in,
            InputId::TgRelay => &self.tg_relay_in,
        }
    }

    pub fn apply_api_event(&mut self, ev: ApiEvent) -> Followup {
        let mut followup = Followup::default();
        match ev {
            ApiEvent::BusyDone(k) => {
                self.busy.remove(k);
                if k == "apply" {
                    self.applying_strategy_id = None;
                }
            }
            ApiEvent::Status(Ok(s)) => {
                let online = s.service.running;
                let strat = s
                    .service
                    .strategy_name
                    .clone()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| {
                        if s.default_strategy.is_empty() {
                            "builtin".to_string()
                        } else {
                            s.default_strategy.clone()
                        }
                    });
                let act_hash = s
                    .service
                    .genome_hash
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if self.last_discovered.is_empty()
                    && !s.discovered_strategies.is_empty()
                    && !self.probe.running
                {
                    self.last_discovered = s.discovered_strategies.clone();
                    self.last_discovered_from_cache = s.discovered_from_cache;
                }
                self.last_service_online = online;
                self.last_active_strategy = strat;
                self.last_active_hash = act_hash;
                self.last_active_techniques = s.active_strategy_techniques.clone();
                self.status = s;
            }
            ApiEvent::Status(Err(e)) => {
                self.show_toast(e, ToastKind::Err);
            }
            ApiEvent::ProbeStarted(Ok(())) => {
                self.last_discovered.clear();
                self.last_discovered_from_cache = false;
                self.probe.running = true;
                self.probe.finished = false;
                self.probe.cancelled = false;
                self.probe.progress = 10;
                self.probe.domain_matrix.clear();
                self.probe.status_line = format!(
                    "Выполняется реальный подбор на вашей линии ({})...",
                    if self.probe_mode_full {
                        "Полный"
                    } else {
                        "Быстрый"
                    }
                );
                self.probe_log_autoscroll = true;
                followup.poll_probe = true;
            }
            ApiEvent::ProbeStarted(Err(e)) => {
                self.show_toast(e, ToastKind::Err);
            }
            ApiEvent::ProbeStopped(Ok(msg)) => {
                self.probe.running = false;
                self.probe.progress = 0;
                self.probe.status_line = "Подбор остановлен пользователем".to_string();
                self.show_toast(msg, ToastKind::Warn);
                followup.poll_probe = true;
                followup.fetch_status = true;
            }
            ApiEvent::ProbeStopped(Err(e)) => {
                self.show_toast(e, ToastKind::Err);
            }
            ApiEvent::ProbeStatus {
                res: Ok(p),
                refresh_after,
            } => {
                let was_lines = self.probe.lines.len();
                let was_running = self.probe.running;
                if !p.discovered.is_empty() {
                    self.last_discovered = p.discovered.clone();
                    self.last_discovered_from_cache = p.from_cache;
                }
                if !p.running && p.finished {
                    if p.cancelled {
                        // keep status
                    } else if p.auto_applied {
                        if let Some(ref st) = p.applied_strategy {
                            self.last_active_strategy = st.clone();
                        }
                        if let Some(ref h) = p.applied_hash {
                            self.last_active_hash = h.to_ascii_lowercase();
                        }
                        self.last_service_online = true;
                        if p.probe_id != 0 && p.probe_id != self.last_notified_probe_id {
                            self.last_notified_probe_id = p.probe_id;
                            self.show_toast(
                                format!(
                                    "Автоматически выбрана и применена #1: {}",
                                    p.applied_strategy.as_deref().unwrap_or("")
                                ),
                                ToastKind::Ok,
                            );
                        }
                    } else if let Some(ref err) = p.auto_apply_error
                        && p.probe_id != 0
                        && p.probe_id != self.last_notified_probe_id
                    {
                        self.last_notified_probe_id = p.probe_id;
                        self.show_toast(
                            format!("Подбор завершён, автоприменение не удалось: {err}"),
                            ToastKind::Warn,
                        );
                    }
                    if was_running || refresh_after {
                        followup.fetch_status = true;
                    }
                }
                self.probe = p;
                if self.probe.lines.len() != was_lines
                    && self.probe_log_autoscroll
                    && let Some(sc) = self.scrolls.get_mut(&ScrollId::ProbeLog)
                {
                    sc.scroll_to_bottom();
                }
            }
            ApiEvent::ProbeStatus { res: Err(_), .. } => {}
            ApiEvent::StrategyApplied { target_id: _, res } => {
                self.applying_strategy_id = None;
                match res {
                    Ok(msg) => self.show_toast(msg, ToastKind::Ok),
                    Err(e) => self.show_toast(e, ToastKind::Err),
                }
                followup.fetch_status = true;
            }
            ApiEvent::ServiceAction {
                action,
                from_probe,
                res,
            } => {
                match res {
                    Ok(msg) => {
                        if action == "rollback_preview" {
                            if from_probe {
                                self.dry_run_output = Some(msg);
                            } else {
                                self.rollback_output = Some(msg);
                            }
                            self.show_toast("Проверка отката завершена", ToastKind::Ok);
                        } else {
                            self.show_toast(msg, ToastKind::Ok);
                        }
                    }
                    Err(e) => self.show_toast(e, ToastKind::Err),
                }
                followup.fetch_status = true;
            }
            ApiEvent::ServiceReload(res) => {
                match res {
                    Ok(msg) => self.show_toast(msg, ToastKind::Ok),
                    Err(e) => self.show_toast(e, ToastKind::Err),
                }
                followup.fetch_status = true;
            }
            ApiEvent::HubFetch(res) => match res {
                Ok(out) => {
                    self.hub_output = Some(out);
                    self.show_toast("Данные Хаба загружены", ToastKind::Ok);
                }
                Err(e) => {
                    self.hub_output = Some(e.clone());
                    self.show_toast(e, ToastKind::Err);
                }
            },
            ApiEvent::Routes(Ok(r)) => {
                self.routes = r;
            }
            ApiEvent::Routes(Err(e)) => self.show_toast(e, ToastKind::Err),
            ApiEvent::Vpn(Ok(v)) => {
                self.vpn = v;
            }
            ApiEvent::Vpn(Err(_)) => {}
            ApiEvent::VpnSaved { cleared, res } => match res {
                Ok(v) => {
                    self.vpn_key_in.clear();
                    self.vpn_search_in.clear();
                    self.vpn_country_filter.clear();
                    self.vpn_picker_open = false;
                    self.vpn_key_editor_open = false;
                    self.vpn_sort_by_ping = false;
                    if let Some(sc) = self.scrolls.get_mut(&ScrollId::VpnDropdown) {
                        sc.offset = 0.0;
                    }
                    let is_sub = v.is_subscription;
                    let conf = v.configured;
                    self.vpn = v;
                    if cleared {
                        self.show_toast("Подписка и VPN-ключ удалены", ToastKind::Warn);
                    } else if is_sub {
                        self.show_toast("Подписка загружена и узел сохранён", ToastKind::Ok);
                    } else if conf {
                        self.show_toast("VPN-ключ сохранён", ToastKind::Ok);
                    } else {
                        self.show_toast("VPN-ключ очищен", ToastKind::Warn);
                    }
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::VpnRefreshed(res) => match res {
                Ok(v) => {
                    self.vpn_search_in.clear();
                    self.vpn_country_filter.clear();
                    self.vpn_sort_by_ping = false;
                    if let Some(sc) = self.scrolls.get_mut(&ScrollId::VpnDropdown) {
                        sc.offset = 0.0;
                    }
                    self.vpn = v;
                    self.show_toast("Список узлов подписки обновлён", ToastKind::Ok);
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::VpnPinged(res) => match res {
                Ok(v) => {
                    let total = v.nodes.len();
                    let reachable = v.nodes.iter().filter_map(|n| n.ping_ms).collect::<Vec<_>>();
                    let ok_count = reachable.len();
                    let best_ms = reachable.into_iter().min();
                    self.vpn = v;
                    self.vpn_sort_by_ping = true;
                    if let Some(sc) = self.scrolls.get_mut(&ScrollId::VpnDropdown) {
                        sc.offset = 0.0;
                    }
                    if let Some(min_ms) = best_ms {
                        self.show_toast(
                            format!("Пинг готов: {ok_count}/{total} доступно (лучший {min_ms} ms)"),
                            ToastKind::Ok,
                        );
                    } else {
                        self.show_toast("Ни один сервер не ответил на TCP-пинг", ToastKind::Warn);
                    }
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::VpnSelected(res) => match res {
                Ok(v) => {
                    self.vpn_picker_open = false;
                    if self.focused_input == Some(InputId::VpnSearch) {
                        self.focused_input = None;
                    }
                    let name = v.node_name.clone().unwrap_or_else(|| "узел".into());
                    self.vpn = v;
                    self.show_toast(format!("Выбран узел: {name}"), ToastKind::Ok);
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::RouteAdded(res) => match res {
                Ok(r) => {
                    self.route_domain_in.clear();
                    if let Some(ref err) = r.reload_error {
                        let msg = if err.starts_with("Служба ZeroDPI") {
                            err.clone()
                        } else {
                            format!("Сохранено локально, служба не обновлена: {err}")
                        };
                        self.show_toast(msg, ToastKind::Warn);
                    } else {
                        self.show_toast(
                            if r.added {
                                "Правило добавлено и применено"
                            } else {
                                "Домен уже был в списке"
                            },
                            ToastKind::Ok,
                        );
                    }
                    followup.fetch_routes = true;
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::RouteRemoved(res) => match res {
                Ok(r) => {
                    if let Some(ref err) = r.reload_error {
                        let msg = if err.starts_with("Служба ZeroDPI") {
                            err.clone()
                        } else {
                            format!("Удалено локально: {err}")
                        };
                        self.show_toast(msg, ToastKind::Warn);
                    } else {
                        self.show_toast("Правило удалено", ToastKind::Ok);
                    }
                    followup.fetch_routes = true;
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::SingboxExported(res) => match res {
                Ok(out) => {
                    self.singbox_output = Some(out);
                    self.show_toast("Конфиг sing-box сформирован", ToastKind::Ok);
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::TgwsStatus(Ok(t)) => {
                if self.focused_input != Some(InputId::TgRelay) {
                    self.tg_relay_in
                        .set_text_if_not_dirty(t.relay_url.as_deref().unwrap_or(""));
                }
                self.tgws = t;
            }
            ApiEvent::TgwsStatus(Err(_)) => {}
            ApiEvent::TgwsToggled(res) => match res {
                Ok(t) => {
                    let ext = t.external;
                    let msg = t.message.clone().unwrap_or_else(|| "Готово".into());
                    self.show_toast(msg, if ext { ToastKind::Warn } else { ToastKind::Ok });
                    followup.fetch_tgws = true;
                    followup.fetch_status = true;
                    followup.fetch_qr = true;
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::TgwsOpenTelegram(res) => match res {
                Ok(t) => {
                    if !t.mtproto_link.is_empty() {
                        self.tgws.mtproto_link = t.mtproto_link.clone();
                    }
                    let launched = t.launched.unwrap_or(false);
                    if launched {
                        self.show_toast(
                            t.message.clone().unwrap_or_else(|| {
                                format!("Открыт Telegram (MTProto): {}", self.tgws.mtproto_link)
                            }),
                            ToastKind::Ok,
                        );
                    } else {
                        followup.copy_to_clipboard = Some(self.tgws.mtproto_link.clone());
                        self.show_toast(
                            t.message.clone().unwrap_or_else(|| {
                                "Клиент Telegram не найден — ссылка скопирована в буфер".into()
                            }),
                            ToastKind::Warn,
                        );
                    }
                    followup.fetch_tgws = true;
                    followup.fetch_status = true;
                    followup.fetch_qr = true;
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::TgwsRelaySaved(res) => match res {
                Ok(msg) => {
                    self.tg_relay_in.dirty = false;
                    self.show_toast(msg, ToastKind::Ok);
                    followup.fetch_tgws = true;
                    followup.fetch_qr = true;
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::TgwsProbed(res) => match res {
                Ok(p) => {
                    self.tg_probe_map.clear();
                    let mut ok_count = 0usize;
                    for d in p.dcs {
                        if matches!(
                            d.status.as_str(),
                            "DirectOk" | "SplitBypassOk" | "RelayRequired"
                        ) {
                            ok_count += 1;
                        }
                        self.tg_probe_map.insert(d.dc, d);
                    }
                    self.show_toast(
                        format!("Проверка DC1–DC5: доступно {ok_count} из 5"),
                        if ok_count > 0 {
                            ToastKind::Ok
                        } else {
                            ToastKind::Warn
                        },
                    );
                    followup.fetch_tgws = true;
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::DiagLogs(Ok(d)) => {
                self.diag_doctor_output = None;
                self.diag_logs = d;
            }
            ApiEvent::DiagLogs(Err(e)) => self.show_toast(e, ToastKind::Err),
            ApiEvent::TraceStatus(Ok(t)) => {
                self.trace = t;
            }
            ApiEvent::TraceStatus(Err(_)) => {}
            ApiEvent::TraceToggled {
                enabled_target,
                res,
            } => match res {
                Ok(t) => {
                    if enabled_target && t.enabled {
                        let secs = if t.remaining_secs > 0 {
                            t.remaining_secs
                        } else {
                            180
                        };
                        self.show_toast(
                            format!("Запись трафика включена на {secs}с — включите демку Discord"),
                            ToastKind::Ok,
                        );
                    } else {
                        self.show_toast(
                            format!("Запись остановлена (событий: {})", t.captured),
                            ToastKind::Ok,
                        );
                        followup.fetch_diag = true;
                    }
                    self.trace = t;
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::DiagExported(res) => match res {
                Ok(r) => {
                    let fname = r.filename.clone();
                    self.diag_export = Some(r);
                    self.show_toast(
                        format!("Отчёт собран (секреты удалены): {fname}"),
                        ToastKind::Ok,
                    );
                    followup.fetch_diag = true;
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::DiagOpenedLogs(res) => match res {
                Ok(p) => self.show_toast(format!("Открыта папка: {p}"), ToastKind::Ok),
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
            ApiEvent::DiagDoctor(res) => match res {
                Ok(out) => {
                    self.diag_doctor_output = Some(out);
                    self.show_toast("Диагностика завершена", ToastKind::Ok);
                }
                Err(e) => {
                    self.diag_doctor_output = Some(format!("Ошибка диагностики: {e}"));
                    self.show_toast(e, ToastKind::Err);
                }
            },
            ApiEvent::QrLoaded(Ok(q)) => {
                if !q.code.is_empty() {
                    self.qr_matrix = encode_qr(q.code.as_bytes(), QrEcLevel::M)
                        .or_else(|_| encode_qr(q.code.as_bytes(), QrEcLevel::L))
                        .ok();
                } else {
                    self.qr_matrix = None;
                }
                self.qr = q;
            }
            ApiEvent::QrLoaded(Err(e)) => self.show_toast(e, ToastKind::Err),
            ApiEvent::SettingsLoaded {
                startup_check,
                res: Ok(s),
            } => {
                let want_check = startup_check && s.check_updates && !self.did_initial_update_check;
                if want_check {
                    self.did_initial_update_check = true;
                    followup.check_updates_silent = true;
                }
                self.settings = s;
            }
            ApiEvent::SettingsLoaded { res: Err(_), .. } => {}
            ApiEvent::SettingSaved(res) => {
                match res {
                    Ok(true) => self.show_toast(
                        "Сохранено. Перезапустите службу или нажмите «Применить» для обновления фильтра.",
                        ToastKind::Warn,
                    ),
                    Ok(false) => self.show_toast("Настройка сохранена", ToastKind::Ok),
                    Err(e) => self.show_toast(e, ToastKind::Err),
                }
                followup.fetch_settings = true;
            }
            ApiEvent::UpdateChecked {
                silent_if_current,
                res,
            } => match res {
                Ok(out) => {
                    if silent_if_current {
                        if out.contains("Доступно обновление") {
                            let first = out.lines().next().unwrap_or(&out).to_string();
                            self.show_toast(first, ToastKind::Warn);
                        }
                    } else {
                        self.update_output = Some(out);
                        self.show_toast("Проверка обновлений выполнена", ToastKind::Ok);
                    }
                }
                Err(e) => {
                    if !silent_if_current {
                        self.update_output = Some(format!("Ошибка проверки: {e}"));
                        self.show_toast(e, ToastKind::Err);
                    }
                }
            },
            ApiEvent::TrayTokenFetched(res) => match res {
                Ok(tok) => {
                    followup.copy_to_clipboard = Some(tok);
                    self.show_toast("Скопировано", ToastKind::Ok);
                }
                Err(e) => self.show_toast(e, ToastKind::Err),
            },
        }
        followup
    }
}

#[derive(Default)]
pub struct Followup {
    pub fetch_status: bool,
    pub poll_probe: bool,
    pub fetch_routes: bool,
    pub fetch_tgws: bool,
    pub fetch_diag: bool,
    pub fetch_qr: bool,
    pub fetch_settings: bool,
    pub check_updates_silent: bool,
    pub copy_to_clipboard: Option<String>,
}

pub fn format_uptime_ru(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let rem = secs % 60;
    if h > 0 {
        format!("{h}ч {m:02}м {rem:02}с")
    } else if m > 0 {
        format!("{m}м {rem:02}с")
    } else {
        format!("{rem}с")
    }
}

pub fn is_candidate_applied(
    cand_hash: &str,
    cand_name: &str,
    active_strat: &str,
    active_hash: &str,
    is_online: bool,
) -> bool {
    if !is_online {
        return false;
    }
    let ch = cand_hash.trim().to_ascii_lowercase();
    let ah = active_hash.trim().to_ascii_lowercase();
    if !ah.is_empty() && !ch.is_empty() {
        return ah == ch || ah.starts_with(&ch) || ch.starts_with(&ah);
    }
    let strat_low = active_strat.trim().to_ascii_lowercase();
    if !ch.is_empty() && strat_low.contains(&ch) {
        return true;
    }
    !cand_name.is_empty() && cand_name == active_strat.trim()
}

pub fn short_dc_err_reason(msg: Option<&str>) -> &'static str {
    let m = msg.unwrap_or("").to_ascii_lowercase();
    if m.is_empty() {
        return "ошибка";
    }
    if m.contains("таймаут") || m.contains("timed out") || m.contains("timeout") {
        return "таймаут";
    }
    if m.contains("reset")
        || m.contains("eof")
        || m.contains("tls")
        || m.contains("certificate")
        || m.contains("handshake")
    {
        return "TLS/сброс";
    }
    "ошибка"
}

const COUNTRY_META: &[(&str, &str, &[&str])] = &[
    ("PL", "PL Польша", &["польша", "poland", "warsaw"]),
    ("CZ", "CZ Чехия", &["чехия", "czech", "prague"]),
    ("DE", "DE Германия", &["германия", "germany", "frankfurt"]),
    (
        "NL",
        "NL Нидерланды",
        &["нидерланд", "голландия", "netherlands", "amsterdam"],
    ),
    ("FI", "FI Финляндия", &["финляндия", "finland", "helsinki"]),
    ("US", "US США", &["сша", "usa", "united states", "america"]),
    (
        "GB",
        "GB Британия",
        &["британия", "великобритания", "uk", "london"],
    ),
    ("FR", "FR Франция", &["франция", "france", "paris"]),
    ("TR", "TR Турция", &["турция", "turkey", "istanbul"]),
    ("SE", "SE Швеция", &["швеция", "sweden", "stockholm"]),
    (
        "CH",
        "CH Швейцария",
        &["швейцария", "switzerland", "zurich"],
    ),
    ("AT", "AT Австрия", &["австрия", "austria", "vienna"]),
    ("EE", "EE Эстония", &["эстония", "estonia", "tallinn"]),
    ("LV", "LV Латвия", &["латвия", "latvia", "riga"]),
    ("LT", "LT Литва", &["литва", "lithuania", "vilnius"]),
    ("KZ", "KZ Казахстан", &["казахстан", "kazakhstan", "almaty"]),
    ("JP", "JP Япония", &["япония", "japan", "tokyo"]),
    ("SG", "SG Сингапур", &["сингапур", "singapore"]),
    ("ES", "ES Испания", &["испания", "spain", "madrid"]),
    ("IT", "IT Италия", &["италия", "italy", "milan"]),
    ("NO", "NO Норвегия", &["норвегия", "norway", "oslo"]),
    ("IE", "IE Ирландия", &["ирландия", "ireland", "dublin"]),
    ("UA", "UA Украина", &["украина", "ukraine", "kyiv"]),
    ("AE", "AE ОАЭ", &["оаэ", "uae", "dubai"]),
    ("CA", "CA Канада", &["канада", "canada", "toronto"]),
];

fn extract_flag_iso(name: &str) -> Option<String> {
    let mut prev: Option<char> = None;
    for ch in name.chars() {
        let code = ch as u32;
        if (0x1F1E6..=0x1F1FF).contains(&code) {
            if let Some(first) = prev {
                let c1 = char::from_u32(('A' as u32) + (first as u32 - 0x1F1E6))?;
                let c2 = char::from_u32(('A' as u32) + (code - 0x1F1E6))?;
                return Some(format!("{c1}{c2}"));
            }
            prev = Some(ch);
        } else {
            prev = None;
        }
    }
    None
}

pub fn classify_vpn_node_group(name: &str) -> Option<(String, String)> {
    let low = name.to_ascii_lowercase();
    let lower_utf = name.to_lowercase();
    if lower_utf.contains("авто")
        || low.contains("auto")
        || lower_utf.contains("турбо")
        || low.contains("turbo")
    {
        return Some(("auto".to_string(), "⚡ Авто".to_string()));
    }
    if let Some(iso) = extract_flag_iso(name) {
        if let Some((_, label, _)) = COUNTRY_META.iter().find(|(c, _, _)| *c == iso) {
            return Some((iso, (*label).to_string()));
        }
        return Some((iso.clone(), iso));
    }
    for (iso, label, keywords) in COUNTRY_META {
        if keywords.iter().any(|kw| lower_utf.contains(kw)) {
            return Some(((*iso).to_string(), (*label).to_string()));
        }
    }
    None
}

pub fn build_vpn_filter_chips(nodes: &[VpnNodeItem]) -> Vec<(String, String, usize)> {
    let mut chips = vec![(String::new(), "Все".to_string(), nodes.len())];
    let mut counts: HashMap<String, (String, usize)> = HashMap::new();
    for n in nodes {
        if let Some((key, label)) = classify_vpn_node_group(&n.name) {
            counts
                .entry(key)
                .and_modify(|(_, c)| *c += 1)
                .or_insert((label, 1));
        }
    }
    if let Some((label, c)) = counts.remove("auto") {
        chips.push(("auto".to_string(), label, c));
    }
    let mut rest: Vec<(String, String, usize)> = counts
        .into_iter()
        .map(|(k, (lbl, c))| (k, lbl, c))
        .collect();
    rest.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    rest.truncate(7);
    chips.extend(rest);
    chips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_uptime_and_candidate_matching_work() {
        assert_eq!(format_uptime_ru(0), "0с");
        assert_eq!(format_uptime_ru(65), "1м 05с");
        assert_eq!(format_uptime_ru(3661), "1ч 01м 01с");

        assert!(!is_candidate_applied("abc123", "x", "x", "abc123", false));
        assert!(is_candidate_applied(
            "abc123",
            "x",
            "other",
            "abc123def",
            true
        ));
        assert!(is_candidate_applied("", "general", "general", "", true));
        assert!(!is_candidate_applied("111", "a", "b", "222", true));
    }

    #[test]
    fn qr_load_event_generates_native_qr_matrix() {
        let mut st = AppState::default();
        let f = st.apply_api_event(ApiEvent::QrLoaded(Ok(QrResp {
            ok: true,
            code: "zdpi-qr1:test".to_string(),
            strategy: "evo-m".to_string(),
            needs_tunnel_count: 3,
        })));
        assert!(!f.fetch_status);
        let m = st.qr_matrix.as_ref().expect("QR matrix must be encoded");
        assert!(m.size >= 21);
    }

    #[test]
    fn classify_vpn_node_group_and_filter_chips_work() {
        assert_eq!(
            classify_vpn_node_group("▶️ YouTube без рекламы | Авто"),
            Some(("auto".into(), "⚡ Авто".into()))
        );
        assert_eq!(
            classify_vpn_node_group("🇵🇱 Дарвин ВПН | Польша"),
            Some(("PL".into(), "PL Польша".into()))
        );
        assert_eq!(
            classify_vpn_node_group("Чехия Node 1"),
            Some(("CZ".into(), "CZ Чехия".into()))
        );
        let nodes = vec![
            VpnNodeItem {
                name: "🌐 Авто".into(),
                ..Default::default()
            },
            VpnNodeItem {
                name: "🇵🇱 PL 1".into(),
                ..Default::default()
            },
            VpnNodeItem {
                name: "🇵🇱 PL 2".into(),
                ..Default::default()
            },
            VpnNodeItem {
                name: "🇩🇪 DE 1".into(),
                ..Default::default()
            },
        ];
        let chips = build_vpn_filter_chips(&nodes);
        assert_eq!(chips[0], (String::new(), "Все".into(), 4));
        assert_eq!(chips[1], ("auto".into(), "⚡ Авто".into(), 1));
        assert_eq!(chips[2], ("PL".into(), "PL Польша".into(), 2));
        assert_eq!(chips[3], ("DE".into(), "DE Германия".into(), 1));
    }
}
