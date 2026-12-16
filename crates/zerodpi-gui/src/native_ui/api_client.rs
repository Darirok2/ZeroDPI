//! Zero-dependency async loopback HTTP/1.1 client & typed DTOs for `GuiServer`.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const WM_APP_API_RESULT: u32 = 0x8000 + 11;
pub const WM_APP_SHUTDOWN: u32 = 0x8000 + 12;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ServiceSnap {
    pub running: bool,
    pub strategy_name: Option<String>,
    pub genome_hash: Option<String>,
    pub packets_seen: u64,
    pub packets_desynced: u64,
    pub reflex_promoted_hosts: u64,
    pub uptime_secs: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct BuiltinStrat {
    pub id: String,
    pub hash: String,
    pub name: String,
    pub branches: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DiscoveredStrat {
    pub name: String,
    pub hash: String,
    pub fitness: String,
    pub success: String,
    pub techniques: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct StatusResp {
    pub ok: bool,
    pub version: String,
    pub is_admin: bool,
    pub zapret_dir: String,
    pub zapret_dir_short: String,
    pub default_strategy: String,
    pub active_strategy_hash: String,
    pub active_strategy_techniques: String,
    pub service: ServiceSnap,
    pub tgws_listening: bool,
    pub builtin_strategies: Vec<BuiltinStrat>,
    pub discovered_strategies: Vec<DiscoveredStrat>,
    pub discovered_from_cache: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ProbeResp {
    pub probe_id: u64,
    pub running: bool,
    pub finished: bool,
    pub success: bool,
    pub cancelled: bool,
    pub from_cache: bool,
    pub auto_applied: bool,
    pub applied_strategy: Option<String>,
    pub applied_hash: Option<String>,
    pub auto_apply_error: Option<String>,
    pub mode: String,
    pub progress: u8,
    pub status_line: String,
    pub lines: Vec<String>,
    pub discovered: Vec<DiscoveredStrat>,
    pub domain_matrix: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RoutesResp {
    pub ok: bool,
    pub split: Vec<String>,
    pub direct: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DomainOpResp {
    pub domain: String,
    pub list_file: String,
    pub added: bool,
    pub reloaded: bool,
    pub reload_error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct VpnNodeItem {
    pub index: usize,
    pub name: String,
    pub protocol: String,
    pub summary: String,
    pub selected: bool,
    pub ping_ms: Option<u32>,
    pub ping_tested: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct VpnResp {
    pub ok: bool,
    pub configured: bool,
    pub summary: Option<String>,
    pub is_subscription: bool,
    pub subscription_summary: Option<String>,
    pub node_name: Option<String>,
    pub title: Option<String>,
    pub nodes: Vec<VpnNodeItem>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TgDcStatItem {
    pub dc: u8,
    pub ok: u64,
    pub err: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TgwsResp {
    pub ok: bool,
    pub listening: bool,
    pub managed: bool,
    pub managed_by_service: bool,
    pub enabled_saved: bool,
    pub external: bool,
    pub addr: String,
    pub relay_url: Option<String>,
    pub mtproto_link: String,
    pub socks_link: String,
    pub tg_ws_tunneled: u64,
    pub mtproto_tunneled: u64,
    pub active_connections: u64,
    pub ws_errors: u64,
    pub dc_stats: Vec<TgDcStatItem>,
    pub dc24_healthy: bool,
    pub last_error: Option<String>,
    pub message: Option<String>,
    pub launched: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TgDcProbeItem {
    pub dc: u8,
    pub status: String,
    pub direct_tcp_ms: Option<u64>,
    pub direct_ws_ms: Option<u64>,
    pub split_ws_ms: Option<u64>,
    pub relay_ws_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TgProbeResp {
    pub ok: bool,
    pub relay_url: Option<String>,
    pub dcs: Vec<TgDcProbeItem>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DiagLogsResp {
    pub ok: bool,
    pub file: Option<String>,
    pub lines: Vec<String>,
    pub log_dirs: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TraceResp {
    pub ok: bool,
    pub service_online: bool,
    pub enabled: bool,
    pub remaining_secs: u64,
    pub captured: u64,
    pub dropped: u64,
    pub trace_file: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DiagExportResp {
    pub ok: bool,
    pub filename: String,
    pub saved_path: String,
    pub size_bytes: usize,
    pub trace_lines: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct QrResp {
    pub ok: bool,
    pub code: String,
    pub strategy: String,
    pub needs_tunnel_count: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SettingsResp {
    pub ok: bool,
    pub version: String,
    pub auto_report: bool,
    pub check_updates: bool,
    pub discord_any_udp_port: bool,
    pub restart_required: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct MessageResp {
    pub ok: bool,
    pub message: Option<String>,
    pub output: Option<String>,
    pub path: Option<String>,
    pub token: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug)]
pub enum ApiEvent {
    Status(Result<StatusResp, String>),
    ProbeStatus {
        res: Result<ProbeResp, String>,
        refresh_after: bool,
    },
    ProbeStarted(Result<(), String>),
    ProbeStopped(Result<String, String>),
    StrategyApplied {
        target_id: String,
        res: Result<String, String>,
    },
    ServiceAction {
        action: String,
        from_probe: bool,
        res: Result<String, String>,
    },
    ServiceReload(Result<String, String>),
    HubFetch(Result<String, String>),
    Routes(Result<RoutesResp, String>),
    Vpn(Result<VpnResp, String>),
    VpnSaved {
        cleared: bool,
        res: Result<VpnResp, String>,
    },
    VpnRefreshed(Result<VpnResp, String>),
    VpnPinged(Result<VpnResp, String>),
    VpnSelected(Result<VpnResp, String>),
    RouteAdded(Result<DomainOpResp, String>),
    RouteRemoved(Result<DomainOpResp, String>),
    SingboxExported(Result<String, String>),
    TgwsStatus(Result<TgwsResp, String>),
    TgwsToggled(Result<TgwsResp, String>),
    TgwsOpenTelegram(Result<TgwsResp, String>),
    TgwsRelaySaved(Result<String, String>),
    TgwsProbed(Result<TgProbeResp, String>),
    DiagLogs(Result<DiagLogsResp, String>),
    TraceStatus(Result<TraceResp, String>),
    TraceToggled {
        enabled_target: bool,
        res: Result<TraceResp, String>,
    },
    DiagExported(Result<DiagExportResp, String>),
    DiagOpenedLogs(Result<String, String>),
    DiagDoctor(Result<String, String>),
    QrLoaded(Result<QrResp, String>),
    SettingsLoaded {
        startup_check: bool,
        res: Result<SettingsResp, String>,
    },
    SettingSaved(Result<bool, String>),
    UpdateChecked {
        silent_if_current: bool,
        res: Result<String, String>,
    },
    TrayTokenFetched(Result<String, String>),
    BusyDone(&'static str),
}

#[derive(Clone)]
pub struct ApiBridge {
    port: u16,
    token: String,
    hwnd_raw: isize,
    rt: tokio::runtime::Handle,
    queue: Arc<Mutex<VecDeque<ApiEvent>>>,
}

impl ApiBridge {
    pub fn new(port: u16, token: String, hwnd_raw: isize, rt: tokio::runtime::Handle) -> Self {
        Self {
            port,
            token,
            hwnd_raw,
            rt,
            queue: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn drain_events(&self) -> Vec<ApiEvent> {
        let mut guard = match self.queue.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.drain(..).collect()
    }

    fn push_event(&self, ev: ApiEvent) {
        if let Ok(mut guard) = self.queue.lock() {
            guard.push_back(ev);
        }
        unsafe {
            let hwnd = windows::Win32::Foundation::HWND(self.hwnd_raw as *mut _);
            let _ = windows::Win32::UI::WindowsAndMessaging::PostMessageW(
                Some(hwnd),
                WM_APP_API_RESULT,
                windows::Win32::Foundation::WPARAM(0),
                windows::Win32::Foundation::LPARAM(0),
            );
        }
    }

    async fn request_json<T: DeserializeOwned>(
        port: u16,
        token: &str,
        method: &str,
        path: &str,
        body: Option<&str>,
        timeout_secs: u64,
    ) -> Result<T> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let fut = async move {
            let mut stream = TcpStream::connect(addr)
                .await
                .context("Не удалось подключиться к локальному серверу GUI")?;
            let body_bytes = body.unwrap_or("").as_bytes();
            let mut raw_req = format!(
                "{method} {path} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 X-ZeroDPI-Token: {token}\r\n\
                 Connection: close\r\n"
            );
            if !body_bytes.is_empty() || method != "GET" {
                raw_req.push_str("Content-Type: application/json\r\n");
                raw_req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
            }
            raw_req.push_str("\r\n");
            stream.write_all(raw_req.as_bytes()).await?;
            if !body_bytes.is_empty() {
                stream.write_all(body_bytes).await?;
            }
            let mut resp_bytes = Vec::new();
            stream.read_to_end(&mut resp_bytes).await?;

            let sep = resp_bytes
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .context("Некорректный HTTP-ответ сервера")?;
            let head = String::from_utf8_lossy(&resp_bytes[..sep]);
            let status_code = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(500);
            let payload = &resp_bytes[sep + 4..];

            if !(200..300).contains(&status_code) {
                if let Ok(err_val) = serde_json::from_slice::<serde_json::Value>(payload)
                    && let Some(msg) = err_val.get("error").and_then(|v| v.as_str())
                    && !msg.trim().is_empty()
                {
                    bail!("{msg}");
                }
                let text = String::from_utf8_lossy(payload).trim().to_string();
                if text.is_empty() {
                    bail!("HTTP {status_code}");
                }
                bail!("{text}");
            }
            let parsed: T =
                serde_json::from_slice(payload).context("Ошибка разбора ответа сервера")?;
            Ok(parsed)
        };
        tokio::time::timeout(Duration::from_secs(timeout_secs), fut)
            .await
            .context("Таймаут ожидания ответа от сервера")?
    }

    pub fn spawn_get<T, F>(&self, path: &'static str, timeout_secs: u64, map: F)
    where
        T: DeserializeOwned + Send + 'static,
        F: FnOnce(Result<T, String>) -> ApiEvent + Send + 'static,
    {
        let bridge = self.clone();
        self.rt.spawn(async move {
            let res = Self::request_json::<T>(
                bridge.port,
                &bridge.token,
                "GET",
                path,
                None,
                timeout_secs,
            )
            .await
            .map_err(|e| format!("{e:#}"));
            bridge.push_event(map(res));
        });
    }

    pub fn spawn_post<T, F>(
        &self,
        path: String,
        body: String,
        timeout_secs: u64,
        busy_key: Option<&'static str>,
        map: F,
    ) where
        T: DeserializeOwned + Send + 'static,
        F: FnOnce(Result<T, String>) -> ApiEvent + Send + 'static,
    {
        let bridge = self.clone();
        self.rt.spawn(async move {
            let res = Self::request_json::<T>(
                bridge.port,
                &bridge.token,
                "POST",
                &path,
                Some(&body),
                timeout_secs,
            )
            .await
            .map_err(|e| format!("{e:#}"));
            bridge.push_event(map(res));
            if let Some(k) = busy_key {
                bridge.push_event(ApiEvent::BusyDone(k));
            }
        });
    }

    pub fn fetch_status(&self) {
        self.spawn_get::<StatusResp, _>("/api/status", 6, ApiEvent::Status);
    }

    pub fn fetch_probe_status(&self, refresh_after: bool) {
        self.spawn_get::<ProbeResp, _>("/api/probe/status", 6, move |res| ApiEvent::ProbeStatus {
            res,
            refresh_after,
        });
    }

    pub fn fetch_routes(&self) {
        self.spawn_get::<RoutesResp, _>("/api/routes", 6, ApiEvent::Routes);
        self.spawn_get::<VpnResp, _>("/api/routes/vpn", 6, ApiEvent::Vpn);
    }

    pub fn fetch_tgws_status(&self) {
        self.spawn_get::<TgwsResp, _>("/api/tgws/status", 6, ApiEvent::TgwsStatus);
    }

    pub fn fetch_diag(&self) {
        self.spawn_get::<DiagLogsResp, _>("/api/diag/logs", 6, ApiEvent::DiagLogs);
        self.spawn_get::<TraceResp, _>("/api/diag/trace", 6, ApiEvent::TraceStatus);
    }

    pub fn fetch_qr(&self) {
        self.spawn_get::<QrResp, _>("/api/qr", 10, ApiEvent::QrLoaded);
    }

    pub fn fetch_settings(&self, startup_check: bool) {
        self.spawn_get::<SettingsResp, _>("/api/settings", 6, move |res| {
            ApiEvent::SettingsLoaded { startup_check, res }
        });
    }

    pub fn start_probe(&self, mode: &str) {
        let body = serde_json::json!({ "mode": mode }).to_string();
        self.spawn_post::<MessageResp, _>("/api/probe/start".to_string(), body, 10, None, |r| {
            ApiEvent::ProbeStarted(r.map(|_| ()))
        });
    }

    pub fn stop_probe(&self) {
        self.spawn_post::<MessageResp, _>(
            "/api/probe/stop".to_string(),
            "{}".to_string(),
            10,
            Some("probe_stop"),
            |r| {
                ApiEvent::ProbeStopped(
                    r.map(|m| m.message.unwrap_or_else(|| "Подбор остановлен".into())),
                )
            },
        );
    }

    pub fn apply_strategy(&self, id: String) {
        let target_id = id.clone();
        let body = serde_json::json!({ "id": id }).to_string();
        self.spawn_post::<MessageResp, _>(
            "/api/strategy/apply".to_string(),
            body,
            20,
            Some("apply"),
            move |r| ApiEvent::StrategyApplied {
                target_id,
                res: r.map(|m| m.message.unwrap_or_else(|| "Применено".into())),
            },
        );
    }

    pub fn service_action(&self, action: &str, confirm: bool, from_probe: bool) {
        let act = action.to_string();
        let body = serde_json::json!({ "action": action, "confirm": confirm }).to_string();
        self.spawn_post::<MessageResp, _>(
            "/api/service/action".to_string(),
            body,
            30,
            Some("service_action"),
            move |r| ApiEvent::ServiceAction {
                action: act,
                from_probe,
                res: r.map(|m| m.message.unwrap_or_else(|| "Команда выполнена".into())),
            },
        );
    }

    pub fn service_reload(&self) {
        self.spawn_post::<MessageResp, _>(
            "/api/service/reload".to_string(),
            "{}".to_string(),
            10,
            Some("service_reload"),
            |r| {
                ApiEvent::ServiceReload(
                    r.map(|m| m.message.unwrap_or_else(|| "Списки обновлены".into())),
                )
            },
        );
    }

    pub fn hub_fetch(&self) {
        self.spawn_post::<MessageResp, _>(
            "/api/hub/fetch".to_string(),
            "{}".to_string(),
            25,
            Some("hub_fetch"),
            |r| ApiEvent::HubFetch(r.map(|m| m.output.unwrap_or_else(|| "Ответ получен".into()))),
        );
    }

    pub fn add_route(&self, domain: &str, lane: &str) {
        let body = serde_json::json!({ "domain": domain, "lane": lane }).to_string();
        self.spawn_post::<DomainOpResp, _>(
            "/api/routes/add".to_string(),
            body,
            10,
            Some("add_route"),
            ApiEvent::RouteAdded,
        );
    }

    pub fn remove_route(&self, domain: &str, lane: &str) {
        let body = serde_json::json!({ "domain": domain, "lane": lane }).to_string();
        self.spawn_post::<DomainOpResp, _>(
            "/api/routes/remove".to_string(),
            body,
            10,
            Some("remove_route"),
            ApiEvent::RouteRemoved,
        );
    }

    pub fn save_vpn_key(&self, uri: &str) {
        let cleared = uri.trim().is_empty();
        let body = serde_json::json!({ "vpn_uri": uri }).to_string();
        self.spawn_post::<VpnResp, _>(
            "/api/routes/vpn".to_string(),
            body,
            25,
            Some("vpn_save"),
            move |res| ApiEvent::VpnSaved { cleared, res },
        );
    }

    pub fn refresh_vpn_sub(&self) {
        self.spawn_post::<VpnResp, _>(
            "/api/routes/vpn/refresh".to_string(),
            "{}".to_string(),
            25,
            Some("vpn_refresh"),
            ApiEvent::VpnRefreshed,
        );
    }

    pub fn ping_vpn_nodes(&self) {
        self.spawn_post::<VpnResp, _>(
            "/api/routes/vpn/ping".to_string(),
            "{}".to_string(),
            30,
            Some("vpn_ping"),
            ApiEvent::VpnPinged,
        );
    }

    pub fn select_vpn_node(&self, index: usize) {
        let body = serde_json::json!({ "index": index }).to_string();
        self.spawn_post::<VpnResp, _>(
            "/api/routes/vpn/select".to_string(),
            body,
            10,
            Some("vpn_select"),
            ApiEvent::VpnSelected,
        );
    }

    pub fn export_singbox(&self) {
        self.spawn_post::<MessageResp, _>(
            "/api/routes/export-singbox".to_string(),
            "{}".to_string(),
            10,
            Some("export_singbox"),
            |r| ApiEvent::SingboxExported(r.map(|m| m.output.unwrap_or_default())),
        );
    }

    pub fn toggle_tgws(&self, currently_listening: bool) {
        let path = if currently_listening {
            "/api/tgws/stop"
        } else {
            "/api/tgws/start"
        };
        self.spawn_post::<TgwsResp, _>(
            path.to_string(),
            "{}".to_string(),
            10,
            Some("tgws_toggle"),
            ApiEvent::TgwsToggled,
        );
    }

    pub fn open_telegram(&self) {
        self.spawn_post::<TgwsResp, _>(
            "/api/tgws/open-telegram".to_string(),
            "{}".to_string(),
            10,
            Some("tgws_connect"),
            ApiEvent::TgwsOpenTelegram,
        );
    }

    pub fn probe_tg_dcs(&self) {
        let bridge = self.clone();
        self.rt.spawn(async move {
            let res = Self::request_json::<TgProbeResp>(
                bridge.port,
                &bridge.token,
                "GET",
                "/api/tgws/probe",
                None,
                20,
            )
            .await
            .map_err(|e| format!("{e:#}"));
            bridge.push_event(ApiEvent::TgwsProbed(res));
            bridge.push_event(ApiEvent::BusyDone("tgws_probe"));
        });
    }

    pub fn save_tg_relay(&self, relay_url: &str) {
        let body = serde_json::json!({ "relay_url": relay_url }).to_string();
        self.spawn_post::<MessageResp, _>(
            "/api/tgws/config".to_string(),
            body,
            10,
            Some("tgws_relay"),
            |r| {
                ApiEvent::TgwsRelaySaved(r.map(|m| {
                    m.message
                        .unwrap_or_else(|| "Настройки WSS-релея сохранены".into())
                }))
            },
        );
    }

    pub fn toggle_trace(&self, enable: bool) {
        let body = serde_json::json!({ "enabled": enable, "duration_secs": 180 }).to_string();
        self.spawn_post::<TraceResp, _>(
            "/api/diag/trace".to_string(),
            body,
            10,
            Some("trace_toggle"),
            move |res| ApiEvent::TraceToggled {
                enabled_target: enable,
                res,
            },
        );
    }

    pub fn export_diag(&self) {
        self.spawn_post::<DiagExportResp, _>(
            "/api/diag/export".to_string(),
            "{}".to_string(),
            20,
            Some("diag_export"),
            ApiEvent::DiagExported,
        );
    }

    pub fn open_logs_dir(&self, filename: Option<&str>) {
        let body = serde_json::json!({ "filename": filename }).to_string();
        self.spawn_post::<MessageResp, _>(
            "/api/diag/open-logs".to_string(),
            body,
            10,
            Some("open_logs"),
            |r| ApiEvent::DiagOpenedLogs(r.map(|m| m.path.unwrap_or_default())),
        );
    }

    pub fn run_doctor(&self) {
        self.spawn_post::<MessageResp, _>(
            "/api/diag/run".to_string(),
            "{}".to_string(),
            45,
            Some("diag_run"),
            |r| ApiEvent::DiagDoctor(r.map(|m| m.output.unwrap_or_else(|| "Готово".into()))),
        );
    }

    pub fn set_setting(&self, key: &'static str, value: bool) {
        let body = serde_json::json!({ key: value }).to_string();
        self.spawn_post::<SettingsResp, _>(
            "/api/settings".to_string(),
            body,
            10,
            Some("setting"),
            |r| ApiEvent::SettingSaved(r.map(|s| s.restart_required)),
        );
    }

    pub fn check_updates(&self, silent_if_current: bool) {
        self.spawn_post::<MessageResp, _>(
            "/api/update/check".to_string(),
            "{}".to_string(),
            25,
            Some("check_updates"),
            move |r| ApiEvent::UpdateChecked {
                silent_if_current,
                res: r.map(|m| m.output.unwrap_or_else(|| "Готово".into())),
            },
        );
    }

    pub fn copy_tray_token(&self) {
        let bridge = self.clone();
        self.rt.spawn(async move {
            let res = Self::request_json::<MessageResp>(
                bridge.port,
                &bridge.token,
                "GET",
                "/api/tray/token",
                None,
                6,
            )
            .await
            .map(|m| m.token.unwrap_or_default())
            .map_err(|e| format!("{e:#}"));
            bridge.push_event(ApiEvent::TrayTokenFetched(res));
            bridge.push_event(ApiEvent::BusyDone("tray_token"));
        });
    }
}
