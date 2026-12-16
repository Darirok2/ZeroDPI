//! Self-contained engineering HTML report generator (`data/report.html`).
//!
//! Zero external CSS/JS/CDN dependencies. Uses clean tabular layout, inline SVG
//! fitness history chart, Top-5 strategy matrix, and explicit `NeedsTunnel` diagnostics.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use zerodpi_engine::{BranchKind, DesyncAction, StrategyGenome};

use crate::config::AppConfig;
use crate::probe::{DomainReport, DomainStatus, ProbeProtocol, ProbeVerdict, ScanReport};
use crate::store::{CacheStore, RankedStrategy, WatchSample};

pub struct ReportContext<'a> {
    pub app_cfg: &'a AppConfig,
    pub store: &'a CacheStore,
    pub isp_key: &'a str,
    pub active_service_name: &'a str,
    pub active_strategy_name: &'a str,
    pub active_service_running: bool,
    pub latest_scan: Option<&'a ScanReport>,
}

pub fn generate_html_report(ctx: &ReportContext<'_>, output_path: &Path) -> Result<()> {
    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create report dir {}", parent.display()))?;
    }

    let top5 = ctx.store.top_strategies(ctx.isp_key, 5)?;
    let history = ctx.store.recent_watch_history(40)?;
    let sqlite_ver = ctx.store.sqlite_version();
    let generated_at = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();

    let active_domains: &[DomainReport] = ctx
        .latest_scan
        .map(|s| s.domains.as_slice())
        .or_else(|| top5.first().map(|t| t.report.domains.as_slice()))
        .unwrap_or(&[]);

    let needs_tunnel: Vec<String> = ctx
        .latest_scan
        .map(|s| s.needs_tunnel.clone())
        .or_else(|| top5.first().map(|t| t.report.needs_tunnel.clone()))
        .unwrap_or_default();

    let active_scan: Option<&ScanReport> =
        ctx.latest_scan.or_else(|| top5.first().map(|t| &t.report));

    let avg_speed_str = active_scan
        .and_then(|s| s.avg_throughput_mbps)
        .or_else(|| {
            let vals: Vec<f64> = active_domains
                .iter()
                .filter_map(|d| d.throughput_mbps)
                .collect();
            if vals.is_empty() {
                None
            } else {
                Some(vals.iter().sum::<f64>() / vals.len() as f64)
            }
        })
        .map_or_else(|| "n/a".to_string(), |v| format!("{v:.2} Mbps"));

    let diagnosis_notes: Vec<String> = active_scan
        .map(|s| s.diagnosis_summary.clone())
        .unwrap_or_default();

    let svg_chart = render_fitness_svg(&history, 0.75);
    let top5_rows = render_top5_rows(&top5);
    let domain_rows = render_domain_rows(active_domains);
    let tunnel_block = render_needs_tunnel_block(&needs_tunnel);
    let diag_block = render_diagnosis_summary_block(&diagnosis_notes);

    let svc_badge = if ctx.active_service_running {
        r#"<span class="pill ok">RUNNING</span>"#
    } else {
        r#"<span class="pill warn">STOPPED</span>"#
    };

    let latest_fitness_str = ctx
        .latest_scan
        .map(|s| format!("{:.4}", s.fitness))
        .or_else(|| history.last().map(|h| format!("{:.4}", h.fitness)))
        .or_else(|| top5.first().map(|t| format!("{:.4}", t.fitness)))
        .unwrap_or_else(|| "n/a".to_string());

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZeroDPI Diagnostic Report</title>
<style>
  :root {{
    --bg: #f6f7f9;
    --surface: #ffffff;
    --border: #d8dee6;
    --text: #161b22;
    --muted: #57606a;
    --accent: #0969da;
    --ok-bg: #dafbe1;
    --ok-fg: #116329;
    --warn-bg: #fff8c5;
    --warn-fg: #7d4e00;
    --bad-bg: #ffebe9;
    --bad-fg: #a40e26;
    --tunnel-bg: #ddf4ff;
    --tunnel-fg: #0550ae;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px;
    line-height: 1.45;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    margin-bottom: 18px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }}
  h1 {{ margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.01em; }}
  .meta {{ color: var(--muted); font-size: 12px; font-variant-numeric: tabular-nums; }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 14px 16px;
    margin-bottom: 16px;
  }}
  .stat-card {{ margin-bottom: 0; }}
  .stat-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-bottom: 4px; }}
  .stat-value {{ font-size: 17px; font-weight: 600; font-variant-numeric: tabular-nums; }}
  h2 {{ margin: 0 0 10px 0; font-size: 15px; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
  th, td {{
    padding: 8px 10px;
    text-align: left;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
  }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px; background: #fafbfc; }}
  tr:last-child td {{ border-bottom: none; }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", Menlo, monospace;
    font-size: 12px;
    background: #f0f2f5;
    padding: 2px 5px;
    border-radius: 4px;
  }}
  .pill {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 600;
    font-family: ui-monospace, Consolas, monospace;
  }}
  .pill.ok {{ background: var(--ok-bg); color: var(--ok-fg); }}
  .pill.warn {{ background: var(--warn-bg); color: var(--warn-fg); }}
  .pill.bad {{ background: var(--bad-bg); color: var(--bad-fg); }}
  .pill.tunnel {{ background: var(--tunnel-bg); color: var(--tunnel-fg); }}
  .num {{ text-align: right; }}
  .muted {{ color: var(--muted); }}
  .svg-box {{ width: 100%; overflow-x: auto; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>ZeroDPI Diagnostic &amp; Evolution Report</h1>
      <div class="meta">Generated: {gen_at} &middot; ISP Cache Key: <code>{isp}</code> &middot; SQLite {sqlite}</div>
    </div>
    <div class="meta">Zapret dir: <code>{zdir}</code></div>
  </header>

  <div class="grid">
    <div class="card stat-card">
      <div class="stat-label">Active Service ({svc_name})</div>
      <div class="stat-value">{svc_badge}</div>
    </div>
    <div class="card stat-card">
      <div class="stat-label">Active Strategy</div>
      <div class="stat-value">{strat}</div>
    </div>
    <div class="card stat-card">
      <div class="stat-label">Latest Fitness</div>
      <div class="stat-value">{fit}</div>
    </div>
    <div class="card stat-card">
      <div class="stat-label">Avg Download Speed</div>
      <div class="stat-value">{avg_speed}</div>
    </div>
    <div class="card stat-card">
      <div class="stat-label">Safety Guardrails</div>
      <div class="stat-value"><code>GameFilter={gf}</code> &middot; <code>ifIdx={ifidx}</code></div>
    </div>
  </div>

  <div class="card">
    <h2>Diagnosis Summary</h2>
    {diag_block}
  </div>

  <div class="card">
    <h2>Watch Fitness History ({hist_cnt} samples)</h2>
    {svg_chart}
  </div>

  <div class="card">
    <h2>Top-5 Strategies for <code>{isp}</code></h2>
    <table>
      <thead>
        <tr>
          <th>#</th>
          <th>Strategy</th>
          <th class="num">Fitness</th>
          <th class="num">Success</th>
          <th class="num">Complexity</th>
          <th>Techniques</th>
          <th>Apply Command</th>
        </tr>
      </thead>
      <tbody>
        {top5_rows}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Domain Diagnostic Matrix</h2>
    <table>
      <thead>
        <tr>
          <th>Host</th>
          <th>TLS 1.2</th>
          <th>TLS 1.3</th>
          <th>H2 / 64KB</th>
          <th>QUIC</th>
          <th class="num">Med (ms)</th>
          <th class="num">Speed</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        {domain_rows}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Needs Tunnel (IP-Block / Unreachable)</h2>
    {tunnel_block}
  </div>
</div>
</body>
</html>
"#,
        gen_at = escape_html(&generated_at),
        isp = escape_html(ctx.isp_key),
        sqlite = escape_html(&sqlite_ver),
        zdir = escape_html(&ctx.app_cfg.zapret_dir.display().to_string()),
        svc_name = escape_html(ctx.active_service_name),
        svc_badge = svc_badge,
        strat = escape_html(ctx.active_strategy_name),
        fit = escape_html(&latest_fitness_str),
        avg_speed = escape_html(&avg_speed_str),
        gf = ctx.app_cfg.safety.game_filter_locked_port,
        ifidx = ctx
            .app_cfg
            .probe
            .direct_if_index
            .map_or_else(|| "auto".to_string(), |v| v.to_string()),
        diag_block = diag_block,
        hist_cnt = history.len(),
        svg_chart = svg_chart,
        top5_rows = top5_rows,
        domain_rows = domain_rows,
        tunnel_block = tunnel_block,
    );

    fs::write(output_path, html)
        .with_context(|| format!("failed to write HTML report {}", output_path.display()))?;
    Ok(())
}

fn render_fitness_svg(history: &[WatchSample], threshold: f64) -> String {
    if history.is_empty() {
        return r#"<p class="muted">No watch history samples recorded yet. Run <code>zerodpi watch --once</code> to log samples.</p>"#.to_string();
    }

    let w = 960.0f64;
    let h = 190.0f64;
    let pad_l = 44.0f64;
    let pad_r = 16.0f64;
    let pad_t = 16.0f64;
    let pad_b = 26.0f64;
    let plot_w = w - pad_l - pad_r;
    let plot_h = h - pad_t - pad_b;

    let y_for = |val: f64| -> f64 {
        let clamped = val.clamp(0.0, 1.0);
        pad_t + (1.0 - clamped) * plot_h
    };

    let mut out = String::new();
    let _ = write!(
        out,
        r#"<div class="svg-box"><svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Watch fitness history">"#
    );

    for tick in [0.0, 0.25, 0.50, 0.75, 1.0] {
        let y = y_for(tick);
        let _ = write!(
            out,
            r##"<line x1="{pad_l}" y1="{y:.1}" x2="{x2:.1}" y2="{y:.1}" stroke="#e6ebf1" stroke-width="1"/><text x="6" y="{ty:.1}" font-size="11" fill="#57606a" font-family="ui-monospace,monospace">{tick:.2}</text>"##,
            x2 = w - pad_r,
            ty = y + 4.0
        );
    }

    let ty = y_for(threshold);
    let _ = write!(
        out,
        r##"<line x1="{pad_l}" y1="{ty:.1}" x2="{x2:.1}" y2="{ty:.1}" stroke="#bf8700" stroke-width="1" stroke-dasharray="4 4"/>"##,
        x2 = w - pad_r
    );

    let count = history.len();
    let mut points = String::new();
    let mut circles = String::new();

    for (idx, s) in history.iter().enumerate() {
        let x = if count == 1 {
            pad_l + plot_w * 0.5
        } else {
            pad_l + (idx as f64 / (count - 1) as f64) * plot_w
        };
        let y = y_for(s.fitness);
        let _ = write!(points, "{x:.1},{y:.1} ");
        let fill = if s.fitness >= threshold {
            "#1a7f37"
        } else {
            "#cf222e"
        };
        let _ = write!(
            circles,
            r#"<circle cx="{x:.1}" cy="{y:.1}" r="3.5" fill="{fill}"><title>{ts} | {strat} | fitness={fit:.4}</title></circle>"#,
            ts = escape_html(&s.ts_utc),
            strat = escape_html(&s.strategy_name),
            fit = s.fitness
        );
    }

    if count > 1 {
        let _ = write!(
            out,
            r##"<polyline fill="none" stroke="#0969da" stroke-width="2" points="{points}"/>"##
        );
    }
    out.push_str(&circles);
    out.push_str("</svg></div>");
    out
}

fn render_top5_rows(top5: &[RankedStrategy]) -> String {
    if top5.is_empty() {
        return r#"<tr><td colspan="7" class="muted">No evaluated strategies cached yet. Run <code>zerodpi evolve --dry-run</code>.</td></tr>"#.to_string();
    }
    let mut out = String::new();
    for (idx, item) in top5.iter().enumerate() {
        let hash12: String = item.genome_hash.chars().take(12).collect();
        let tech = summarize_techniques(&item.genome);
        let _ = write!(
            out,
            r#"<tr>
  <td>{rank}</td>
  <td><strong>{name}</strong><br><span class="muted"><code>{hash12}</code></span></td>
  <td class="num">{fit:.4}</td>
  <td class="num">{succ:.1}%</td>
  <td class="num">{comp}</td>
  <td><code>{tech}</code></td>
  <td><code>zerodpi apply {hash12} --apply</code></td>
</tr>"#,
            rank = idx + 1,
            name = escape_html(&item.genome.name),
            hash12 = escape_html(&hash12),
            fit = item.fitness,
            succ = item.success_ratio * 100.0,
            comp = item.complexity,
            tech = escape_html(&tech),
        );
    }
    out
}

fn render_domain_rows(domains: &[DomainReport]) -> String {
    if domains.is_empty() {
        return r#"<tr><td colspan="8" class="muted">No scan data available.</td></tr>"#
            .to_string();
    }
    let mut out = String::new();
    for d in domains {
        let tls12 = verdict_pill(d, ProbeProtocol::Tls12);
        let tls13 = verdict_pill(d, ProbeProtocol::Tls13);
        let h2 = h2_pill(d);
        let quic = verdict_pill(d, ProbeProtocol::Quic);
        let speed = d
            .throughput_mbps
            .map_or_else(|| "—".to_string(), |v| format!("{v:.2} Mbps"));
        let status = status_pill(d.status);
        let diag_ru = escape_html(d.status.diagnosis_ru());

        let _ = write!(
            out,
            r#"<tr>
  <td><strong>{host}</strong><br><span class="muted">{name}</span></td>
  <td>{tls12}</td>
  <td>{tls13}</td>
  <td>{h2}</td>
  <td>{quic}</td>
  <td class="num">{med}</td>
  <td class="num">{speed}</td>
  <td>{status}<br><span class="muted">{diag_ru}</span></td>
</tr>"#,
            host = escape_html(&d.host),
            name = escape_html(&d.name),
            med = d.median_latency_ms,
            speed = escape_html(&speed),
        );
    }
    out
}

fn render_diagnosis_summary_block(notes: &[String]) -> String {
    if notes.is_empty() {
        return r#"<p class="muted">No DNS, IPv6, MTU, or whitelist anomalies detected in the latest scan.</p>"#.to_string();
    }
    let items: Vec<String> = notes
        .iter()
        .map(|n| format!("<li>{}</li>", escape_html(n)))
        .collect();
    format!("<ul>{}</ul>", items.join(""))
}

fn render_needs_tunnel_block(hosts: &[String]) -> String {
    if hosts.is_empty() {
        return r#"<p class="muted">None detected in the latest scan. DPI-level desync applies to all tested domains.</p>"#.to_string();
    }
    let items: Vec<String> = hosts
        .iter()
        .map(|h| {
            format!(
                "<li><code>{}</code> — unreachable at TCP/IP layer; requires VPN tunnel</li>",
                escape_html(h)
            )
        })
        .collect();
    format!("<ul>{}</ul>", items.join(""))
}

fn verdict_pill_class(verdict: ProbeVerdict) -> &'static str {
    match verdict {
        ProbeVerdict::Ok => "ok",
        ProbeVerdict::NeedsTunnel | ProbeVerdict::IpBlocked => "tunnel",
        ProbeVerdict::Dpi16KbFreeze
        | ProbeVerdict::DpiRst
        | ProbeVerdict::DpiTlsTimeout
        | ProbeVerdict::DnsSpoofed
        | ProbeVerdict::WhitelistSuspected => "bad",
        ProbeVerdict::DnsError
        | ProbeVerdict::ConnRefused
        | ProbeVerdict::BrokenIpv6
        | ProbeVerdict::MtuBlackhole
        | ProbeVerdict::ProtocolUnsupported
        | ProbeVerdict::OtherError => "warn",
    }
}

fn verdict_pill(d: &DomainReport, proto: ProbeProtocol) -> String {
    let Some(p) = d.probes.iter().find(|p| p.protocol == proto) else {
        return r#"<span class="muted">-</span>"#.to_string();
    };
    let cls = verdict_pill_class(p.verdict);
    format!(r#"<span class="pill {cls}">{}</span>"#, p.verdict.badge())
}

fn h2_pill(d: &DomainReport) -> String {
    let Some(p) = d
        .probes
        .iter()
        .find(|p| p.protocol == ProbeProtocol::Http2Bulk)
    else {
        return r#"<span class="muted">-</span>"#.to_string();
    };
    let cls = verdict_pill_class(p.verdict);
    if let Some(kbps) = p.median_throughput_kbps {
        format!(
            r#"<span class="pill {cls}">{} ({} B, {:.2} Mbps)</span>"#,
            p.verdict.badge(),
            p.median_bytes_read,
            kbps as f64 / 1000.0
        )
    } else {
        format!(
            r#"<span class="pill {cls}">{} ({} B)</span>"#,
            p.verdict.badge(),
            p.median_bytes_read
        )
    }
}

fn status_pill(status: DomainStatus) -> &'static str {
    match status {
        DomainStatus::Ok => r#"<span class="pill ok">OK</span>"#,
        DomainStatus::PartialBypass => r#"<span class="pill warn">PARTIAL</span>"#,
        DomainStatus::DpiBlocked => r#"<span class="pill bad">DPI_BLOCKED</span>"#,
        DomainStatus::Freeze16Kb => r#"<span class="pill bad">16KB_FREEZE</span>"#,
        DomainStatus::NeedsTunnel => r#"<span class="pill tunnel">NEEDS_TUNNEL</span>"#,
        DomainStatus::IpBlocked => r#"<span class="pill tunnel">IP_BLOCKED</span>"#,
        DomainStatus::DnsError => r#"<span class="pill warn">DNS_ERROR</span>"#,
        DomainStatus::DnsSpoofed => r#"<span class="pill bad">DNS_SPOOFED</span>"#,
        DomainStatus::ConnRefused => r#"<span class="pill warn">CONN_REFUSED</span>"#,
        DomainStatus::BrokenIpv6 => r#"<span class="pill warn">BROKEN_IPV6</span>"#,
        DomainStatus::MtuBlackhole => r#"<span class="pill warn">MTU_BLACKHOLE</span>"#,
        DomainStatus::WhitelistSuspected => r#"<span class="pill bad">WHITELIST</span>"#,
    }
}

pub fn summarize_techniques(g: &StrategyGenome) -> String {
    let b = g
        .branches
        .iter()
        .find(|b| b.branch == BranchKind::TcpGoogle)
        .or_else(|| {
            g.branches
                .iter()
                .find(|b| b.branch == BranchKind::TcpGeneral443)
        });
    let Some(b) = b else {
        return "-".to_string();
    };
    let acts: Vec<String> = b
        .actions
        .iter()
        .map(|a| match a {
            DesyncAction::Wssize { window, .. } => format!("wssize({window})"),
            other => format!("{other:?}").to_lowercase(),
        })
        .collect();
    format!("{} (r={})", acts.join("+"), b.repeats)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
