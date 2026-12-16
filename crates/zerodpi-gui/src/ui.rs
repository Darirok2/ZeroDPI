//! Embedded brand icons and the unified 7-tab Tactical Deck SPA for `zerodpi-gui`.

pub const FAVICON_SVG: &str = include_str!("../../../assets/brand/favicon.svg");
pub const FAVICON_ICO: &[u8] = include_bytes!("../../../assets/brand/favicon.ico");
pub const ICON_256_PNG: &[u8] = include_bytes!("../../../assets/brand/png/zerodpi-256.png");

pub const WEB_MANIFEST: &str = r##"{
  "name": "ZeroDPI Desktop",
  "short_name": "ZeroDPI",
  "start_url": "/",
  "display": "standalone",
  "background_color": "#0B0F17",
  "theme_color": "#0B0F17",
  "icons": [
    {
      "src": "/icon-256.png",
      "sizes": "256x256",
      "type": "image/png"
    }
  ]
}"##;

pub const INDEX_HTML: &str = r#####"<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZeroDPI Desktop — Tactical Deck</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" type="image/png" sizes="256x256" href="/icon-256.png">
<style>
  :root {
    --bg: #0B0F17;
    --panel: #131A26;
    --panel-2: #1A2334;
    --inset: #0E1420;
    --grid: #253147;
    --grid-hi: #344563;
    --text: #E6EDF7;
    --muted: #8EA0B8;
    --accent: #22D3EE;
    --accent-dim: rgba(34, 211, 238, 0.12);
    --cta: #3B82F6;
    --cta-hover: #2563EB;
    --ok: #22C55E;
    --warn: #F59E0B;
    --bad: #EF4444;
    --mono: "Cascadia Mono", "JetBrains Mono", Consolas, monospace;
    --sans: "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    min-height: 100%;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 13px;
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
  }
  .shell { max-width: 1320px; margin: 0 auto; padding: 14px 18px 24px; display: flex; flex-direction: column; gap: 12px; }

  .sys-bar {
    padding: 10px 14px; background: var(--panel); border: 1px solid var(--grid); border-radius: 3px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;
  }
  .sys-left { display: flex; align-items: center; gap: 11px; }
  .sys-title { font-family: var(--mono); font-size: 15px; font-weight: 700; }
  .sys-title span { color: var(--accent); }
  .sys-meta { font-family: var(--mono); font-size: 10.5px; color: var(--muted); margin-top: 1px; }

  .top-nav { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
  .nav-pill {
    padding: 6px 10px; border-radius: 2px; border: 1px solid var(--grid-hi); background: var(--panel-2);
    color: #CBD5E1; font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: 0.04em;
    white-space: nowrap; display: inline-flex; align-items: center; gap: 5px; cursor: pointer;
  }
  .nav-pill:hover { border-color: var(--accent); color: #fff; }
  .nav-idx { color: rgba(34,211,238,0.65); }
  .nav-pill.active {
    background: rgba(34,211,238,0.16); border-color: var(--accent); color: #FFFFFF;
    box-shadow: inset 0 -2px 0 var(--accent);
  }
  .nav-pill.active .nav-idx { color: var(--accent); }

  .deck { display: grid; grid-template-columns: 262px 1fr; gap: 14px; align-items: start; }
  .sidebar { display: flex; flex-direction: column; gap: 11px; }
  .main-pane { display: flex; flex-direction: column; gap: 12px; min-width: 0; }

  .block { background: var(--panel); border: 1px solid var(--grid); border-radius: 3px; padding: 13px 15px; }
  .block-ok { border-left: 3px solid var(--ok); }
  .block-cy { border-left: 3px solid var(--accent); }
  .block-bad { border-left: 3px solid var(--bad); }
  .sec-head {
    font-family: var(--mono); font-size: 10.5px; font-weight: 600; color: var(--accent);
    letter-spacing: 0.08em; text-transform: uppercase; margin-bottom: 9px; padding-bottom: 5px;
    border-bottom: 1px solid var(--grid); display: flex; justify-content: space-between;
  }
  .sec-head .dim { color: var(--muted); }

  .tel-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 7px; }
  .tel-box { background: var(--inset); border: 1px solid var(--grid); border-radius: 2px; padding: 7px 9px; }
  .tel-k { font-family: var(--mono); font-size: 9.5px; color: var(--muted); text-transform: uppercase; }
  .tel-v { font-family: var(--mono); font-size: 14px; font-weight: 700; margin-top: 2px; }
  .kv-row { background: var(--inset); border: 1px solid var(--grid); border-radius: 2px; padding: 7px 9px; display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; gap: 8px; }
  .kv-row + .kv-row { margin-top: 6px; }

  .btn {
    height: 32px; padding: 0 12px; border-radius: 3px; border: 1px solid var(--grid-hi); background: var(--panel-2);
    color: var(--text); font-family: var(--mono); font-size: 10.5px; font-weight: 700; text-transform: uppercase;
    display: inline-flex; align-items: center; justify-content: center; white-space: nowrap; cursor: pointer;
  }
  .btn:hover { border-color: var(--accent); }
  .btn-cta { background: var(--cta); border-color: var(--cta); color: #fff; }
  .btn-cta:hover { background: var(--cta-hover); }
  .btn-stop { background: rgba(239,68,68,0.14); border-color: rgba(239,68,68,0.5); color: #FCA5A5; }
  .btn-cy { background: var(--accent-dim); border-color: rgba(34,211,238,0.45); color: var(--accent); }
  .btn-warn { background: rgba(245,158,11,0.12); border-color: rgba(245,158,11,0.48); color: #FBBF24; }

  .chip { padding: 2px 8px; border-radius: 2px; font-family: var(--mono); font-size: 10px; font-weight: 700; white-space: nowrap; }
  .c-ok { background: rgba(34,197,94,0.14); color: #4ADE80; border: 1px solid rgba(34,197,94,0.4); }
  .c-cy { background: var(--accent-dim); color: var(--accent); border: 1px solid rgba(34,211,238,0.42); }
  .c-bl { background: rgba(59,130,246,0.16); color: #93C5FD; border: 1px solid rgba(59,130,246,0.45); }
  .c-am { background: rgba(245,158,11,0.14); color: #FBBF24; border: 1px solid rgba(245,158,11,0.42); }
  .c-bad { background: rgba(239,68,68,0.14); color: #FCA5A5; border: 1px solid rgba(239,68,68,0.45); }

  .matrix { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; margin: 10px 0; }
  .m-cell { background: var(--inset); border: 1px solid var(--grid); padding: 7px 9px; border-radius: 2px; display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; }
  .seg-bar { display: grid; grid-template-columns: repeat(10, 1fr); gap: 3px; }
  .seg { height: 6px; background: #1E283B; border-radius: 1px; }
  .seg.ok { background: var(--ok); }

  .lane-list { display: flex; flex-direction: column; gap: 7px; }
  .lane-row { background: var(--inset); border: 1px solid var(--grid); border-radius: 3px; padding: 10px 12px; display: flex; justify-content: space-between; align-items: center; gap: 10px; }
  .lane-name { font-size: 13px; font-weight: 600; }
  .lane-sub { font-family: var(--mono); font-size: 10.5px; color: var(--muted); margin-top: 2px; }
  .bot-2col { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; }
  .grid-5 { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 9px; }
  .grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
  .m-tile { background: var(--inset); border: 1px solid var(--grid); border-radius: 3px; padding: 9px 10px; min-width: 0; overflow: hidden; }

  .mode-sw, .t-sw { display: inline-flex; background: var(--inset); border: 1px solid var(--grid); border-radius: 2px; padding: 2px; gap: 2px; }
  .mode-opt, .sw-opt { padding: 5px 11px; border-radius: 2px; font-family: var(--mono); font-size: 10px; font-weight: 700; color: var(--muted); cursor: pointer; border: 1px solid transparent; background: transparent; }
  .mode-opt.active { background: var(--accent-dim); border-color: rgba(34,211,238,0.45); color: var(--accent); }
  .sw-opt.on { background: rgba(34,197,94,0.14); color: #4ADE80; border-color: rgba(34,197,94,0.4); }
  .sw-opt.off-active { background: rgba(239,68,68,0.14); color: #FCA5A5; border-color: rgba(239,68,68,0.4); }

  .prog-bar { height: 8px; background: var(--inset); border: 1px solid var(--grid); border-radius: 2px; overflow: hidden; margin: 10px 0; }
  .prog-fill { height: 100%; background: var(--accent); transition: width .25s ease; }

  .strip { background: var(--inset); border: 1px solid var(--grid); border-left: 3px solid var(--grid-hi); border-radius: 3px; padding: 11px 14px; display: grid; grid-template-columns: 48px 1fr 195px; gap: 12px; align-items: center; }
  .strip.applied { border-left-color: var(--ok); }
  .rk-num { font-family: var(--mono); font-size: 17px; font-weight: 700; color: var(--muted); text-align: center; }
  .strip.applied .rk-num { color: #4ADE80; }

  input, select {
    background: var(--inset); border: 1px solid var(--grid); color: var(--text); border-radius: 3px;
    padding: 7px 10px; font-family: var(--mono); font-size: 11.5px;
  }
  input:focus, select:focus { outline: none; border-color: var(--accent); }
  .secret-input { -webkit-text-security: disc; }

  .log-box {
    min-height: 190px; max-height: 290px; overflow-y: auto; background: #080C12;
    border: 1px solid var(--grid); border-radius: 2px; padding: 10px 12px;
    font-family: var(--mono); font-size: 11px; line-height: 1.55; white-space: pre-wrap;
  }
  .qr-row { display: grid; grid-template-columns: 280px 1fr; gap: 22px; align-items: center; }
  .qr-box { width: 280px; height: 280px; background: #FFFFFF; border: 2px solid var(--accent); border-radius: 3px; padding: 12px; display: grid; place-items: center; overflow: hidden; }
  .qr-box svg { width: 256px; height: 256px; display: block; shape-rendering: crispEdges; }
  .code-line { background: var(--inset); border: 1px solid var(--grid); border-radius: 2px; padding: 8px 11px; font-family: var(--mono); font-size: 11px; color: var(--accent); word-break: break-all; margin: 8px 0 10px; max-height: 76px; overflow-y: auto; }

  .toast { position: fixed; right: 18px; bottom: 18px; background: var(--panel-2); border: 1px solid var(--accent); color: var(--text); padding: 9px 13px; border-radius: 3px; font-family: var(--mono); font-size: 11.5px; display: none; z-index: 90; max-width: 460px; }
  .toast.toast-ok { border-color: var(--ok); color: #86EFAC; }
  .toast.toast-err { border-color: var(--bad); color: #FCA5A5; }
  .toast.toast-warn { border-color: var(--warn); color: #FCD34D; }

  @media (max-width: 960px) {
    .deck, .bot-2col, .grid-4, .grid-5, .grid-3, .qr-row { grid-template-columns: 1fr; }
    .matrix { grid-template-columns: repeat(2, 1fr); }
  }
</style>
</head>
<body>
<svg width="0" height="0" style="position:absolute;" aria-hidden="true">
  <defs>
    <radialGradient id="tile-glow" cx="50%" cy="18%" r="76%"><stop offset="0%" stop-color="#1A2B45"/><stop offset="55%" stop-color="#0E1523"/><stop offset="100%" stop-color="#090D15"/></radialGradient>
    <radialGradient id="split-aura" cx="50%" cy="50%" r="48%"><stop offset="0%" stop-color="#22D3EE" stop-opacity="0.22"/><stop offset="100%" stop-color="#22D3EE" stop-opacity="0"/></radialGradient>
    <linearGradient id="cyan-face" x1="21" y1="21" x2="107" y2="107" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#A5F3FC"/><stop offset="38%" stop-color="#22D3EE"/><stop offset="100%" stop-color="#0891B2"/></linearGradient>
    <linearGradient id="blue-face" x1="21" y1="21" x2="107" y2="107" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#60A5FA"/><stop offset="45%" stop-color="#3B82F6"/><stop offset="100%" stop-color="#1D4ED8"/></linearGradient>
    <symbol id="zdpi-logo" viewBox="0 0 128 128">
      <rect width="128" height="128" fill="url(#tile-glow)"/>
      <circle cx="64" cy="64" r="48" fill="url(#split-aura)"/>
      <polygon points="21,54 21,37 37,21 44,21 44,34 42.4,34 34,42.4 34,67" fill="url(#cyan-face)"/>
      <polygon points="50,21 107,21 65.25,62.75 56.05,53.55 75.6,34 50,34" fill="url(#cyan-face)"/>
      <polygon points="78,107 21,107 62.75,65.25 71.95,74.45 52.4,94 78,94" fill="url(#blue-face)"/>
      <polygon points="107,74 107,91 91,107 84,107 84,94 85.6,94 94,85.6 94,61" fill="url(#blue-face)"/>
    </symbol>
  </defs>
</svg>

<div class="shell">
  <header class="sys-bar">
    <div class="sys-left">
      <svg width="32" height="32" style="border-radius:4px;border:1px solid rgba(255,255,255,0.12);"><use href="#zdpi-logo"/></svg>
      <div>
        <div class="sys-title">Zero<span>DPI</span></div>
        <div class="sys-meta" id="topMeta">Windows Desktop · Ed25519</div>
      </div>
    </div>
    <nav class="top-nav">
      <button class="nav-pill active" id="navHome" type="button" data-tab="home"><span class="nav-idx">01</span>ПУЛЬТ</button>
      <button class="nav-pill" id="navProbe" type="button" data-tab="probe"><span class="nav-idx">02</span>ПОДБОР</button>
      <button class="nav-pill" id="navRoutes" type="button" data-tab="routes"><span class="nav-idx">03</span>МАРШРУТЫ</button>
      <button class="nav-pill" id="navTgws" type="button" data-tab="tgws"><span class="nav-idx">04</span>TG-WS</button>
      <button class="nav-pill" id="navDiag" type="button" data-tab="diag"><span class="nav-idx">05</span>ДИАГНОСТИКА</button>
      <button class="nav-pill" id="navQr" type="button" data-tab="qr"><span class="nav-idx">06</span>QR</button>
      <button class="nav-pill" id="navSettings" type="button" data-tab="settings">⚙ НАСТРОЙКИ</button>
    </nav>
  </header>

  <div class="deck">
    <aside class="sidebar">
      <div class="block block-ok" id="sideServiceBlock">
        <div class="sec-head"><span>01 // СЛУЖБА</span><span class="dim" id="sideStateTag">—</span></div>
        <div style="font-size:16px;font-weight:700;" id="sideServiceTitle">Проверка службы...</div>
        <div style="font-family:var(--mono);font-size:11px;color:var(--muted);margin-top:3px;" id="sideStrategy">—</div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-top:11px;">
          <button class="btn btn-stop" id="btnStopService" type="button" data-action="stop">Остановить</button>
          <button class="btn btn-cta" type="button" data-tab="probe">Подбор</button>
        </div>
      </div>

      <div class="block">
        <div class="sec-head"><span>02 // ТЕЛЕМЕТРИЯ</span><span class="dim">LIVE</span></div>
        <div class="tel-grid">
          <div class="tel-box"><div class="tel-k">Пакетов</div><div class="tel-v" style="color:var(--accent);" id="telPackets">0</div></div>
          <div class="tel-box"><div class="tel-k">ТСПУ / Рефлекс</div><div class="tel-v" id="telReflex">0</div></div>
          <div class="tel-box"><div class="tel-k">TG WS</div><div class="tel-v" id="telTgws">—</div></div>
          <div class="tel-box"><div class="tel-k">Игры</div><div class="tel-v">LOCK</div></div>
        </div>
      </div>

      <div class="block">
        <div class="sec-head"><span>03 // УЗЕЛ И ХАБ</span><span class="dim">ED25519</span></div>
        <div class="kv-row"><span style="color:var(--muted);">Права</span><span id="kvAdmin" style="font-weight:700;">—</span></div>
        <div class="kv-row"><span style="color:var(--muted);">Каталог</span><span id="kvDir" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:148px;">—</span></div>
        <div class="kv-row"><span style="color:var(--muted);">Режим работы</span><span id="kvModeLabel">WinDivert + TG-WS</span></div>
        <div class="kv-row"><span style="color:var(--muted);">Хаб</span><span style="color:var(--accent);" id="kvHub">zerodpi.space</span></div>
        <div class="kv-row"><span style="color:var(--muted);">Аптайм</span><span id="kvUptime">0с</span></div>
      </div>
    </aside>

    <main class="main-pane">
      <!-- TAB 01: HOME -->
      <div id="tabHome" style="display:flex;flex-direction:column;gap:12px;">
        <section class="block block-cy">
          <div class="sec-head"><span>01 // АКТИВНЫЙ ПРОФИЛЬ</span><span class="dim" id="homeProfileTag">ED25519</span></div>
          <div style="display:flex;justify-content:space-between;align-items:baseline;gap:12px;">
            <div>
              <div style="font-size:17px;font-weight:700;" id="homeStrategyName">—</div>
              <div style="font-family:var(--mono);font-size:11px;color:var(--muted);margin-top:2px;">Банк/Гос LOCK · Турбо-защита игр · откат при деградации</div>
            </div>
            <div style="display:flex;gap:8px;">
              <button class="btn" id="btnReloadLists" type="button">↻ Обновить списки</button>
              <button class="btn btn-cta" type="button" data-action="start">Запустить / Применить</button>
            </div>
          </div>
          <div class="matrix">
            <div class="m-cell"><span style="color:var(--muted);">ПАКЕТЫ</span><span style="font-weight:700;" id="homeSeen">0</span></div>
            <div class="m-cell"><span style="color:var(--muted);">DESYNC</span><span style="color:#4ADE80;font-weight:700;" id="homeDesync">0</span></div>
            <div class="m-cell"><span style="color:var(--muted);">TG WS</span><span style="color:var(--accent);font-weight:700;" id="homeTg">127.0.0.1:14443</span></div>
            <div class="m-cell"><span style="color:var(--muted);">БАНК/ИГРЫ</span><span style="color:#4ADE80;font-weight:700;">LOCK</span></div>
          </div>
          <div class="seg-bar" id="homeSegBar">
            <span class="seg"></span><span class="seg"></span><span class="seg"></span><span class="seg"></span><span class="seg"></span>
            <span class="seg"></span><span class="seg"></span><span class="seg"></span><span class="seg"></span><span class="seg"></span>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // КАРТА ТРАФИКА (4 ПОЛОСЫ)</span><span class="dim">КАК НА ANDROID</span></div>
          <div class="lane-list">
            <div class="lane-row"><div><div class="lane-name">Банки РФ, Госуслуги, игры</div><div class="lane-sub">Минимальный пинг, не затрагивается авторефлексом (Банк LOCK)</div></div><span class="chip c-ok">DIRECT</span></div>
            <div class="lane-row"><div><div class="lane-name">YouTube, Discord, Web</div><div class="lane-sub">TLS Split + AutoTTL · локальная десинхронизация</div></div><span class="chip c-cy">TLS SPLIT</span></div>
            <div class="lane-row"><div><div class="lane-name">Telegram Desktop</div><div class="lane-sub">Встроенный WS-Proxy 127.0.0.1:14443</div></div><span class="chip c-bl">TG-WS</span></div>
            <div class="lane-row"><div><div class="lane-name">IpBlocked (needs_tunnel)</div><div class="lane-sub">Только домены со строгой IP-блокировкой</div></div><span class="chip c-am">VPN / RELAY</span></div>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>03 // БЫСТРЫЕ ДЕЙСТВИЯ</span><span class="dim">TG-WS &amp; QR</span></div>
          <div class="bot-2col">
            <div class="lane-row" style="margin:0;">
              <div><div class="lane-name">Telegram MTProto / WS</div><div class="lane-sub">127.0.0.1:14443 · подключение в 1 клик</div></div>
              <div style="display:flex;gap:6px;">
                <button class="btn btn-cta" id="btnHomeConnectTg" type="button">Подключить TG</button>
                <button class="btn btn-cy" type="button" data-tab="tgws">Настроить</button>
              </div>
            </div>
            <div class="lane-row" style="margin:0;">
              <div><div class="lane-name">Синхронизация QR</div><div class="lane-sub">zdpi-qr1 · секреты скрыты</div></div>
              <button class="btn" type="button" data-tab="qr">Открыть QR</button>
            </div>
          </div>
        </section>
      </div>

      <!-- TAB 02: PROBE -->
      <div id="tabProbe" style="display:none;flex-direction:column;gap:12px;">
        <section class="block block-cy">
          <div class="sec-head"><span>01 // АВТОПОДБОР СТРАТЕГИЙ</span><span class="dim">БЕЗ ОЦЕНКИ ВРЕМЕНИ</span></div>
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
            <div class="mode-sw">
              <button class="mode-opt active" id="probeModeQuick" type="button" data-probe-mode="quick">БЫСТРЫЙ (12×3)</button>
              <button class="mode-opt" id="probeModeFull" type="button" data-probe-mode="full">ПОЛНЫЙ (24×8)</button>
            </div>
            <div style="font-family:var(--mono);font-size:11px;color:var(--muted);flex:1;" id="probeSummary">Готово к запуску автоподбора на вашей линии</div>
            <button class="btn btn-cta" id="btnStartProbe" type="button">Запустить автоподбор</button>
          </div>
          <div class="prog-bar"><div class="prog-fill" id="probeProgFill" style="width:0%;"></div></div>
          <div class="log-box" id="probeLog" style="min-height:90px;max-height:140px;">Нажмите «Запустить автоподбор» (режим: Быстрый или Полный).</div>
          <div id="probeMatrixWrap" style="display:none;margin-top:10px;">
            <div style="font-family:var(--mono);font-size:10.5px;color:var(--accent);margin-bottom:4px;">МАТРИЦА ДОМЕНОВ (TOP-5)</div>
            <pre class="code-line" id="probeMatrix" style="margin:0;max-height:170px;overflow:auto;white-space:pre;"></pre>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // ВСТРОЕННЫЕ И ЛОКАЛЬНЫЕ СТРАТЕГИИ</span><span class="dim" id="probeCandsMeta">1-CLICK APPLY</span></div>
          <div id="probeCandidates" style="display:flex;flex-direction:column;gap:8px;"></div>
        </section>

        <section class="block">
          <div class="sec-head"><span>03 // ХАБ И ОТКАТ</span><span class="dim">ZERODPI.SPACE</span></div>
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;">
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button class="btn btn-cy" id="btnHubFetch" type="button">↓ Подтянуть с zerodpi.space</button>
              <button class="btn" type="button" data-tab="diag">Проверить линию</button>
            </div>
            <button class="btn btn-warn" type="button" data-action="rollback_preview">Проверить откат (Dry-Run)</button>
          </div>
          <pre class="code-line" id="hubFetchOut" style="display:none;max-height:170px;overflow:auto;white-space:pre;word-break:normal;margin-top:8px;"></pre>
          <pre class="code-line" id="dryRunPreviewOut" style="display:none;max-height:140px;overflow:auto;white-space:pre;word-break:normal;margin-top:8px;"></pre>
        </section>
      </div>

      <!-- TAB 03: ROUTES -->
      <div id="tabRoutes" style="display:none;flex-direction:column;gap:12px;">
        <section class="block">
          <div class="sec-head"><span>01 // 4 ПОЛОСЫ ТРАФИКА</span><span class="dim">КАК НА ANDROID</span></div>
          <div class="grid-4">
            <div class="m-tile"><div style="display:flex;justify-content:space-between;margin-bottom:4px;"><span class="chip c-ok">DIRECT</span><strong id="cntDirect">Щит</strong></div><div style="font-size:11px;color:var(--muted);">Банки РФ, Госуслуги, игры</div></div>
            <div class="m-tile"><div style="display:flex;justify-content:space-between;margin-bottom:4px;"><span class="chip c-cy">TLS SPLIT</span><strong id="cntSplit">База</strong></div><div style="font-size:11px;color:var(--muted);">YouTube, Discord, Web</div></div>
            <div class="m-tile"><div style="display:flex;justify-content:space-between;margin-bottom:4px;"><span class="chip c-bl">TG-WS</span><strong>5 DC</strong></div><div style="font-size:11px;color:var(--muted);">WS 127.0.0.1:14443</div></div>
            <div class="m-tile"><div style="display:flex;justify-content:space-between;margin-bottom:4px;"><span class="chip c-am">VPN / RELAY</span><strong id="cntVpn">НЕТ</strong></div><div style="font-size:11px;color:var(--muted);">Только IP-блоки</div></div>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // ДОМЕНЫ И БАНКОВСКИЙ ЩИТ</span><span class="dim">БАНК LOCK</span></div>
          <div style="display:flex;gap:8px;margin-bottom:10px;">
            <input id="routeDomainIn" type="text" autocomplete="off" spellcheck="false" style="flex:1;" placeholder="Введите домен, например x.com или openai.com">
            <select id="routeLaneIn">
              <option value="split">TLS SPLIT (обход DPI)</option>
              <option value="direct">DIRECT (исключение)</option>
            </select>
            <button class="btn btn-cta" id="btnAddRoute" type="button">+ Добавить</button>
          </div>
          <div class="lane-list" id="routesList" style="max-height:220px;overflow-y:auto;"></div>
        </section>

        <section class="block">
          <div class="sec-head"><span id="vpnSecTitle">03 // ЛИЧНЫЙ VPN-КЛЮЧ ДЛЯ NEEDS_TUNNEL</span><span class="dim" id="vpnKeyBadge">НЕ ЗАДАН</span></div>
          <div id="vpnSubBox" style="display:none;margin-bottom:8px;gap:8px;align-items:center;flex-wrap:wrap;">
            <button id="btnOpenVpnPicker" type="button" style="flex:1;min-width:220px;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:7px 12px;background:var(--inset);border:1px solid rgba(34,211,238,0.48);border-radius:3px;color:var(--text);cursor:pointer;text-align:left;">
              <div style="min-width:0;">
                <div id="vpnActiveNodeName" style="font-family:var(--mono);font-size:12px;font-weight:700;color:#22D3EE;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">Сервер подписки</div>
                <div id="vpnActiveNodeSub" style="font-size:10.5px;color:var(--muted);">Нажмите, чтобы выбрать сервер ▾</div>
              </div>
              <span id="vpnActiveNodePing" style="font-family:var(--mono);font-size:11.5px;font-weight:700;"></span>
            </button>
            <button class="btn btn-cy" id="btnPingVpnNodes" type="button">⚡ Пинг</button>
            <button class="btn" id="btnRefreshVpnSub" type="button">↻ Обновить</button>
            <button class="btn btn-stop" id="btnDeleteVpnSub" type="button">Удалить подписку</button>
          </div>
          <div id="vpnSingleKeyBox" style="display:none;margin-bottom:8px;gap:8px;align-items:center;">
            <div id="vpnSingleKeyText" style="flex:1;padding:7px 10px;background:var(--inset);border:1px solid rgba(34,197,94,0.42);border-radius:3px;font-family:var(--mono);font-size:11.5px;color:#4ADE80;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"></div>
            <button class="btn btn-stop" id="btnDeleteSingleKey" type="button">Удалить ключ</button>
          </div>
          <div id="vpnKeyInputRow" style="display:flex;gap:8px;margin-bottom:8px;">
            <input id="vpnKeyIn" type="text" class="secret-input" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" name="zerodpi_vpn_uri" style="flex:1;" placeholder="https://sub... · vless:// · trojan:// · hy2:// · ss:// · wg://">
            <button class="btn btn-cta" id="btnSaveVpnKey" type="button">Сохранить ключ</button>
            <button class="btn" id="btnCancelVpnEdit" type="button" style="display:none;">Отмена</button>
          </div>
          <div class="lane-sub" id="vpnKeySummary" style="margin-bottom:10px;">Ключ хранится локально в config.yaml (не попадает в QR и отчёты). Используется только для доменов с IP-блокировкой.</div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;padding-top:8px;border-top:1px solid var(--grid);flex-wrap:wrap;">
            <span style="font-size:12px;color:var(--muted);">Экспорт JSON-правил для sing-box / Happ</span>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button class="btn" id="btnToggleVpnEdit" type="button" style="display:none;">+ Заменить подписку / ключ</button>
              <button class="btn" id="btnCopySingbox" type="button" style="display:none;">Копировать JSON</button>
              <button class="btn btn-cy" id="btnExportSingbox" type="button">Экспорт sing-box</button>
            </div>
          </div>
          <pre class="code-line" id="singboxOut" style="display:none;max-height:140px;overflow:auto;"></pre>
        </section>

        <div id="vpnPickerModal" style="display:none;position:fixed;inset:0;background:rgba(4,7,12,0.74);z-index:1200;align-items:center;justify-content:center;padding:24px;">
          <div id="vpnPickerCard" style="width:min(740px,100%);max-height:85vh;background:var(--panel);border:1.5px solid #22D3EE;border-radius:5px;padding:16px;display:flex;flex-direction:column;gap:10px;box-shadow:0 24px 60px rgba(0,0,0,0.65);">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;">
              <span id="vpnPickerTitle" style="font-family:var(--mono);font-size:12px;font-weight:700;color:#22D3EE;">ВЫБОР СЕРВЕРА</span>
              <div style="display:flex;align-items:center;gap:10px;">
                <span id="vpnPickerStats" style="font-family:var(--mono);font-size:11px;color:#4ADE80;"></span>
                <button class="btn" id="btnCloseVpnPicker" type="button" style="height:28px;padding:0 10px;">✕ Закрыть</button>
              </div>
            </div>
            <div id="vpnCountryChips" style="display:flex;gap:6px;flex-wrap:wrap;"></div>
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
              <input id="vpnNodeSearch" type="text" autocomplete="off" spellcheck="false" style="flex:1;min-width:180px;" placeholder="Поиск по стране, названию, протоколу...">
              <button class="btn btn-cy" id="btnModalPingVpn" type="button">⚡ Пинг</button>
              <button class="btn" id="btnSortVpnPing" type="button">По списку</button>
              <button class="btn btn-cta" id="btnBestVpnNode" type="button">⚡ Лучший</button>
            </div>
            <div id="vpnNodeList" style="flex:1;min-height:220px;max-height:380px;overflow-y:auto;background:var(--inset);border:1px solid var(--grid);border-radius:3px;padding:6px;display:flex;flex-direction:column;gap:5px;"></div>
          </div>
        </div>
      </div>

      <!-- TAB 04: TG-WS -->
      <div id="tabTgws" style="display:none;flex-direction:column;gap:12px;">
        <section class="block block-ok" id="tgwsMainBlock">
          <div class="sec-head"><span>01 // ЛОКАЛЬНЫЙ ПРОКСИ (MTPROTO + SOCKS5)</span><span class="dim">127.0.0.1:14443</span></div>
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
            <div>
              <div style="font-family:var(--mono);font-size:20px;font-weight:700;display:flex;align-items:center;gap:10px;">
                127.0.0.1:14443 <span class="chip" id="tgwsChip">ПРОВЕРКА</span>
              </div>
              <div style="font-family:var(--mono);font-size:11px;color:var(--muted);margin-top:4px;">MTProto Obfuscated2 (рекомендуется) + SOCKS5 → DC2/DC4 (149.154.167.220) + WSS</div>
              <div style="font-family:var(--mono);font-size:10.5px;color:#FCA5A5;margin-top:4px;display:none;" id="tgwsErrLine"></div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button class="btn btn-cy" id="btnConnectTg" type="button">⚡ Подключить Telegram</button>
              <button class="btn" id="btnCopyTgMtproto" type="button">Копировать tg://proxy</button>
              <button class="btn" id="btnCopyTgSocks" type="button" data-copy="tg://socks?server=127.0.0.1&amp;port=14443">Копировать tg://socks</button>
              <button class="btn btn-cta" id="btnToggleTgws" type="button">Запустить прокси</button>
            </div>
          </div>
          <div class="matrix" style="margin-top:12px;">
            <div class="m-cell"><span style="color:var(--muted);">MTPROTO</span><span style="color:#4ADE80;font-weight:700;" id="tgwsMtCount">0</span></div>
            <div class="m-cell"><span style="color:var(--muted);">WS ТУННЕЛЕЙ</span><span style="color:var(--accent);font-weight:700;" id="tgwsWsCount">0</span></div>
            <div class="m-cell"><span style="color:var(--muted);">АКТИВНЫХ</span><span style="font-weight:700;" id="tgwsActiveCount">0</span></div>
            <div class="m-cell"><span style="color:var(--muted);">ОШИБОК</span><span style="color:#FBBF24;font-weight:700;" id="tgwsErrCount">0</span></div>
          </div>
        </section>

        <section class="block">
          <div class="sec-head">
            <span>02 // TELEGRAM DC1–DC5</span>
            <div style="display:flex;align-items:center;gap:8px;">
              <span class="dim">KWS*.WEB.TELEGRAM.ORG</span>
              <button class="btn" id="btnProbeTgDcs" type="button" style="height:24px;padding:0 10px;font-size:10px;">Проверить DC1–DC5</button>
            </div>
          </div>
          <div class="grid-5">
            <div class="m-tile" id="dcTile1"><strong>DC1</strong><div style="font-size:11px;color:var(--muted);">Miami</div><div style="font-family:var(--mono);font-size:10px;color:#6E829F;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">kws1.web.telegram.org</div><div style="font-family:var(--mono);font-size:10px;color:var(--muted);margin-top:4px;" id="dcStatus1">—</div></div>
            <div class="m-tile" id="dcTile2" style="border-color:rgba(34,211,238,0.5);"><strong>DC2</strong><div style="font-size:11px;color:var(--muted);">Amsterdam</div><div style="font-family:var(--mono);font-size:10px;color:var(--accent);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">kws2.web.telegram.org</div><div style="font-family:var(--mono);font-size:10px;color:var(--accent);margin-top:4px;" id="dcStatus2">149.154.167.220</div></div>
            <div class="m-tile" id="dcTile3"><strong>DC3</strong><div style="font-size:11px;color:var(--muted);">Miami</div><div style="font-family:var(--mono);font-size:10px;color:#6E829F;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">kws3.web.telegram.org</div><div style="font-family:var(--mono);font-size:10px;color:var(--muted);margin-top:4px;" id="dcStatus3">—</div></div>
            <div class="m-tile" id="dcTile4" style="border-color:rgba(34,211,238,0.35);"><strong>DC4</strong><div style="font-size:11px;color:var(--muted);">Amsterdam</div><div style="font-family:var(--mono);font-size:10px;color:var(--accent);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">kws4.web.telegram.org</div><div style="font-family:var(--mono);font-size:10px;color:var(--accent);margin-top:4px;" id="dcStatus4">149.154.167.220</div></div>
            <div class="m-tile" id="dcTile5"><strong>DC5</strong><div style="font-size:11px;color:var(--muted);">Singapore</div><div style="font-family:var(--mono);font-size:10px;color:#6E829F;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">kws5.web.telegram.org</div><div style="font-family:var(--mono);font-size:10px;color:var(--muted);margin-top:4px;" id="dcStatus5">—</div></div>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>03 // WSS-РЕЛЕЙ ДЛЯ DC1 / DC3 / DC5 (ОПЦИОНАЛЬНО)</span><span class="dim">CF WORKER / FALLBACK</span></div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
            <input type="text" id="tgwsRelayInput" autocomplete="off" spellcheck="false" placeholder="wss://your-worker.workers.dev" style="flex:1;min-width:240px;height:34px;background:var(--inset);border:1px solid var(--grid);color:var(--text);padding:0 10px;font-family:var(--mono);font-size:11.5px;">
            <button class="btn btn-cta" id="btnSaveTgRelay" type="button">Сохранить</button>
          </div>
          <div style="font-size:11.5px;color:var(--muted);margin-top:6px;">DC2 и DC4 работают напрямую через <code>149.154.167.220</code>. Если нужны каналы/медиа на заблокированных DC1, DC3 или DC5 — укажите свой WSS-релей (например, Cloudflare Worker); для DC2/DC4 останется быстрый прямой канал.</div>
        </section>
      </div>

      <!-- TAB 05: DIAG -->
      <div id="tabDiag" style="display:none;flex-direction:column;gap:12px;">
        <section class="block block-cy">
          <div class="sec-head"><span>01 // ЗАПИСЬ ТРАФИКА И ОТЧЁТ</span><span class="dim" id="diagTraceBadge">ЗАПИСЬ ВЫКЛ</span></div>
          <div style="font-size:12.5px;color:var(--muted);line-height:1.5;margin-bottom:10px;">
            Чтобы не гадать, почему не открываются демки или звонок Discord: <b>1)</b> нажмите <b>Начать запись</b>, <b>2)</b> включите демку/звонок на 15–30 сек, <b>3)</b> нажмите <b>Собрать отчёт (.txt)</b> и отправьте файл (VPN-ключи, подписки и токены вырезаются автоматически).
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
            <button class="btn btn-cy" id="btnToggleTrace" type="button">Начать запись (3 мин)</button>
            <button class="btn btn-cta" id="btnExportDiag" type="button">Собрать отчёт (.txt)</button>
            <button class="btn" id="btnOpenLogsDir" type="button">Открыть папку логов</button>
            <a class="btn" id="btnDownloadDiag" href="#" style="display:none;text-decoration:none;align-items:center;">Скачать .txt</a>
          </div>
          <div style="font-family:var(--mono);font-size:10.5px;color:var(--muted);margin-top:8px;word-break:break-all;" id="diagExportInfo">Папки логов: %ProgramData%\ZeroDPI\logs · &lt;папка установки&gt;\logs</div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // ДИАГНОСТИКА КОНФЛИКТОВ И ЛИНИИ</span><span class="dim">ZERODPI DOCTOR</span></div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
            <div style="font-size:13px;color:var(--muted);">Проверяет права, конфликты <code>winws</code> / <code>GoodbyeDPI</code> / <code>WinDivert</code>, фильтр портов, адаптеры, защиту игр Riot и связь с <code>zerodpi.space</code>.</div>
            <button class="btn btn-cta" id="btnRunDiag" type="button">Запустить Doctor</button>
          </div>
        </section>

        <section class="block">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;padding-bottom:5px;border-bottom:1px solid var(--grid);gap:8px;">
            <div style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
              <span style="font-family:var(--mono);font-size:10.5px;font-weight:600;color:var(--accent);">03 // ЖУРНАЛ И РЕЗУЛЬТАТ ПРОВЕРКИ</span>
              <span class="dim" id="diagLogFile" style="margin-left:8px;font-size:10px;"></span>
            </div>
            <button class="btn" id="btnRefreshDiagLogs" type="button" style="height:26px;padding:0 10px;font-size:10px;flex-shrink:0;">↻ Обновить</button>
          </div>
          <div class="log-box" id="diagLog" style="max-height:340px;">Загрузка логов...</div>
        </section>
      </div>

      <!-- TAB 06: QR -->
      <div id="tabQr" style="display:none;flex-direction:column;gap:12px;">
        <section class="block block-cy">
          <div class="sec-head"><span>01 // QR-КОД СИНХРОНИЗАЦИИ</span><span class="dim">ZDPI-QR1</span></div>
          <div class="qr-row">
            <div class="qr-box" id="qrSvgBox">Генерация...</div>
            <div>
              <div style="font-size:17px;font-weight:700;">Перенос настроек на Android</div>
              <div style="font-size:12.5px;color:var(--muted);margin-top:4px;">Отсканируйте QR во вкладке «Синхр.» на телефоне — стратегия и 4 полосы перенесутся без приватных ключей.</div>
              <div class="code-line" id="qrCodeText">—</div>
              <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <button class="btn btn-cta" id="btnCopyQr" type="button">Копировать код</button>
                <button class="btn" id="btnReloadQr" type="button">Обновить QR</button>
                <span class="chip c-ok" style="padding:7px 10px;">СЕКРЕТЫ СКРЫТЫ</span>
              </div>
            </div>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // СОСТАВ ПАКЕТА</span><span class="dim">SHA-256 OK</span></div>
          <div class="grid-3">
            <div class="lane-row" style="margin:0;"><span>Стратегия</span><strong id="qrStratName" style="font-family:var(--mono);color:var(--accent);">—</strong></div>
            <div class="lane-row" style="margin:0;"><span>NEEDS_TUNNEL</span><strong id="qrTunnelCount" style="font-family:var(--mono);color:#FBBF24;">0</strong></div>
            <div class="lane-row" style="margin:0;"><span>Формат QR</span><strong style="font-family:var(--mono);">ZDPI-QR1</strong></div>
          </div>
        </section>
      </div>

      <!-- TAB 07: SETTINGS -->
      <div id="tabSettings" style="display:none;flex-direction:column;gap:12px;">
        <section class="block">
          <div class="sec-head"><span>01 // ТЕЛЕМЕТРИЯ, ОБНОВЛЕНИЯ И РАСШИРЕНИЕ</span><span class="dim">CONFIG.YAML</span></div>
          <div class="lane-list">
            <div class="lane-row">
              <div><strong>Анонимная телеметрия (ASN + успех)</strong><div class="lane-sub">Включена по умолчанию (можно отключить): отправляет обезличенный отчёт (ASN + успех стратегии) на zerodpi.space без приватных ключей</div></div>
              <div class="t-sw">
                <button class="sw-opt" id="setAutoReportOn" type="button" data-setting="auto_report" data-val="true">ВКЛ</button>
                <button class="sw-opt" id="setAutoReportOff" type="button" data-setting="auto_report" data-val="false">ВЫКЛ</button>
              </div>
            </div>
            <div class="lane-row">
              <div><strong>Проверка обновлений при запуске</strong><div class="lane-sub">Первичный источник: zerodpi.space, резерв: GitHub Releases</div></div>
              <div class="t-sw">
                <button class="sw-opt" id="setCheckUpdOn" type="button" data-setting="check_updates" data-val="true">ВКЛ</button>
                <button class="sw-opt" id="setCheckUpdOff" type="button" data-setting="check_updates" data-val="false">ВЫКЛ</button>
              </div>
            </div>
            <div class="lane-row">
              <div><strong>Широкие UDP-порты Discord (голос)</strong><div class="lane-sub">Исправляет ошибку «Нет маршрута» в голосовых каналах на нестандартных портах. Игры, античиты и порты Riot (5000–5500, 7000–8500) исключены.</div></div>
              <div class="t-sw">
                <button class="sw-opt" id="setDiscordUdpOn" type="button" data-setting="discord_any_udp_port" data-val="true">ВКЛ</button>
                <button class="sw-opt" id="setDiscordUdpOff" type="button" data-setting="discord_any_udp_port" data-val="false">ВЫКЛ</button>
              </div>
            </div>
            <div class="lane-row" style="flex-direction:column;align-items:stretch;gap:8px;">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
                <div>
                  <strong>Расширение для Chrome / Edge (опционально)</strong>
                  <div class="lane-sub">Добавляет текущий сайт в обход DPI или исключения в 1 клик прямо из браузера. Для работы ZeroDPI устанавливать не обязательно.</div>
                </div>
                <button class="btn btn-cy" id="btnCopyTrayToken" type="button">Копировать токен расширения</button>
              </div>
              <details style="font-family:var(--mono);font-size:11px;color:var(--muted);">
                <summary style="cursor:pointer;color:var(--accent);">Как подключить расширение (4 шага)</summary>
                <div style="margin-top:6px;line-height:1.6;">
                  1. Запустите ZeroDPI Tray (значок в трее открывает локальный мост <code>127.0.0.1:18499</code>).<br>
                  2. Откройте <code>chrome://extensions</code> или <code>edge://extensions</code> и включите <b>Режим разработчика</b>.<br>
                  3. Нажмите <b>Загрузить распакованное расширение</b> и выберите папку <code id="extPathHint">extensions\browser</code>.<br>
                  4. Нажмите «Копировать токен расширения» выше и вставьте его в окне расширения (<code>tray-bridge.token</code>).
                </div>
              </details>
            </div>
          </div>
        </section>

        <div class="bot-2col">
          <section class="block">
            <div class="sec-head"><span>02 // ПРОВЕРКА ОБНОВЛЕНИЙ</span><span class="dim">ZERODPI.SPACE</span></div>
            <div class="lane-row" style="margin-bottom:10px;"><span>Текущая версия</span><strong style="font-family:var(--mono);color:#4ADE80;" id="setVersion">v1.0.0</strong></div>
            <button class="btn btn-cta" id="btnCheckUpdates" style="width:100%;" type="button">Проверить обновления сейчас</button>
            <div class="code-line" id="updResult" style="display:none;"></div>
          </section>
          <section class="block">
            <div class="sec-head"><span>03 // РЕЗЕРВНОЕ ВОССТАНОВЛЕНИЕ</span><span class="dim">ZAPRET BACKUP</span></div>
            <div style="display:flex;flex-direction:column;gap:8px;">
              <button class="btn" style="width:100%;" type="button" data-action="rollback_preview">Проверить откат (Dry-Run)</button>
              <button class="btn btn-warn" style="width:100%;" type="button" data-action="rollback" data-confirm="Удалить службу ZeroDPI и откатить изменения к исходному zapret?">Откатить и вернуть zapret</button>
              <button class="btn btn-stop" style="width:100%;" type="button" data-action="uninstall" data-confirm="Удалить службу ZeroDPI из системы?">Удалить службу ZeroDPI</button>
            </div>
            <pre class="code-line" id="rollbackPreviewOut" style="display:none;max-height:130px;overflow:auto;white-space:pre-wrap;margin-top:8px;"></pre>
          </section>
        </div>
      </div>
    </main>
  </div>
</div>

<div class="toast" id="toast"></div>
<script src="/app.js"></script>
</body>
</html>
"#####;

pub const APP_JS: &str = r#####"(function () {
'use strict';

let csrfToken = '';
let probeMode = 'quick';
let currentQrCode = '';
let currentSingboxJson = '';
let currentMtprotoLink = 'tg://proxy?server=127.0.0.1&port=14443&secret=dd7a65726f6470697467777370726f7879';
let tgwsListening = false;
let probeTimer = null;
let probeRunning = false;
let lastNotifiedProbeId = 0;
let lastServiceOnline = false;
let lastDiscovered = [];
let lastDiscoveredFromCache = false;
let lastBuiltinStrategies = [];
let lastActiveStrategy = '';
let lastActiveHash = '';
let lastActiveTechniques = '';
let applyingStrategyId = null;
let diagTraceEnabled = false;
let lastDiagExportFile = '';
let activeTab = 'home';
let toastTimer = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

function toast(msg, kind) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast' + (kind === 'ok' ? ' toast-ok' : (kind === 'err' ? ' toast-err' : (kind === 'warn' ? ' toast-warn' : '')));
  el.style.display = 'block';
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { el.style.display = 'none'; }, 3400);
}

function formatUptime(secs) {
  const s = Math.max(0, Number(secs) || 0);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = Math.floor(s % 60);
  if (h > 0) return h + 'ч ' + String(m).padStart(2, '0') + 'м ' + String(rem).padStart(2, '0') + 'с';
  if (m > 0) return m + 'м ' + String(rem).padStart(2, '0') + 'с';
  return rem + 'с';
}

async function withBusyButton(btn, fn) {
  if (!btn || btn.disabled) return;
  btn.disabled = true;
  try {
    return await fn();
  } finally {
    if (btn.dataset && btn.dataset.keepDisabled === '1') {
      btn.disabled = true;
    } else {
      btn.disabled = false;
    }
  }
}

async function ensureCsrf() {
  if (csrfToken) return csrfToken;
  const res = await fetch('/api/csrf', { credentials: 'same-origin' });
  const data = await res.json().catch(function () { return {}; });
  if (!res.ok || !data.csrf_token) {
    throw new Error(data.error || 'Не удалось получить CSRF-токен');
  }
  csrfToken = data.csrf_token;
  return csrfToken;
}

async function api(path, opts) {
  opts = opts || {};
  const method = (opts.method || 'GET').toUpperCase();
  const headers = Object.assign({}, opts.headers || {});
  if (method !== 'GET') {
    headers['X-ZeroDPI-CSRF'] = await ensureCsrf();
  }
  if (opts.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, { headers: headers }));
  const text = await res.text();
  let json = {};
  try { json = JSON.parse(text); } catch (_) {}
  if (!res.ok) throw new Error(json.error || text || ('HTTP ' + res.status));
  return json;
}

function openTab(name) {
  activeTab = name;
  const map = { home: 'tabHome', probe: 'tabProbe', routes: 'tabRoutes', tgws: 'tabTgws', diag: 'tabDiag', qr: 'tabQr', settings: 'tabSettings' };
  const nav = { home: 'navHome', probe: 'navProbe', routes: 'navRoutes', tgws: 'navTgws', diag: 'navDiag', qr: 'navQr', settings: 'navSettings' };
  Object.keys(map).forEach(function (k) {
    document.getElementById(map[k]).style.display = k === name ? 'flex' : 'none';
    document.getElementById(nav[k]).classList.toggle('active', k === name);
  });
  if (name === 'routes') loadRoutes();
  if (name === 'tgws') loadTgws();
  if (name === 'diag') { loadDiagLogs(); loadTraceStatus(); }
  if (name === 'qr') loadQr();
  if (name === 'settings') loadSettings();
}

async function copyText(v) {
  try { await navigator.clipboard.writeText(v); toast('Скопировано', 'ok'); } catch (_) { toast('Не удалось скопировать', 'err'); }
}

async function loadStatus() {
  try {
    const s = await api('/api/status');
    const online = Boolean(s.service && s.service.running);
    const strat = (s.service && s.service.strategy_name) || s.default_strategy || 'builtin';
    const activeHash = String((s.service && s.service.genome_hash) || '').trim().toLowerCase();
    const stratDisplay = (activeHash && strat.toLowerCase().indexOf(activeHash) === -1)
      ? (strat + ' · ' + activeHash.slice(0, 12))
      : strat;
    document.getElementById('sideServiceBlock').className = 'block ' + (online ? 'block-ok' : 'block-bad');
    document.getElementById('sideStateTag').textContent = online ? 'ACTIVE' : 'OFFLINE';
    document.getElementById('sideStateTag').style.color = online ? '#4ADE80' : '#FCA5A5';
    document.getElementById('sideServiceTitle').textContent = online ? 'Обход активен' : 'Служба остановлена';
    document.getElementById('sideStrategy').textContent = stratDisplay + ' · WinDivert';

    const sideActionBtn = document.getElementById('btnStopService');
    if (sideActionBtn && !sideActionBtn.disabled) {
      if (online) {
        sideActionBtn.textContent = 'Остановить';
        sideActionBtn.className = 'btn btn-stop';
        sideActionBtn.setAttribute('data-action', 'stop');
      } else {
        sideActionBtn.textContent = 'Запустить';
        sideActionBtn.className = 'btn btn-cta';
        sideActionBtn.setAttribute('data-action', 'start');
      }
    }

    const segs = document.querySelectorAll('#homeSegBar .seg');
    segs.forEach(function (seg) {
      seg.className = 'seg' + (online ? ' ok' : '');
    });

    document.getElementById('telPackets').textContent = String((s.service && s.service.packets_desynced) || 0);
    document.getElementById('telReflex').textContent = String((s.service && s.service.reflex_promoted_hosts) || 0);
    document.getElementById('telTgws').textContent = s.tgws_listening ? 'OK (14443)' : 'OFF';
    document.getElementById('telTgws').style.color = s.tgws_listening ? '#4ADE80' : '#8EA0B8';
    const admEl = document.getElementById('kvAdmin');
    if (admEl) {
      admEl.textContent = s.is_admin ? 'Админ ✓' : 'Нет прав админа';
      admEl.style.color = s.is_admin ? '#4ADE80' : '#FBBF24';
    }
    const dirEl = document.getElementById('kvDir');
    const fullDir = s.zapret_dir || '.';
    dirEl.textContent = s.zapret_dir_short || fullDir;
    dirEl.title = fullDir;
    const extHintEl = document.getElementById('extPathHint');
    if (extHintEl) extHintEl.textContent = fullDir.replace(/[\\/]+$/, '') + '\\extensions\\browser';
    document.getElementById('kvUptime').textContent = formatUptime((s.service && s.service.uptime_secs) || 0);
    document.getElementById('homeStrategyName').textContent = stratDisplay;
    document.getElementById('homeSeen').textContent = String((s.service && s.service.packets_seen) || 0);
    document.getElementById('homeDesync').textContent = String((s.service && s.service.packets_desynced) || 0);
    document.getElementById('topMeta').textContent = 'v' + (s.version || '1.0.0') + ' · Ed25519';

    lastServiceOnline = online;
    lastBuiltinStrategies = s.builtin_strategies || [];
    lastActiveStrategy = strat;
    lastActiveHash = activeHash;
    lastActiveTechniques = String(s.active_strategy_techniques || '');
    if ((!lastDiscovered || lastDiscovered.length === 0)
        && Array.isArray(s.discovered_strategies)
        && s.discovered_strategies.length > 0
        && !probeRunning) {
      lastDiscovered = s.discovered_strategies;
      lastDiscoveredFromCache = Boolean(s.discovered_from_cache);
    }
    renderCandidates(lastBuiltinStrategies, strat, activeHash, online);
  } catch (e) {
    toast(e.message, 'err');
  }
}

function isCandidateApplied(c, activeStrat, activeHash, isOnline) {
  if (!isOnline) return false;
  const candHash = String((c && c.hash) || '').trim().toLowerCase();
  const actHash = String(activeHash || '').trim().toLowerCase();
  if (actHash && candHash) {
    return actHash === candHash || actHash.startsWith(candHash) || candHash.startsWith(actHash);
  }
  const stratStr = String(activeStrat || '').trim();
  if (candHash && stratStr.toLowerCase().indexOf(candHash) !== -1) {
    return true;
  }
  return Boolean(c && c.name && c.name === stratStr);
}

function buildPinnedActiveRow(activeStrat, activeHash, isOnline) {
  if (!isOnline) return '';
  const name = String(activeStrat || '').trim();
  const shortHash = String(activeHash || '').trim().toLowerCase().slice(0, 12);
  if (!name && !shortHash) return '';
  const techSuffix = lastActiveTechniques ? (' · ' + esc(lastActiveTechniques)) : '';
  return `
    <div class="strip applied">
      <div class="rk-num">★</div>
      <div>
        <div style="font-size:14px;font-weight:700;">${esc(name || 'Активная стратегия')} <span class="chip c-ok" style="margin-left:6px;">ПРИМЕНЕНА</span></div>
        <div style="font-family:var(--mono);font-size:10.5px;color:var(--muted);">hash: ${esc(shortHash || '—')} · активная стратегия службы${techSuffix}</div>
      </div>
      <div style="display:flex;justify-content:flex-end;">
        <button class="btn btn-cy" type="button" disabled>ПРИМЕНЕНА</button>
      </div>
    </div>
  `;
}

function renderCandidates(builtinList, activeStrat, activeHash, isOnline) {
  const candsEl = document.getElementById('probeCandidates');
  const metaEl = document.getElementById('probeCandsMeta');
  if (lastDiscovered && lastDiscovered.length > 0) {
    if (metaEl) {
      metaEl.textContent = lastDiscoveredFromCache
        ? 'ИЗ КЭША · 1-CLICK APPLY'
        : 'РЕЗУЛЬТАТ ПОДБОРА · 1-CLICK APPLY';
    }
    let anyApplied = false;
    const rowsHtml = lastDiscovered.map(function (c, idx) {
      const targetId = c.hash || c.name;
      const applied = isCandidateApplied(c, activeStrat, activeHash, isOnline);
      if (applied) anyApplied = true;
      const isApplying = Boolean(applyingStrategyId && applyingStrategyId === targetId);
      const label = isApplying ? 'Применяю...' : (applied ? 'ПРИМЕНЕНА' : 'Применить');
      const appliedChip = applied ? ' <span class="chip c-ok" style="margin-left:6px;">ПРИМЕНЕНА</span>' : '';
      return `
        <div class="strip ${applied ? 'applied' : ''}">
          <div class="rk-num">#${idx + 1}</div>
          <div>
            <div style="font-size:14px;font-weight:700;">${esc(c.name)} <span style="font-family:var(--mono);font-size:11.5px;color:#4ADE80;">${esc(c.success)}</span>${appliedChip}</div>
            <div style="font-family:var(--mono);font-size:10.5px;color:var(--muted);">hash: ${esc(c.hash || '—')} · fitness: ${esc(c.fitness)} · ${esc(c.techniques)}</div>
          </div>
          <div style="display:flex;justify-content:flex-end;">
            <button class="btn ${applied ? 'btn-cy' : ''}" type="button" data-apply="${esc(targetId)}" ${(isApplying || applied) ? 'disabled' : ''}>${label}</button>
          </div>
        </div>
      `;
    }).join('');
    const pinnedHtml = anyApplied ? '' : buildPinnedActiveRow(activeStrat, activeHash, isOnline);
    candsEl.innerHTML = pinnedHtml + rowsHtml;
    return;
  }
  if (metaEl) metaEl.textContent = 'СТАНДАРТНЫЕ · 1-CLICK APPLY';
  let anyApplied = false;
  const rowsHtml = (builtinList || []).map(function (c, idx) {
    const targetId = c.hash || c.id || c.name;
    const applied = isCandidateApplied(c, activeStrat, activeHash, isOnline);
    if (applied) anyApplied = true;
    const isApplying = Boolean(applyingStrategyId && applyingStrategyId === targetId);
    const label = isApplying ? 'Применяю...' : (applied ? 'ПРИМЕНЕНА' : 'Применить');
    const appliedChip = applied ? ' <span class="chip c-ok" style="margin-left:6px;">ПРИМЕНЕНА</span>' : '';
    return `
      <div class="strip ${applied ? 'applied' : ''}">
        <div class="rk-num">#${idx + 1}</div>
        <div><div style="font-size:14px;font-weight:700;">${esc(c.name)}${appliedChip}</div><div style="font-family:var(--mono);font-size:10.5px;color:var(--muted);">branches: ${Number(c.branches) || 0} · builtin</div></div>
        <div style="display:flex;justify-content:flex-end;">
          <button class="btn ${applied ? 'btn-cy' : ''}" type="button" data-apply="${esc(targetId)}" ${(isApplying || applied) ? 'disabled' : ''}>${label}</button>
        </div>
      </div>
    `;
  }).join('');
  const pinnedHtml = anyApplied ? '' : buildPinnedActiveRow(activeStrat, activeHash, isOnline);
  candsEl.innerHTML = pinnedHtml + rowsHtml;
}

async function serviceAction(action, confirmPrompt, triggerBtn) {
  let confirmed = false;
  if (confirmPrompt) {
    if (!window.confirm(confirmPrompt)) return;
    confirmed = true;
  }
  await withBusyButton(triggerBtn || { disabled: false }, async function () {
    try {
      const r = await api('/api/service/action', {
        method: 'POST',
        body: JSON.stringify({ action: action, confirm: confirmed })
      });
      if (action === 'rollback_preview') {
        const fromProbe = Boolean(triggerBtn && triggerBtn.closest && triggerBtn.closest('#tabProbe'));
        const prevEl = document.getElementById(fromProbe ? 'dryRunPreviewOut' : 'rollbackPreviewOut');
        if (prevEl) {
          prevEl.style.display = 'block';
          prevEl.textContent = r.message || 'Проверка отката выполнена.';
        }
        toast('Проверка отката завершена', 'ok');
      } else {
        toast(r.message || 'Команда выполнена', 'ok');
      }
      loadStatus();
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function reloadService() {
  const btn = document.getElementById('btnReloadLists');
  await withBusyButton(btn, async function () {
    try {
      const r = await api('/api/service/reload', { method: 'POST', body: '{}' });
      toast(r.message || 'Списки обновлены', 'ok');
      loadStatus();
    } catch (e) { toast(e.message, 'err'); }
  });
}

function setProbeMode(m) {
  if (probeRunning) return;
  probeMode = m === 'full' ? 'full' : 'quick';
  document.getElementById('probeModeQuick').classList.toggle('active', probeMode === 'quick');
  document.getElementById('probeModeFull').classList.toggle('active', probeMode === 'full');
}

function setProbeRunningUi(running) {
  probeRunning = Boolean(running);
  const btn = document.getElementById('btnStartProbe');
  if (btn) {
    btn.textContent = probeRunning ? 'Остановить подбор' : 'Запустить автоподбор';
    btn.className = 'btn ' + (probeRunning ? 'btn-stop' : 'btn-cta');
  }
  const q = document.getElementById('probeModeQuick');
  const f = document.getElementById('probeModeFull');
  if (q) q.disabled = probeRunning;
  if (f) f.disabled = probeRunning;
}

async function startProbe() {
  try {
    lastDiscovered = [];
    lastDiscoveredFromCache = false;
    const wrap = document.getElementById('probeMatrixWrap');
    if (wrap) wrap.style.display = 'none';
    const mat = document.getElementById('probeMatrix');
    if (mat) mat.textContent = '';
    await api('/api/probe/start', { method: 'POST', body: JSON.stringify({ mode: probeMode }) });
    setProbeRunningUi(true);
    document.getElementById('probeProgFill').style.width = '10%';
    document.getElementById('probeSummary').textContent = 'Выполняется реальный подбор на вашей линии (' + (probeMode === 'full' ? 'Полный' : 'Быстрый') + ')...';
    if (probeTimer) clearInterval(probeTimer);
    probeTimer = setInterval(pollProbe, 900);
    pollProbe();
  } catch (e) { toast(e.message, 'err'); }
}

async function stopProbe() {
  try {
    const r = await api('/api/probe/stop', { method: 'POST', body: '{}' });
    if (probeTimer) {
      clearInterval(probeTimer);
      probeTimer = null;
    }
    setProbeRunningUi(false);
    document.getElementById('probeProgFill').style.width = '0%';
    document.getElementById('probeSummary').textContent = 'Подбор остановлен пользователем';
    toast(r.message || 'Подбор остановлен', 'warn');
    await pollProbe();
    loadStatus();
  } catch (e) { toast(e.message, 'err'); }
}

async function pollProbe() {
  try {
    const p = await api('/api/probe/status');
    const logEl = document.getElementById('probeLog');
    if (p.lines && p.lines.length > 0) {
      logEl.textContent = p.lines.join('\n');
      logEl.scrollTop = logEl.scrollHeight;
    } else if (p.running) {
      logEl.textContent = 'Ожидание вывода...';
    }
    const pct = (typeof p.progress === 'number') ? p.progress : (p.running ? 10 : 0);
    document.getElementById('probeProgFill').style.width = pct + '%';
    if (p.domain_matrix && p.domain_matrix.length > 0) {
      const wrap = document.getElementById('probeMatrixWrap');
      const mat = document.getElementById('probeMatrix');
      if (wrap && mat) {
        mat.textContent = p.domain_matrix.join('\n');
        wrap.style.display = 'block';
      }
    }
    if (p.running) {
      setProbeRunningUi(true);
      document.getElementById('probeSummary').textContent =
        p.status_line || ('Выполняется реальный подбор (' + (p.mode === 'full' ? 'Полный' : 'Быстрый') + ')...');
      if (!probeTimer) {
        probeTimer = setInterval(pollProbe, 900);
      }
    }
    if (p.discovered && p.discovered.length > 0) {
      lastDiscovered = p.discovered;
      lastDiscoveredFromCache = Boolean(p.from_cache);
      renderCandidates(lastBuiltinStrategies, lastActiveStrategy, lastActiveHash, lastServiceOnline);
    }
    if (!p.running && !p.finished && p.from_cache && p.discovered && p.discovered.length > 0) {
      document.getElementById('probeSummary').textContent =
        p.status_line || ('Загружены сохранённые стратегии прошлого подбора (' + p.discovered.length + ')');
    }
    if (!p.running && p.finished) {
      if (probeTimer) {
        clearInterval(probeTimer);
        probeTimer = null;
      }
      setProbeRunningUi(false);
      if (p.cancelled) {
        document.getElementById('probeSummary').textContent = 'Подбор остановлен пользователем';
      } else if (p.auto_applied) {
        document.getElementById('probeSummary').textContent =
          p.status_line || ('Автоматически применена #1: ' + (p.applied_strategy || ''));
        if (p.applied_strategy) lastActiveStrategy = p.applied_strategy;
        if (p.applied_hash) lastActiveHash = p.applied_hash;
        lastServiceOnline = true;
        renderCandidates(lastBuiltinStrategies, lastActiveStrategy, lastActiveHash, lastServiceOnline);
        if (p.probe_id && p.probe_id !== lastNotifiedProbeId) {
          lastNotifiedProbeId = p.probe_id;
          toast('Автоматически выбрана и применена #1: ' + (p.applied_strategy || ''), 'ok');
        }
      } else if (p.auto_apply_error) {
        document.getElementById('probeSummary').textContent =
          p.status_line || 'Подбор завершён · не удалось применить #1';
        if (p.probe_id && p.probe_id !== lastNotifiedProbeId) {
          lastNotifiedProbeId = p.probe_id;
          toast('Подбор завершён, автоприменение не удалось: ' + p.auto_apply_error, 'warn');
        }
      } else {
        document.getElementById('probeSummary').textContent = p.success
          ? (p.status_line || ('Подбор завершён' + (lastDiscovered.length ? ' · найдено ' + lastDiscovered.length + ' стратегий' : '')))
          : (p.status_line || 'Подбор завершился с ошибкой');
      }
      loadStatus();
    }
  } catch (_) {}
}

async function applyStrategy(id, triggerBtn) {
  applyingStrategyId = id;
  renderCandidates(lastBuiltinStrategies, lastActiveStrategy, lastActiveHash, lastServiceOnline);
  await withBusyButton(triggerBtn || { disabled: false }, async function () {
    try {
      const r = await api('/api/strategy/apply', { method: 'POST', body: JSON.stringify({ id: id }) });
      toast(r.message || 'Применено', 'ok');
    } catch (e) {
      toast(e.message, 'err');
    } finally {
      applyingStrategyId = null;
      loadStatus();
    }
  });
}

async function fetchHubTop() {
  const btn = document.getElementById('btnHubFetch');
  await withBusyButton(btn, async function () {
    try {
      const outEl = document.getElementById('hubFetchOut');
      if (outEl) {
        outEl.style.display = 'block';
        outEl.textContent = 'Запрос топ-стратегий zerodpi.space...';
      }
      const r = await api('/api/hub/fetch', { method: 'POST', body: '{}' });
      if (outEl) outEl.textContent = r.output || 'Ответ получен';
      toast('Данные Хаба загружены', 'ok');
    } catch (e) {
      const outEl = document.getElementById('hubFetchOut');
      if (outEl) {
        outEl.style.display = 'block';
        outEl.textContent = e.message;
      }
      toast(e.message, 'err');
    }
  });
}

let lastVpnState = null;
let vpnSortByPing = false;
let vpnCountryFilter = '';
let vpnKeyEditorOpen = false;

const VPN_COUNTRY_META = [
  ['PL', '🇵🇱 Польша', ['польша', 'poland', 'warsaw']],
  ['CZ', '🇨🇿 Чехия', ['чехия', 'czech', 'prague']],
  ['DE', '🇩🇪 Германия', ['германия', 'germany', 'frankfurt']],
  ['NL', '🇳🇱 Нидерланды', ['нидерланд', 'голландия', 'netherlands', 'amsterdam']],
  ['FI', '🇫🇮 Финляндия', ['финляндия', 'finland', 'helsinki']],
  ['US', '🇺🇸 США', ['сша', 'usa', 'united states']],
  ['GB', '🇬🇧 Британия', ['британия', 'великобритания', 'london']],
  ['FR', '🇫🇷 Франция', ['франция', 'france', 'paris']],
  ['TR', '🇹🇷 Турция', ['турция', 'turkey', 'istanbul']],
  ['SE', '🇸🇪 Швеция', ['швеция', 'sweden', 'stockholm']],
  ['CH', '🇨🇭 Швейцария', ['швейцария', 'switzerland', 'zurich']],
  ['AT', '🇦🇹 Австрия', ['австрия', 'austria', 'vienna']],
  ['EE', '🇪🇪 Эстония', ['эстония', 'estonia']],
  ['LV', '🇱🇻 Латвия', ['латвия', 'latvia']],
  ['LT', '🇱🇹 Литва', ['литва', 'lithuania']],
  ['KZ', '🇰🇿 Казахстан', ['казахстан', 'kazakhstan']],
  ['JP', '🇯🇵 Япония', ['япония', 'japan']],
  ['SG', '🇸🇬 Сингапур', ['сингапур', 'singapore']]
];

function classifyVpnGroup(name) {
  const low = String(name || '').toLowerCase();
  if (low.indexOf('авто') !== -1 || low.indexOf('auto') !== -1 || low.indexOf('турбо') !== -1 || low.indexOf('turbo') !== -1) {
    return ['auto', '⚡ Авто'];
  }
  const chars = Array.from(String(name || ''));
  for (let i = 0; i + 1 < chars.length; i++) {
    const c1 = chars[i].codePointAt(0);
    const c2 = chars[i + 1].codePointAt(0);
    if (c1 >= 0x1F1E6 && c1 <= 0x1F1FF && c2 >= 0x1F1E6 && c2 <= 0x1F1FF) {
      const iso = String.fromCharCode(65 + (c1 - 0x1F1E6), 65 + (c2 - 0x1F1E6));
      const found = VPN_COUNTRY_META.find(function (m) { return m[0] === iso; });
      return [iso, found ? found[1] : (chars[i] + chars[i + 1] + ' ' + iso)];
    }
  }
  for (let j = 0; j < VPN_COUNTRY_META.length; j++) {
    const kws = VPN_COUNTRY_META[j][2];
    if (kws.some(function (k) { return low.indexOf(k) !== -1; })) {
      return [VPN_COUNTRY_META[j][0], VPN_COUNTRY_META[j][1]];
    }
  }
  return null;
}

function formatPingBadge(n) {
  if (n && n.ping_ms !== null && n.ping_ms !== undefined) {
    const ms = Number(n.ping_ms);
    const col = ms < 120 ? '#4ADE80' : (ms < 300 ? '#FBBF24' : '#FCA5A5');
    return `<span style="font-family:var(--mono);font-size:11px;font-weight:700;color:${col};min-width:62px;text-align:right;">${ms} ms</span>`;
  }
  if (n && n.ping_tested) {
    return '<span style="font-family:var(--mono);font-size:11px;color:#FCA5A5;min-width:62px;text-align:right;">таймаут</span>';
  }
  return '<span style="font-family:var(--mono);font-size:11px;color:var(--muted);min-width:62px;text-align:right;">—</span>';
}

function renderVpnNodeList() {
  const listEl = document.getElementById('vpnNodeList');
  const chipsEl = document.getElementById('vpnCountryChips');
  const statsEl = document.getElementById('vpnPickerStats');
  const titleEl = document.getElementById('vpnPickerTitle');
  const sortBtn = document.getElementById('btnSortVpnPing');
  const bestBtn = document.getElementById('btnBestVpnNode');
  const searchEl = document.getElementById('vpnNodeSearch');
  if (!listEl) return;
  const vpn = lastVpnState;
  const nodes = (vpn && vpn.nodes) ? vpn.nodes.slice() : [];
  if (titleEl && vpn) {
    const t = String(vpn.title || vpn.subscription_summary || 'ПОДПИСКА').slice(0, 24).toUpperCase();
    titleEl.textContent = 'ВЫБОР СЕРВЕРА // ' + t + ' (' + nodes.length + ')';
  }
  const rtts = nodes.map(function (n) { return n.ping_ms; }).filter(function (v) { return v !== null && v !== undefined; });
  if (statsEl) {
    if (rtts.length > 0) {
      statsEl.textContent = rtts.length + ' онлайн · лучший ' + Math.min.apply(null, rtts) + ' ms';
      statsEl.style.color = '#4ADE80';
    } else {
      statsEl.textContent = 'нажмите «⚡ Пинг»';
      statsEl.style.color = 'var(--muted)';
    }
  }
  if (chipsEl) {
    const counts = {};
    nodes.forEach(function (n) {
      const g = classifyVpnGroup(n.name);
      if (g) {
        if (!counts[g[0]]) counts[g[0]] = { key: g[0], label: g[1], count: 0 };
        counts[g[0]].count += 1;
      }
    });
    const chips = [{ key: '', label: 'Все', count: nodes.length }];
    if (counts['auto']) { chips.push(counts['auto']); delete counts['auto']; }
    Object.keys(counts).map(function (k) { return counts[k]; })
      .sort(function (a, b) { return b.count - a.count; })
      .slice(0, 7)
      .forEach(function (c) { chips.push(c); });
    chipsEl.innerHTML = chips.map(function (c) {
      const on = vpnCountryFilter === c.key;
      return `<button type="button" data-vpn-country="${esc(c.key)}" class="btn ${on ? 'btn-cy' : ''}" style="height:26px;padding:0 9px;font-size:11px;">${esc(c.label)} (${c.count})</button>`;
    }).join('');
  }
  if (sortBtn) {
    sortBtn.textContent = vpnSortByPing ? 'По пингу ↓' : 'По списку';
    sortBtn.className = vpnSortByPing ? 'btn btn-cy' : 'btn';
  }
  if (bestBtn) bestBtn.disabled = rtts.length === 0;
  if (nodes.length === 0) {
    listEl.innerHTML = '<div style="font-family:var(--mono);font-size:11px;color:var(--muted);padding:8px;">Список серверов ещё не загружен — нажмите «↻ Обновить».</div>';
    return;
  }
  const q = searchEl ? searchEl.value.trim().toLowerCase() : '';
  let filtered = nodes.filter(function (n) {
    if (vpnCountryFilter) {
      const g = classifyVpnGroup(n.name);
      if (!g || g[0] !== vpnCountryFilter) return false;
    }
    if (!q) return true;
    return String(n.name || '').toLowerCase().indexOf(q) !== -1 ||
      String(n.protocol || '').toLowerCase().indexOf(q) !== -1;
  });
  if (vpnSortByPing) {
    filtered.sort(function (a, b) {
      const ba = (a.ping_ms !== null && a.ping_ms !== undefined) ? 0 : (a.ping_tested ? 2 : 1);
      const bb = (b.ping_ms !== null && b.ping_ms !== undefined) ? 0 : (b.ping_tested ? 2 : 1);
      if (ba !== bb) return ba - bb;
      if (ba === 0 && Number(a.ping_ms) !== Number(b.ping_ms)) return Number(a.ping_ms) - Number(b.ping_ms);
      return Number(a.index || 0) - Number(b.index || 0);
    });
  }
  if (filtered.length === 0) {
    listEl.innerHTML = '<div style="font-family:var(--mono);font-size:11px;color:var(--muted);padding:8px;">Серверы по фильтру не найдены</div>';
    return;
  }
  listEl.innerHTML = filtered.map(function (n, idx) {
    const sel = !!(n.selected || (vpn && vpn.node_name && n.name === vpn.node_name));
    const border = sel ? '1px solid rgba(34,211,238,0.55)' : '1px solid var(--grid)';
    const bg = sel ? 'rgba(34,211,238,0.14)' : 'var(--panel)';
    const nameCol = sel ? '#22D3EE' : 'var(--text)';
    return `<div data-vpn-idx="${Number(n.index ?? idx)}" style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 11px;border:${border};background:${bg};border-radius:3px;cursor:pointer;">` +
      `<span style="font-family:var(--mono);font-size:11.5px;font-weight:${sel ? '700' : '500'};color:${nameCol};overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;">${esc(n.name)}</span>` +
      `<span style="font-family:var(--mono);font-size:10px;color:${sel ? '#4ADE80' : 'var(--muted)'};">${esc(String(n.protocol || '').toUpperCase())}</span>` +
      formatPingBadge(n) +
      `</div>`;
  }).join('');
}

function renderVpnState(vpn) {
  lastVpnState = vpn;
  const secTitle = document.getElementById('vpnSecTitle');
  const badge = document.getElementById('vpnKeyBadge');
  const cntVpn = document.getElementById('cntVpn');
  const sumEl = document.getElementById('vpnKeySummary');
  const subBox = document.getElementById('vpnSubBox');
  const singleBox = document.getElementById('vpnSingleKeyBox');
  const singleText = document.getElementById('vpnSingleKeyText');
  const inputRow = document.getElementById('vpnKeyInputRow');
  const cancelBtn = document.getElementById('btnCancelVpnEdit');
  const toggleBtn = document.getElementById('btnToggleVpnEdit');
  const activeNameEl = document.getElementById('vpnActiveNodeName');
  const activeSubEl = document.getElementById('vpnActiveNodeSub');
  const activePingEl = document.getElementById('vpnActiveNodePing');

  if (cntVpn) {
    cntVpn.textContent = (vpn && (vpn.is_subscription || vpn.subscription_url))
      ? 'ПОДПИСКА'
      : ((vpn && vpn.configured) ? 'КЛЮЧ' : 'НЕТ');
  }
  const conf = !!(vpn && vpn.configured);
  const isSub = !!(vpn && vpn.is_subscription);
  if (secTitle) {
    if (isSub) {
      const t = String(vpn.title || vpn.subscription_summary || 'ПОДПИСКА').slice(0, 24).toUpperCase();
      const cnt = (vpn.nodes || []).length;
      secTitle.textContent = '03 // ЛИЧНАЯ ПОДПИСКА (' + t + (cnt > 0 ? (' · ' + cnt + ' СЕРВЕРОВ') : '') + ')';
    } else {
      secTitle.textContent = '03 // ЛИЧНЫЙ VPN-КЛЮЧ ДЛЯ NEEDS_TUNNEL';
    }
  }
  if (toggleBtn) {
    toggleBtn.style.display = conf ? 'inline-flex' : 'none';
    toggleBtn.textContent = vpnKeyEditorOpen ? 'Скрыть ввод ключа' : '+ Заменить подписку / ключ';
  }
  if (inputRow) inputRow.style.display = (!conf || vpnKeyEditorOpen) ? 'flex' : 'none';
  if (cancelBtn) cancelBtn.style.display = conf ? 'inline-flex' : 'none';

  if (conf) {
    badge.textContent = isSub ? 'ПОДПИСКА АКТИВНА' : 'КЛЮЧ АКТИВЕН';
    badge.style.color = '#4ADE80';
    sumEl.textContent = 'Секреты подписки и ключей хранятся локально в config.yaml (не попадают в QR и отчёты).';
    if (subBox) subBox.style.display = isSub ? 'flex' : 'none';
    if (singleBox) singleBox.style.display = isSub ? 'none' : 'flex';
    if (singleText && !isSub) singleText.textContent = vpn.summary || 'VPN-ключ настроен';
    if (isSub) {
      const nodes = vpn.nodes || [];
      const activeNode = nodes.find(function (n) {
        return n.selected || (vpn.node_name && n.name === vpn.node_name);
      });
      if (activeNameEl) activeNameEl.textContent = (activeNode && activeNode.name) || vpn.node_name || 'Сервер подписки';
      if (activeSubEl) {
        activeSubEl.textContent = nodes.length > 0
          ? ('Нажмите, чтобы выбрать из ' + nodes.length + ' серверов ▾')
          : 'Нажмите «↻ Обновить» для загрузки списка серверов';
      }
      if (activePingEl) {
        activePingEl.innerHTML = activeNode ? formatPingBadge(activeNode) : '';
      }
      const pingBtn = document.getElementById('btnPingVpnNodes');
      if (pingBtn) pingBtn.disabled = nodes.length === 0;
      renderVpnNodeList();
    }
  } else {
    vpnKeyEditorOpen = false;
    badge.textContent = 'НЕ ЗАДАН';
    badge.style.color = 'var(--muted)';
    if (subBox) subBox.style.display = 'none';
    if (singleBox) singleBox.style.display = 'none';
    const modal = document.getElementById('vpnPickerModal');
    if (modal) modal.style.display = 'none';
    sumEl.textContent = 'Ключ хранится локально в config.yaml (не попадает в QR и отчёты). Используется только для доменов с IP-блокировкой.';
  }
}

async function loadRoutes() {
  try {
    const r = await api('/api/routes');
    const directN = (r.direct || []).length;
    const splitN = (r.split || []).length;
    document.getElementById('cntDirect').textContent = directN > 0 ? ('Щит +' + directN) : 'Щит';
    document.getElementById('cntSplit').textContent = splitN > 0 ? ('База +' + splitN) : 'База';
    const items = []
      .concat((r.split || []).map(function (d) { return { d: d, lane: 'TLS SPLIT', rawLane: 'split', cls: 'c-cy' }; }))
      .concat((r.direct || []).map(function (d) { return { d: d, lane: 'DIRECT', rawLane: 'direct', cls: 'c-ok' }; }));
    document.getElementById('routesList').innerHTML = items.length
      ? items.map(function (x) {
          return `<div class="lane-row"><span style="font-family:var(--mono);font-weight:700;">${esc(x.d)}</span><div style="display:flex;align-items:center;gap:6px;"><span class="chip ${x.cls}">${x.lane}</span><button class="btn" style="height:24px;padding:0 8px;font-size:11px;" type="button" data-del-domain="${esc(x.d)}" data-del-lane="${x.rawLane}" title="Удалить">×</button></div></div>`;
        }).join('')
      : '<div class="lane-row"><span style="color:var(--muted);">Пользовательские правила пока пусты</span><span class="chip c-ok">AUTO</span></div>';

    const vpn = await api('/api/routes/vpn');
    renderVpnState(vpn);
  } catch (e) { toast(e.message, 'err'); }
}

async function saveVpnKey() {
  const val = document.getElementById('vpnKeyIn').value.trim();
  if (!val) { toast('Вставьте ссылку подписки (https://...) или VPN-ключ (vless://, trojan://, hy2://, ss://, wg://)', 'warn'); return; }
  await withBusyButton(document.getElementById('btnSaveVpnKey'), async function () {
    try {
      const r = await api('/api/routes/vpn', { method: 'POST', body: JSON.stringify({ vpn_uri: val }) });
      document.getElementById('vpnKeyIn').value = '';
      renderVpnState(r);
      toast(r.is_subscription ? 'Подписка загружена и узел сохранён' : (r.configured ? 'VPN-ключ сохранён' : 'VPN-ключ очищен'), 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function refreshVpnSubscription() {
  await withBusyButton(document.getElementById('btnRefreshVpnSub'), async function () {
    try {
      const r = await api('/api/routes/vpn/refresh', { method: 'POST', body: '{}' });
      vpnSortByPing = false;
      renderVpnState(r);
      toast('Список узлов подписки обновлён', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function pingVpnNodes() {
  await withBusyButton(document.getElementById('btnPingVpnNodes'), async function () {
    try {
      const r = await api('/api/routes/vpn/ping', { method: 'POST', body: '{}' });
      vpnSortByPing = true;
      renderVpnState(r);
      const rtts = (r.nodes || []).map(function (n) { return n.ping_ms; }).filter(function (v) { return v !== null && v !== undefined; });
      if (rtts.length > 0) {
        toast('Пинг готов: ' + rtts.length + '/' + (r.nodes || []).length + ' доступно (лучший ' + Math.min.apply(null, rtts) + ' ms)', 'ok');
      } else {
        toast('Ни один сервер не ответил на пинг', 'warn');
      }
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function selectVpnNode(idx) {
  try {
    const r = await api('/api/routes/vpn/select', { method: 'POST', body: JSON.stringify({ index: Number(idx) || 0 }) });
    const modal = document.getElementById('vpnPickerModal');
    if (modal) modal.style.display = 'none';
    renderVpnState(r);
    toast('Выбран узел: ' + (r.node_name || '#' + idx), 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

async function clearVpnKey() {
  const trigger = document.getElementById('btnDeleteVpnSub') || document.getElementById('btnDeleteSingleKey');
  await withBusyButton(trigger || { disabled: false }, async function () {
    try {
      const r = await api('/api/routes/vpn', { method: 'POST', body: JSON.stringify({ vpn_uri: '' }) });
      document.getElementById('vpnKeyIn').value = '';
      vpnKeyEditorOpen = false;
      vpnCountryFilter = '';
      vpnSortByPing = false;
      renderVpnState(r);
      toast('Подписка и VPN-ключ удалены', 'warn');
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function addRoute() {
  const domain = document.getElementById('routeDomainIn').value.trim();
  const lane = document.getElementById('routeLaneIn').value;
  if (!domain) return;
  await withBusyButton(document.getElementById('btnAddRoute'), async function () {
    try {
      const r = await api('/api/routes/add', { method: 'POST', body: JSON.stringify({ domain: domain, lane: lane }) });
      document.getElementById('routeDomainIn').value = '';
      if (r.reload_error) {
        const msg = r.reload_error.indexOf('Служба ZeroDPI') === 0
          ? r.reload_error
          : ('Сохранено локально, служба не обновлена: ' + r.reload_error);
        toast(msg, 'warn');
      } else {
        toast(r.added ? 'Правило добавлено и применено' : 'Домен уже был в списке', 'ok');
      }
      loadRoutes();
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function removeRoute(domain, lane, triggerBtn) {
  await withBusyButton(triggerBtn || { disabled: false }, async function () {
    try {
      const r = await api('/api/routes/remove', { method: 'POST', body: JSON.stringify({ domain: domain, lane: lane }) });
      if (r.reload_error) {
        const msg = r.reload_error.indexOf('Служба ZeroDPI') === 0
          ? r.reload_error
          : ('Удалено локально: ' + r.reload_error);
        toast(msg, 'warn');
      } else {
        toast('Правило удалено', 'ok');
      }
      loadRoutes();
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function exportSingbox() {
  await withBusyButton(document.getElementById('btnExportSingbox'), async function () {
    try {
      const r = await api('/api/routes/export-singbox', { method: 'POST', body: '{}' });
      currentSingboxJson = r.output || '';
      const el = document.getElementById('singboxOut');
      el.style.display = 'block';
      el.textContent = currentSingboxJson;
      const copyBtn = document.getElementById('btnCopySingbox');
      if (copyBtn) copyBtn.style.display = currentSingboxJson ? 'inline-flex' : 'none';
      toast('Конфиг sing-box сформирован', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
}

let tgDcProbeMap = {};

function shortDcErrReason(msg) {
  const m = String(msg || '').toLowerCase();
  if (!m) return 'ошибка';
  if (m.includes('таймаут') || m.includes('timed out') || m.includes('timeout')) return 'таймаут';
  if (m.includes('reset') || m.includes('eof') || m.includes('tls') || m.includes('certificate') || m.includes('handshake')) return 'TLS/сброс';
  return 'ошибка';
}

function renderDcTiles(dcStats) {
  const byDc = {};
  (dcStats || []).forEach(function (d) { byDc[d.dc] = d; });
  for (let dc = 1; dc <= 5; dc++) {
    const st = byDc[dc];
    const pr = tgDcProbeMap[dc];
    const el = document.getElementById('dcStatus' + dc);
    const tile = document.getElementById('dcTile' + dc);
    if (!el || !tile) continue;

    let text = (dc === 2 || dc === 4) ? '149.154.167.220' : 'ожидание / WSS';
    let color = (dc === 2 || dc === 4) ? 'var(--accent)' : 'var(--muted)';
    let border = (dc === 2) ? 'rgba(34,211,238,0.5)' : (dc === 4 ? 'rgba(34,211,238,0.35)' : '');
    tile.title = (st && st.last_error) ? st.last_error : '';

    if (st && st.ok > 0) {
      const lat = pr && (pr.direct_ws_ms || pr.split_ws_ms || pr.relay_ws_ms);
      text = 'OK · ' + st.ok + (lat ? ' (' + lat + 'ms)' : '');
      color = '#4ADE80';
      border = 'rgba(34,197,94,0.55)';
    } else if (pr && pr.status === 'DirectOk') {
      text = 'OK ' + (pr.direct_ws_ms || pr.direct_tcp_ms || '') + 'ms';
      color = '#4ADE80';
      border = 'rgba(34,197,94,0.55)';
    } else if (pr && pr.status === 'SplitBypassOk') {
      text = 'SPLIT OK ' + (pr.split_ws_ms || '') + 'ms';
      color = '#4ADE80';
      border = 'rgba(34,197,94,0.55)';
    } else if (pr && pr.status === 'RelayRequired') {
      text = 'РЕЛЕЙ OK ' + (pr.relay_ws_ms || '') + 'ms';
      color = '#22D3EE';
      border = 'rgba(34,211,238,0.55)';
    } else if (st && st.err > 0) {
      const reason = shortDcErrReason(st.last_error);
      text = 'ОШ: ' + st.err + ((dc === 1 || dc === 3 || dc === 5) && reason === 'таймаут' ? ' (IP-блок)' : (' (' + reason + ')'));
      color = (dc === 2 || dc === 4) ? '#FBBF24' : '#FCA5A5';
      border = 'rgba(245,158,11,0.45)';
    } else if (pr && (pr.status === 'Timeout' || pr.status === 'Blocked' || pr.status === 'Error')) {
      text = pr.status === 'Blocked' ? 'TLS/СБРОС' : 'IP-БЛОК';
      color = '#FCA5A5';
      border = 'rgba(239,68,68,0.45)';
    }
    el.textContent = text;
    el.style.color = color;
    tile.style.borderColor = border;
  }
}

async function loadTgws() {
  try {
    const r = await api('/api/tgws/status');
    tgwsListening = Boolean(r.listening);
    const isExternal = Boolean(r.external);
    if (r.mtproto_link) currentMtprotoLink = r.mtproto_link;
    const chip = document.getElementById('tgwsChip');
    chip.className = 'chip ' + (isExternal ? 'c-am' : (tgwsListening ? 'c-ok' : 'c-am'));
    chip.textContent = isExternal
      ? 'ЗАНЯТ ДРУГИМ ПРОЦЕССОМ'
      : (tgwsListening ? (r.managed_by_service ? 'ВКЛЮЧЁН · ФОН' : 'ВКЛЮЧЁН') : 'ОФФЛАЙН');

    const homeTg = document.getElementById('homeTg');
    if (homeTg) {
      homeTg.textContent = isExternal ? 'ВНЕШНИЙ :14443' : (tgwsListening ? '127.0.0.1:14443 (ВКЛ)' : 'ВЫКЛ');
      homeTg.style.color = isExternal ? '#FBBF24' : (tgwsListening ? '#4ADE80' : 'var(--muted)');
    }

    const relayIn = document.getElementById('tgwsRelayInput');
    if (relayIn && !relayIn.dataset.dirty && document.activeElement !== relayIn) {
      relayIn.value = r.relay_url || '';
    }

    const btn = document.getElementById('btnToggleTgws');
    if (btn) {
      btn.dataset.keepDisabled = isExternal ? '1' : '0';
      if (isExternal) {
        btn.textContent = 'Порт 14443 занят';
        btn.className = 'btn btn-warn';
        btn.disabled = true;
      } else if (tgwsListening) {
        btn.textContent = 'Остановить прокси';
        btn.className = 'btn btn-stop';
        btn.disabled = false;
      } else {
        btn.textContent = 'Запустить прокси';
        btn.className = 'btn btn-cta';
        btn.disabled = false;
      }
    }
    document.getElementById('tgwsMtCount').textContent = String(r.mtproto_tunneled || 0);
    document.getElementById('tgwsWsCount').textContent = String(r.tg_ws_tunneled || 0);
    document.getElementById('tgwsActiveCount').textContent = String(r.active_connections || 0);
    document.getElementById('tgwsErrCount').textContent = String(r.ws_errors || 0);
    renderDcTiles(r.dc_stats || []);
    const errEl = document.getElementById('tgwsErrLine');
    if (isExternal) {
      errEl.style.display = 'block';
      errEl.style.color = '#FBBF24';
      errEl.textContent = 'Порт 127.0.0.1:14443 уже занят другим процессом. Закройте его, чтобы использовать встроенный прокси ZeroDPI.';
    } else if (r.last_error) {
      const hasSuccess = (r.mtproto_tunneled || 0) > 0 || (r.tg_ws_tunneled || 0) > 0 || Boolean(r.dc24_healthy);
      const dc24Err = (r.dc_stats || []).find(function (d) {
        return (d.dc === 2 || d.dc === 4) && d.last_error && d.ok === 0;
      });
      errEl.style.display = 'block';
      if (hasSuccess) {
        errEl.style.color = '#FBBF24';
        errEl.textContent = 'Частично (DC2/DC4 работают): ' + r.last_error;
      } else {
        errEl.style.color = '#FCA5A5';
        const prefix = (dc24Err && dc24Err.last_error !== r.last_error)
          ? (dc24Err.last_error + ' · ')
          : '';
        errEl.textContent = 'Последняя ошибка: ' + prefix + r.last_error;
      }
    } else {
      errEl.style.display = 'none';
    }
  } catch (_) {}
}

async function probeTgDcs() {
  await withBusyButton(document.getElementById('btnProbeTgDcs'), async function () {
    try {
      for (let dc = 1; dc <= 5; dc++) {
        const el = document.getElementById('dcStatus' + dc);
        if (el) { el.textContent = 'проверка...'; el.style.color = 'var(--muted)'; }
      }
      const r = await api('/api/tgws/probe');
      tgDcProbeMap = {};
      (r.dcs || []).forEach(function (d) { tgDcProbeMap[d.dc] = d; });
      await loadTgws();
      const okCount = (r.dcs || []).filter(function (d) {
        return d.status === 'DirectOk' || d.status === 'SplitBypassOk' || d.status === 'RelayRequired';
      }).length;
      toast('Проверка DC1–DC5: доступно ' + okCount + ' из 5', okCount > 0 ? 'ok' : 'warn');
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function saveTgRelay() {
  await withBusyButton(document.getElementById('btnSaveTgRelay'), async function () {
    try {
      const relayIn = document.getElementById('tgwsRelayInput');
      const val = relayIn ? relayIn.value.trim() : '';
      const r = await api('/api/tgws/config', { method: 'POST', body: JSON.stringify({ relay_url: val }) });
      if (relayIn) relayIn.dataset.dirty = '';
      toast(r.message || 'Настройки WSS-релея сохранены', 'ok');
      await loadTgws();
      loadQr();
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function toggleTgws() {
  await withBusyButton(document.getElementById('btnToggleTgws'), async function () {
    try {
      const endpoint = tgwsListening ? '/api/tgws/stop' : '/api/tgws/start';
      const r = await api(endpoint, { method: 'POST', body: '{}' });
      toast(r.message || (tgwsListening ? 'Прокси остановлен' : 'Прокси запущен'), r.external ? 'warn' : 'ok');
      await loadTgws();
      loadStatus();
      loadQr();
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function connectTelegramOneClick(triggerBtn) {
  await withBusyButton(triggerBtn || document.getElementById('btnConnectTg'), async function () {
    try {
      const r = await api('/api/tgws/open-telegram', { method: 'POST', body: '{}' });
      if (r.mtproto_link) currentMtprotoLink = r.mtproto_link;
      await loadTgws();
      loadStatus();
      loadQr();
      if (r.launched) {
        toast(r.message || ('Открыт Telegram (MTProto): ' + currentMtprotoLink), 'ok');
      } else {
        await copyText(currentMtprotoLink);
        toast(r.message || 'Клиент Telegram не найден — ссылка скопирована в буфер', 'warn');
      }
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function loadDiagLogs() {
  try {
    const r = await api('/api/diag/logs');
    const fileEl = document.getElementById('diagLogFile');
    if (fileEl) fileEl.textContent = r.file ? ('· ' + r.file) : '';
    document.getElementById('diagLog').textContent = (r.lines || []).join('\n') || 'Логи пока пусты.';
    if (!lastDiagExportFile && Array.isArray(r.log_dirs) && r.log_dirs.length > 0) {
      const infoEl = document.getElementById('diagExportInfo');
      if (infoEl) infoEl.textContent = 'Папки логов: ' + r.log_dirs.join(' · ');
    }
  } catch (e) { toast(e.message, 'err'); }
}

async function loadTraceStatus() {
  try {
    const r = await api('/api/diag/trace');
    const badge = document.getElementById('diagTraceBadge');
    const btn = document.getElementById('btnToggleTrace');
    diagTraceEnabled = Boolean(r.enabled);
    if (badge) {
      if (!r.service_online) {
        badge.textContent = 'СЛУЖБА ОФЛАЙН';
        badge.style.color = '#FCA5A5';
      } else if (diagTraceEnabled) {
        badge.textContent = 'ЗАПИСЬ · ' + (r.remaining_secs || 0) + 'с · ' + (r.captured || 0) + ' соб.';
        badge.style.color = '#4ADE80';
      } else if ((r.captured || 0) > 0) {
        badge.textContent = 'ЗАПИСЬ ВЫКЛ (' + r.captured + ' в буфере)';
        badge.style.color = 'var(--accent)';
      } else {
        badge.textContent = 'ЗАПИСЬ ВЫКЛ';
        badge.style.color = 'var(--muted)';
      }
    }
    if (btn) {
      btn.textContent = diagTraceEnabled ? 'Остановить запись' : 'Начать запись (3 мин)';
      btn.className = 'btn ' + (diagTraceEnabled ? 'btn-stop' : 'btn-cy');
    }
    if (r.error && !r.service_online && r.error.indexOf('старой версии') !== -1) {
      const infoEl = document.getElementById('diagExportInfo');
      if (infoEl) infoEl.textContent = r.error;
    }
  } catch (_) {}
}

async function toggleTrace() {
  await withBusyButton(document.getElementById('btnToggleTrace'), async function () {
    try {
      const targetEnable = !diagTraceEnabled;
      const r = await api('/api/diag/trace', {
        method: 'POST',
        body: JSON.stringify({ enabled: targetEnable, duration_secs: 180 })
      });
      if (r.enabled) {
        toast('Запись трафика включена на ' + (r.remaining_secs || 180) + 'с — включите демку Discord', 'ok');
      } else {
        toast('Запись остановлена (событий: ' + (r.captured || 0) + ')', 'ok');
        await loadDiagLogs();
      }
      await loadTraceStatus();
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function exportDiagReport() {
  await withBusyButton(document.getElementById('btnExportDiag'), async function () {
    try {
      const r = await api('/api/diag/export', { method: 'POST', body: '{}' });
      lastDiagExportFile = r.filename || '';
      const infoEl = document.getElementById('diagExportInfo');
      const kb = Math.max(1, Math.round((r.size_bytes || 0) / 1024));
      if (infoEl) {
        infoEl.textContent = 'Отчёт сохранён: ' + (r.saved_path || r.filename) + ' (' + kb + ' КБ, строк трассировки: ' + (r.trace_lines || 0) + ')';
      }
      const dl = document.getElementById('btnDownloadDiag');
      if (dl && lastDiagExportFile) {
        dl.href = '/api/diag/download?file=' + encodeURIComponent(lastDiagExportFile);
        dl.setAttribute('download', lastDiagExportFile);
        dl.style.display = 'inline-flex';
      }
      toast('Отчёт собран (секреты удалены): ' + (r.filename || 'готово'), 'ok');
      await loadTraceStatus();
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function openLogsDir() {
  await withBusyButton(document.getElementById('btnOpenLogsDir'), async function () {
    try {
      const r = await api('/api/diag/open-logs', {
        method: 'POST',
        body: JSON.stringify({ filename: lastDiagExportFile || null })
      });
      toast('Открыта папка: ' + (r.path || ''), 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
}

async function runDiag() {
  await withBusyButton(document.getElementById('btnRunDiag'), async function () {
    const logEl = document.getElementById('diagLog');
    try {
      logEl.textContent = 'Запуск zerodpi doctor...';
      const r = await api('/api/diag/run', { method: 'POST', body: '{}' });
      logEl.textContent = r.output || 'Готово';
      toast('Диагностика завершена', 'ok');
    } catch (e) {
      logEl.textContent = 'Ошибка диагностики: ' + e.message;
      toast(e.message, 'err');
    }
  });
}

async function loadQr() {
  try {
    const r = await api('/api/qr');
    currentQrCode = r.code || '';
    document.getElementById('qrCodeText').textContent = currentQrCode;
    document.getElementById('qrSvgBox').innerHTML = r.svg || '';
    document.getElementById('qrStratName').textContent = r.strategy || '—';
    const tunEl = document.getElementById('qrTunnelCount');
    if (tunEl) tunEl.textContent = String(r.needs_tunnel_count || 0) + ' доменов';
  } catch (e) { toast(e.message, 'err'); }
}

async function loadSettings() {
  try {
    const s = await api('/api/settings');
    document.getElementById('setAutoReportOn').className = 'sw-opt' + (s.auto_report ? ' on' : '');
    document.getElementById('setAutoReportOff').className = 'sw-opt' + (!s.auto_report ? ' off-active' : '');
    document.getElementById('setCheckUpdOn').className = 'sw-opt' + (s.check_updates ? ' on' : '');
    document.getElementById('setCheckUpdOff').className = 'sw-opt' + (!s.check_updates ? ' off-active' : '');
    const dUdp = s.discord_any_udp_port !== false;
    const dOn = document.getElementById('setDiscordUdpOn');
    const dOff = document.getElementById('setDiscordUdpOff');
    if (dOn) dOn.className = 'sw-opt' + (dUdp ? ' on' : '');
    if (dOff) dOff.className = 'sw-opt' + (!dUdp ? ' off-active' : '');
    document.getElementById('setVersion').textContent = 'v' + (s.version || '1.0.0');
    return s;
  } catch (_) { return null; }
}

async function setSetting(field, val) {
  try {
    const body = {};
    body[field] = val;
    const r = await api('/api/settings', { method: 'POST', body: JSON.stringify(body) });
    if (r && r.restart_required) {
      toast('Сохранено. Перезапустите службу ZeroDPI или нажмите «Применить» на стратегии для обновления фильтра голоса.', 'warn');
    } else {
      toast('Настройка сохранена', 'ok');
    }
    loadSettings();
  } catch (e) { toast(e.message, 'err'); }
}

async function checkUpdates() {
  await withBusyButton(document.getElementById('btnCheckUpdates'), async function () {
    const el = document.getElementById('updResult');
    try {
      el.style.display = 'block';
      el.textContent = 'Проверка...';
      const r = await api('/api/update/check', { method: 'POST', body: '{}' });
      el.textContent = r.output || 'Готово';
      toast('Проверка обновлений выполнена', 'ok');
    } catch (e) {
      el.style.display = 'block';
      el.textContent = 'Ошибка проверки: ' + e.message;
      toast(e.message, 'err');
    }
  });
}

async function copyTrayToken() {
  await withBusyButton(document.getElementById('btnCopyTrayToken'), async function () {
    try {
      const r = await api('/api/tray/token');
      await copyText(r.token || '');
    } catch (e) { toast(e.message, 'err'); }
  });
}

document.addEventListener('click', function (ev) {
  const tabBtn = ev.target.closest('[data-tab]');
  if (tabBtn) { openTab(tabBtn.getAttribute('data-tab')); return; }

  const actBtn = ev.target.closest('[data-action]');
  if (actBtn) {
    serviceAction(actBtn.getAttribute('data-action'), actBtn.getAttribute('data-confirm'), actBtn);
    return;
  }

  const modeBtn = ev.target.closest('[data-probe-mode]');
  if (modeBtn) { setProbeMode(modeBtn.getAttribute('data-probe-mode')); return; }

  const copyBtn = ev.target.closest('[data-copy]');
  if (copyBtn) { copyText(copyBtn.getAttribute('data-copy')); return; }

  const setBtn = ev.target.closest('[data-setting]');
  if (setBtn) {
    setSetting(setBtn.getAttribute('data-setting'), setBtn.getAttribute('data-val') === 'true');
    return;
  }

  const delBtn = ev.target.closest('[data-del-domain]');
  if (delBtn) {
    removeRoute(delBtn.getAttribute('data-del-domain'), delBtn.getAttribute('data-del-lane'), delBtn);
    return;
  }

  const applyBtn = ev.target.closest('[data-apply]');
  if (applyBtn) { applyStrategy(applyBtn.getAttribute('data-apply'), applyBtn); return; }
});

document.getElementById('btnReloadLists').addEventListener('click', reloadService);
document.getElementById('btnStartProbe').addEventListener('click', function () {
  if (probeRunning) {
    stopProbe();
  } else {
    startProbe();
  }
});
document.getElementById('btnHubFetch').addEventListener('click', fetchHubTop);
document.getElementById('btnAddRoute').addEventListener('click', addRoute);
document.getElementById('routeDomainIn').addEventListener('keydown', function (ev) {
  if (ev.key === 'Enter') { ev.preventDefault(); addRoute(); }
});
document.getElementById('vpnKeyIn').addEventListener('keydown', function (ev) {
  if (ev.key === 'Enter') { ev.preventDefault(); saveVpnKey(); }
});
document.getElementById('btnSaveVpnKey').addEventListener('click', saveVpnKey);
document.getElementById('btnDeleteVpnSub').addEventListener('click', clearVpnKey);
document.getElementById('btnDeleteSingleKey').addEventListener('click', clearVpnKey);
document.getElementById('btnToggleVpnEdit').addEventListener('click', function () {
  vpnKeyEditorOpen = !vpnKeyEditorOpen;
  renderVpnState(lastVpnState);
});
document.getElementById('btnCancelVpnEdit').addEventListener('click', function () {
  vpnKeyEditorOpen = false;
  renderVpnState(lastVpnState);
});
document.getElementById('btnOpenVpnPicker').addEventListener('click', function () {
  const nodes = (lastVpnState && lastVpnState.nodes) ? lastVpnState.nodes : [];
  if (nodes.length === 0) {
    refreshVpnSubscription();
    return;
  }
  const modal = document.getElementById('vpnPickerModal');
  if (modal) modal.style.display = 'flex';
  renderVpnNodeList();
});
document.getElementById('btnCloseVpnPicker').addEventListener('click', function () {
  const modal = document.getElementById('vpnPickerModal');
  if (modal) modal.style.display = 'none';
});
document.getElementById('vpnPickerModal').addEventListener('click', function (ev) {
  if (ev.target === this) this.style.display = 'none';
});
document.getElementById('btnRefreshVpnSub').addEventListener('click', refreshVpnSubscription);
document.getElementById('btnPingVpnNodes').addEventListener('click', pingVpnNodes);
document.getElementById('btnModalPingVpn').addEventListener('click', pingVpnNodes);
document.getElementById('vpnNodeSearch').addEventListener('input', renderVpnNodeList);
document.getElementById('vpnCountryChips').addEventListener('click', function (ev) {
  const btn = ev.target && ev.target.closest ? ev.target.closest('[data-vpn-country]') : null;
  if (btn) {
    vpnCountryFilter = btn.getAttribute('data-vpn-country') || '';
    renderVpnNodeList();
  }
});
document.getElementById('btnSortVpnPing').addEventListener('click', function () {
  vpnSortByPing = !vpnSortByPing;
  renderVpnNodeList();
});
document.getElementById('btnBestVpnNode').addEventListener('click', function () {
  const nodes = (lastVpnState && lastVpnState.nodes) ? lastVpnState.nodes : [];
  let best = null;
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    if (n.ping_ms !== null && n.ping_ms !== undefined) {
      if (!best || Number(n.ping_ms) < Number(best.ping_ms)) best = n;
    }
  }
  if (best) selectVpnNode(best.index);
  else toast('Сначала нажмите «Пинг»', 'warn');
});
document.getElementById('vpnNodeList').addEventListener('click', function (ev) {
  const row = ev.target && ev.target.closest ? ev.target.closest('[data-vpn-idx]') : null;
  if (row) selectVpnNode(row.getAttribute('data-vpn-idx'));
});
document.getElementById('btnExportSingbox').addEventListener('click', exportSingbox);
document.getElementById('btnCopySingbox').addEventListener('click', function () {
  if (currentSingboxJson) copyText(currentSingboxJson);
});
document.getElementById('btnToggleTgws').addEventListener('click', toggleTgws);
document.getElementById('btnProbeTgDcs').addEventListener('click', probeTgDcs);
document.getElementById('btnSaveTgRelay').addEventListener('click', saveTgRelay);
document.getElementById('tgwsRelayInput').addEventListener('input', function () {
  this.dataset.dirty = '1';
});
document.getElementById('tgwsRelayInput').addEventListener('keydown', function (ev) {
  if (ev.key === 'Enter') { ev.preventDefault(); saveTgRelay(); }
});
document.getElementById('btnConnectTg').addEventListener('click', function () {
  connectTelegramOneClick(this);
});
document.getElementById('btnHomeConnectTg').addEventListener('click', function () {
  connectTelegramOneClick(this);
});
document.getElementById('btnCopyTgMtproto').addEventListener('click', function () {
  copyText(currentMtprotoLink);
});
document.getElementById('btnToggleTrace').addEventListener('click', toggleTrace);
document.getElementById('btnExportDiag').addEventListener('click', exportDiagReport);
document.getElementById('btnOpenLogsDir').addEventListener('click', openLogsDir);
document.getElementById('btnRunDiag').addEventListener('click', runDiag);
document.getElementById('btnRefreshDiagLogs').addEventListener('click', function () {
  loadDiagLogs();
  loadTraceStatus();
});
document.getElementById('btnCopyQr').addEventListener('click', function () {
  if (currentQrCode) copyText(currentQrCode);
});
document.getElementById('btnReloadQr').addEventListener('click', loadQr);
document.getElementById('btnCheckUpdates').addEventListener('click', checkUpdates);
document.getElementById('btnCopyTrayToken').addEventListener('click', copyTrayToken);

ensureCsrf().then(async function () {
  loadStatus();
  loadTgws();
  pollProbe();
  const s = await loadSettings();
  if (s && s.check_updates) {
    api('/api/update/check', { method: 'POST', body: '{}' }).then(function (r) {
      if (r && r.output && r.output.indexOf('Доступно обновление') !== -1) {
        toast(r.output.split('\n')[0], 'warn');
      }
    }).catch(function () {});
  }
}).catch(function (e) { toast(e.message, 'err'); });
setInterval(function () {
  loadStatus();
  loadTgws();
  if (activeTab === 'diag') loadTraceStatus();
}, 3500);
document.addEventListener('contextmenu', function (e) {
  var t = e.target;
  var editable = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable);
  var sel = window.getSelection ? String(window.getSelection()).length > 0 : false;
  if (!editable && !sel) e.preventDefault();
});
})();
"#####;
