//! Embedded brand icons and the unified 7-tab Tactical Deck SPA for `zerodpi-gui`.

pub const FAVICON_SVG: &str = include_str!("../../../assets/brand/favicon.svg");
pub const FAVICON_ICO: &[u8] = include_bytes!("../../../assets/brand/favicon.ico");

pub const INDEX_HTML: &str = r#####"<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZeroDPI Desktop — Tactical Deck</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.ico" sizes="any">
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

  .matrix { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 10px 0; }
  .m-cell { background: var(--inset); border: 1px solid var(--grid); padding: 7px 9px; border-radius: 2px; display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; }
  .seg-bar { display: grid; grid-template-columns: repeat(10, 1fr); gap: 3px; }
  .seg { height: 6px; background: #1E283B; border-radius: 1px; }
  .seg.ok { background: var(--ok); }

  .lane-list { display: flex; flex-direction: column; gap: 7px; }
  .lane-row { background: var(--inset); border: 1px solid var(--grid); border-radius: 3px; padding: 10px 12px; display: flex; justify-content: space-between; align-items: center; gap: 10px; }
  .lane-name { font-size: 13px; font-weight: 600; }
  .lane-sub { font-family: var(--mono); font-size: 10.5px; color: var(--muted); margin-top: 2px; }
  .bot-2col { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
  .grid-5 { display: grid; grid-template-columns: repeat(5, 1fr); gap: 9px; }
  .grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }
  .m-tile { background: var(--inset); border: 1px solid var(--grid); border-radius: 3px; padding: 9px 10px; }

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

  .log-box {
    min-height: 190px; max-height: 290px; overflow-y: auto; background: #080C12;
    border: 1px solid var(--grid); border-radius: 2px; padding: 10px 12px;
    font-family: var(--mono); font-size: 11px; line-height: 1.55; white-space: pre-wrap;
  }
  .qr-row { display: grid; grid-template-columns: 184px 1fr; gap: 18px; align-items: center; }
  .qr-box { width: 184px; height: 184px; background: #E6EDF7; border-radius: 3px; padding: 8px; display: grid; place-items: center; overflow: hidden; }
  .qr-box svg { width: 168px; height: 168px; display: block; }
  .code-line { background: var(--inset); border: 1px solid var(--grid); border-radius: 2px; padding: 8px 11px; font-family: var(--mono); font-size: 11px; color: var(--accent); word-break: break-all; margin: 8px 0 10px; }

  .toast { position: fixed; right: 18px; bottom: 18px; background: var(--panel-2); border: 1px solid var(--accent); padding: 9px 13px; border-radius: 3px; font-family: var(--mono); font-size: 11.5px; display: none; z-index: 90; }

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
        <div class="kv-row"><span style="color:var(--muted);">Папка</span><span id="kvDir" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">—</span></div>
        <div class="kv-row"><span style="color:var(--muted);">Local DoH</span><span>127.0.0.1:5353</span></div>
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
              <div style="font-family:var(--mono);font-size:11px;color:var(--muted);margin-top:2px;">Local DoH · Банк/Гос LOCK · Турбо-защита игр · откат при деградации</div>
            </div>
            <div style="display:flex;gap:8px;">
              <button class="btn" id="btnReloadLists" type="button">↻ Сбросить списки</button>
              <button class="btn btn-cta" type="button" data-action="start">Запустить / Применить</button>
            </div>
          </div>
          <div class="matrix">
            <div class="m-cell"><span style="color:var(--muted);">ПАКЕТЫ SEE</span><span style="font-weight:700;" id="homeSeen">0</span></div>
            <div class="m-cell"><span style="color:var(--muted);">DESYNC</span><span style="color:#4ADE80;font-weight:700;" id="homeDesync">0</span></div>
            <div class="m-cell"><span style="color:var(--muted);">TG WS</span><span style="color:var(--accent);font-weight:700;" id="homeTg">127.0.0.1:1080</span></div>
            <div class="m-cell"><span style="color:var(--muted);">БАНК/ИГРЫ</span><span style="color:#4ADE80;font-weight:700;">LOCK</span></div>
          </div>
          <div class="seg-bar" id="homeSegBar">
            <span class="seg ok"></span><span class="seg ok"></span><span class="seg ok"></span><span class="seg ok"></span><span class="seg ok"></span>
            <span class="seg ok"></span><span class="seg ok"></span><span class="seg ok"></span><span class="seg ok"></span><span class="seg ok"></span>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // КАРТА ТРАФИКА (4 ПОЛОСЫ)</span><span class="dim">КАК НА ANDROID</span></div>
          <div class="lane-list">
            <div class="lane-row"><div><div class="lane-name">Банки РФ, Госуслуги, игры</div><div class="lane-sub">Минимальный пинг, не затрагивается авторефлексом (Банк LOCK)</div></div><span class="chip c-ok">DIRECT</span></div>
            <div class="lane-row"><div><div class="lane-name">YouTube, Discord, Web</div><div class="lane-sub">TLS Split + AutoTTL · локальная десинхронизация</div></div><span class="chip c-cy">TLS SPLIT</span></div>
            <div class="lane-row"><div><div class="lane-name">Telegram Desktop</div><div class="lane-sub">Встроенный WS-Proxy 127.0.0.1:1080</div></div><span class="chip c-bl">TG-WS</span></div>
            <div class="lane-row"><div><div class="lane-name">IpBlocked (needs_tunnel)</div><div class="lane-sub">Только домены со строгой IP-блокировкой</div></div><span class="chip c-am">VPN / RELAY</span></div>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>03 // БЫСТРЫЕ ДЕЙСТВИЯ</span><span class="dim">TG-WS &amp; QR</span></div>
          <div class="bot-2col">
            <div class="lane-row" style="margin:0;">
              <div><div class="lane-name">Telegram WS-Proxy</div><div class="lane-sub">127.0.0.1:1080 · обход без VPN</div></div>
              <button class="btn btn-cy" type="button" data-tab="tgws">Открыть TG-WS</button>
            </div>
            <div class="lane-row" style="margin:0;">
              <div><div class="lane-name">Синхронизация QR</div><div class="lane-sub">zdpi-sync1 · секреты скрыты</div></div>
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
              <button class="mode-opt active" id="probeModeQuick" type="button" data-probe-mode="quick">БЫСТРЫЙ</button>
              <button class="mode-opt" id="probeModeFull" type="button" data-probe-mode="full">ПОЛНЫЙ</button>
            </div>
            <div style="font-family:var(--mono);font-size:11px;color:var(--muted);flex:1;" id="probeSummary">Готово к запуску автоподбора на вашей линии</div>
            <button class="btn btn-cta" id="btnStartProbe" type="button">Запустить автоподбор</button>
          </div>
          <div class="prog-bar"><div class="prog-fill" id="probeProgFill" style="width:0%;"></div></div>
          <div class="log-box" id="probeLog" style="min-height:90px;max-height:140px;">Нажмите «Запустить автоподбор» (режим: Быстрый или Полный).</div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // ВСТРОЕННЫЕ И ЛОКАЛЬНЫЕ СТРАТЕГИИ</span><span class="dim">1-CLICK APPLY</span></div>
          <div id="probeCandidates" style="display:flex;flex-direction:column;gap:8px;"></div>
        </section>

        <section class="block">
          <div class="sec-head"><span>03 // ХАБ И ОТКАТ</span><span class="dim">ZERODPI.SPACE</span></div>
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;">
            <button class="btn btn-cy" type="button" data-tab="diag">Проверить линию</button>
            <button class="btn btn-warn" type="button" data-action="rollback_preview">Проверить откат (Dry-Run)</button>
          </div>
        </section>
      </div>

      <!-- TAB 03: ROUTES -->
      <div id="tabRoutes" style="display:none;flex-direction:column;gap:12px;">
        <section class="block">
          <div class="sec-head"><span>01 // 4 ПОЛОСЫ ТРАФИКА</span><span class="dim">КАК НА ANDROID</span></div>
          <div class="grid-4">
            <div class="m-tile"><div style="display:flex;justify-content:space-between;margin-bottom:4px;"><span class="chip c-ok">DIRECT</span><strong id="cntDirect">0</strong></div><div style="font-size:11px;color:var(--muted);">Банки РФ, Госуслуги, игры</div></div>
            <div class="m-tile"><div style="display:flex;justify-content:space-between;margin-bottom:4px;"><span class="chip c-cy">TLS SPLIT</span><strong id="cntSplit">0</strong></div><div style="font-size:11px;color:var(--muted);">YouTube, Discord, Web</div></div>
            <div class="m-tile"><div style="display:flex;justify-content:space-between;margin-bottom:4px;"><span class="chip c-bl">TG-WS</span><strong>5 DC</strong></div><div style="font-size:11px;color:var(--muted);">WS 127.0.0.1:1080</div></div>
            <div class="m-tile"><div style="display:flex;justify-content:space-between;margin-bottom:4px;"><span class="chip c-am">VPN / RELAY</span><strong>KEY</strong></div><div style="font-size:11px;color:var(--muted);">Только IP-блоки</div></div>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // ДОМЕНЫ И БАНКОВСКИЙ ЩИТ</span><span class="dim">БАНК LOCK</span></div>
          <div style="display:flex;gap:8px;margin-bottom:10px;">
            <input id="routeDomainIn" style="flex:1;" placeholder="Введите домен, например x.com или openai.com">
            <select id="routeLaneIn">
              <option value="split">TLS SPLIT (обход DPI)</option>
              <option value="direct">DIRECT (исключение)</option>
            </select>
            <button class="btn btn-cta" id="btnAddRoute" type="button">+ Добавить</button>
          </div>
          <div class="lane-list" id="routesList"></div>
        </section>

        <section class="block">
          <div class="sec-head"><span>03 // ЭКСПОРТ МАРШРУТОВ ДЛЯ NEEDS_TUNNEL</span><span class="dim">SING-BOX</span></div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;">
            <span style="font-size:12px;color:var(--muted);">Формирует JSON-правила раздельного туннелирования только для IP-блокировок</span>
            <button class="btn btn-cy" id="btnExportSingbox" type="button">Экспорт sing-box</button>
          </div>
          <pre class="code-line" id="singboxOut" style="display:none;max-height:140px;overflow:auto;"></pre>
        </section>
      </div>

      <!-- TAB 04: TG-WS -->
      <div id="tabTgws" style="display:none;flex-direction:column;gap:12px;">
        <section class="block block-ok">
          <div class="sec-head"><span>01 // ЛОКАЛЬНЫЙ ПРОКСИ</span><span class="dim">127.0.0.1:1080</span></div>
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
            <div>
              <div style="font-family:var(--mono);font-size:20px;font-weight:700;display:flex;align-items:center;gap:10px;">
                127.0.0.1:1080 <span class="chip" id="tgwsChip">ПРОВЕРКА</span>
              </div>
              <div style="font-family:var(--mono);font-size:11px;color:var(--muted);margin-top:4px;">SOCKS5 + MTProto WS через WSS на DC1–DC5 без стороннего VPN</div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button class="btn" id="btnCopyTgSocks" type="button" data-copy="tg://socks?server=127.0.0.1&amp;port=1080">Копировать tg://socks</button>
              <button class="btn btn-cta" id="btnStartTgws" type="button">Запустить WS-Proxy</button>
            </div>
          </div>
        </section>

        <section class="block">
          <div class="sec-head"><span>02 // TELEGRAM DC1–DC5</span><span class="dim">KWS*.WEB.TELEGRAM.ORG</span></div>
          <div class="grid-5">
            <div class="m-tile"><strong>DC1</strong><div style="font-size:11px;color:var(--muted);">Miami</div><div style="font-family:var(--mono);font-size:10px;color:#6E829F;">kws1.web.telegram.org</div></div>
            <div class="m-tile" style="border-color:rgba(34,211,238,0.5);"><strong>DC2</strong><div style="font-size:11px;color:var(--muted);">Amsterdam</div><div style="font-family:var(--mono);font-size:10px;color:var(--accent);">kws2.web.telegram.org</div></div>
            <div class="m-tile"><strong>DC3</strong><div style="font-size:11px;color:var(--muted);">Miami</div><div style="font-family:var(--mono);font-size:10px;color:#6E829F;">kws3.web.telegram.org</div></div>
            <div class="m-tile"><strong>DC4</strong><div style="font-size:11px;color:var(--muted);">Amsterdam</div><div style="font-family:var(--mono);font-size:10px;color:#6E829F;">kws4.web.telegram.org</div></div>
            <div class="m-tile"><strong>DC5</strong><div style="font-size:11px;color:var(--muted);">Singapore</div><div style="font-family:var(--mono);font-size:10px;color:#6E829F;">kws5.web.telegram.org</div></div>
          </div>
        </section>
      </div>

      <!-- TAB 05: DIAG -->
      <div id="tabDiag" style="display:none;flex-direction:column;gap:12px;">
        <section class="block block-cy">
          <div class="sec-head"><span>01 // ДИАГНОСТИКА КОНФЛИКТОВ И ЛИНИИ</span><span class="dim">ZERODPI DOCTOR</span></div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
            <div style="font-size:13px;color:var(--muted);">Проверяет права, конфликты `winws`/`GoodbyeDPI`/`WinDivert`, защиту игр Riot и связь с `zerodpi.space`.</div>
            <button class="btn btn-cta" id="btnRunDiag" type="button">Запустить Doctor</button>
          </div>
        </section>

        <section class="block">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;padding-bottom:5px;border-bottom:1px solid var(--grid);">
            <span style="font-family:var(--mono);font-size:10.5px;font-weight:600;color:var(--accent);">02 // ЖУРНАЛ И РЕЗУЛЬТАТ ПРОВЕРКИ</span>
            <button class="btn" id="btnRefreshDiagLogs" type="button" style="height:26px;padding:0 10px;font-size:10px;">↻ Обновить</button>
          </div>
          <div class="log-box" id="diagLog">Загрузка логов...</div>
        </section>
      </div>

      <!-- TAB 06: QR -->
      <div id="tabQr" style="display:none;flex-direction:column;gap:12px;">
        <section class="block block-cy">
          <div class="sec-head"><span>01 // QR-КОД СИНХРОНИЗАЦИИ</span><span class="dim">ZDPI-SYNC1</span></div>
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
          <div class="bot-2col">
            <div class="lane-row"><span>Стратегия</span><strong id="qrStratName" style="font-family:var(--mono);color:var(--accent);">—</strong></div>
            <div class="lane-row"><span>Формат</span><strong style="font-family:var(--mono);">ZDPI-SYNC1</strong></div>
          </div>
        </section>
      </div>

      <!-- TAB 07: SETTINGS -->
      <div id="tabSettings" style="display:none;flex-direction:column;gap:12px;">
        <section class="block">
          <div class="sec-head"><span>01 // ТЕЛЕМЕТРИЯ И ОБНОВЛЕНИЯ</span><span class="dim">CONFIG.YAML</span></div>
          <div class="lane-list">
            <div class="lane-row">
              <div><strong>Анонимная телеметрия (ASN + успех)</strong><div class="lane-sub">Opt-in: по умолчанию выключена; при включении отправляет обезличенный отчёт на zerodpi.space</div></div>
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
let probeTimer = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(function () { el.style.display = 'none'; }, 2800);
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
  const map = { home: 'tabHome', probe: 'tabProbe', routes: 'tabRoutes', tgws: 'tabTgws', diag: 'tabDiag', qr: 'tabQr', settings: 'tabSettings' };
  const nav = { home: 'navHome', probe: 'navProbe', routes: 'navRoutes', tgws: 'navTgws', diag: 'navDiag', qr: 'navQr', settings: 'navSettings' };
  Object.keys(map).forEach(function (k) {
    document.getElementById(map[k]).style.display = k === name ? 'flex' : 'none';
    document.getElementById(nav[k]).classList.toggle('active', k === name);
  });
  if (name === 'routes') loadRoutes();
  if (name === 'tgws') loadTgws();
  if (name === 'diag') loadDiagLogs();
  if (name === 'qr') loadQr();
  if (name === 'settings') loadSettings();
}

async function copyText(v) {
  try { await navigator.clipboard.writeText(v); toast('Скопировано'); } catch (_) { toast('Не удалось скопировать'); }
}

async function loadStatus() {
  try {
    const s = await api('/api/status');
    const online = Boolean(s.service && s.service.running);
    const strat = (s.service && s.service.strategy_name) || s.default_strategy || 'builtin';
    document.getElementById('sideServiceBlock').className = 'block ' + (online ? 'block-ok' : 'block-bad');
    document.getElementById('sideStateTag').textContent = online ? 'ACTIVE' : 'OFFLINE';
    document.getElementById('sideStateTag').style.color = online ? '#4ADE80' : '#FCA5A5';
    document.getElementById('sideServiceTitle').textContent = online ? 'Обход активен' : 'Служба остановлена';
    document.getElementById('sideStrategy').textContent = strat + ' · WinDivert';
    document.getElementById('telPackets').textContent = String((s.service && s.service.packets_desynced) || 0);
    document.getElementById('telReflex').textContent = String((s.service && s.service.reflex_promoted_hosts) || 0);
    document.getElementById('telTgws').textContent = s.tgws_listening ? 'OK (1080)' : 'OFF';
    document.getElementById('telTgws').style.color = s.tgws_listening ? '#4ADE80' : '#8EA0B8';
    document.getElementById('kvDir').textContent = s.zapret_dir || '.';
    document.getElementById('kvUptime').textContent = ((s.service && s.service.uptime_secs) || 0) + 'с';
    document.getElementById('homeStrategyName').textContent = strat;
    document.getElementById('homeSeen').textContent = String((s.service && s.service.packets_seen) || 0);
    document.getElementById('homeDesync').textContent = String((s.service && s.service.packets_desynced) || 0);
    document.getElementById('topMeta').textContent = 'v' + (s.version || '1.0.0') + ' · Ed25519';

    const candsEl = document.getElementById('probeCandidates');
    candsEl.innerHTML = (s.builtin_strategies || []).map(function (c, idx) {
      const applied = c.name === strat;
      return `
        <div class="strip ${applied ? 'applied' : ''}">
          <div class="rk-num">#${idx + 1}</div>
          <div><div style="font-size:14px;font-weight:700;">${esc(c.name)}</div><div style="font-family:var(--mono);font-size:10.5px;color:var(--muted);">branches: ${Number(c.branches) || 0} · builtin</div></div>
          <div style="display:flex;justify-content:flex-end;">
            <button class="btn ${applied ? 'btn-cy' : ''}" type="button" data-apply="${esc(c.name)}">${applied ? 'ПРИМЕНЁН' : 'Применить'}</button>
          </div>
        </div>
      `;
    }).join('');
  } catch (e) {
    toast(e.message);
  }
}

async function serviceAction(action, confirmPrompt) {
  let confirmed = false;
  if (confirmPrompt) {
    if (!window.confirm(confirmPrompt)) return;
    confirmed = true;
  }
  try {
    const r = await api('/api/service/action', {
      method: 'POST',
      body: JSON.stringify({ action: action, confirm: confirmed })
    });
    toast(r.message || 'Команда выполнена');
    loadStatus();
  } catch (e) { toast(e.message); }
}

async function reloadService() {
  try {
    const r = await api('/api/service/reload', { method: 'POST', body: '{}' });
    toast(r.message || 'Списки обновлены');
    loadStatus();
  } catch (e) { toast(e.message); }
}

function setProbeMode(m) {
  probeMode = m === 'full' ? 'full' : 'quick';
  document.getElementById('probeModeQuick').classList.toggle('active', probeMode === 'quick');
  document.getElementById('probeModeFull').classList.toggle('active', probeMode === 'full');
}

async function startProbe() {
  try {
    await api('/api/probe/start', { method: 'POST', body: JSON.stringify({ mode: probeMode }) });
    document.getElementById('probeProgFill').style.width = '25%';
    document.getElementById('probeSummary').textContent = 'Выполняется подбор стратегий (' + (probeMode === 'full' ? 'Полный' : 'Быстрый') + ')...';
    if (probeTimer) clearInterval(probeTimer);
    probeTimer = setInterval(pollProbe, 1200);
    pollProbe();
  } catch (e) { toast(e.message); }
}

async function pollProbe() {
  try {
    const p = await api('/api/probe/status');
    document.getElementById('probeLog').textContent = (p.lines || []).join('\n') || 'Ожидание вывода...';
    document.getElementById('probeProgFill').style.width = p.running ? '65%' : (p.finished ? '100%' : '0%');
    if (!p.running && p.finished) {
      clearInterval(probeTimer);
      probeTimer = null;
      document.getElementById('probeSummary').textContent = p.success ? 'Подбор завершён' : 'Подбор завершился с ошибкой';
      loadStatus();
    }
  } catch (_) {}
}

async function applyStrategy(id) {
  try {
    const r = await api('/api/strategy/apply', { method: 'POST', body: JSON.stringify({ id: id }) });
    toast(r.message || 'Применено');
    loadStatus();
  } catch (e) { toast(e.message); }
}

async function loadRoutes() {
  try {
    const r = await api('/api/routes');
    document.getElementById('cntDirect').textContent = String((r.direct || []).length);
    document.getElementById('cntSplit').textContent = String((r.split || []).length);
    const items = []
      .concat((r.split || []).map(function (d) { return { d: d, lane: 'TLS SPLIT', cls: 'c-cy' }; }))
      .concat((r.direct || []).map(function (d) { return { d: d, lane: 'DIRECT', cls: 'c-ok' }; }));
    document.getElementById('routesList').innerHTML = items.length
      ? items.slice(0, 12).map(function (x) {
          return `<div class="lane-row"><span style="font-family:var(--mono);font-weight:700;">${esc(x.d)}</span><span class="chip ${x.cls}">${x.lane}</span></div>`;
        }).join('')
      : '<div class="lane-row"><span style="color:var(--muted);">Пользовательские правила пока пусты</span><span class="chip c-ok">AUTO</span></div>';
  } catch (e) { toast(e.message); }
}

async function addRoute() {
  const domain = document.getElementById('routeDomainIn').value.trim();
  const lane = document.getElementById('routeLaneIn').value;
  if (!domain) return;
  try {
    await api('/api/routes/add', { method: 'POST', body: JSON.stringify({ domain: domain, lane: lane }) });
    document.getElementById('routeDomainIn').value = '';
    toast('Правило добавлено');
    loadRoutes();
  } catch (e) { toast(e.message); }
}

async function exportSingbox() {
  try {
    const r = await api('/api/routes/export-singbox', { method: 'POST', body: '{}' });
    const el = document.getElementById('singboxOut');
    el.style.display = 'block';
    el.textContent = r.output || '';
  } catch (e) { toast(e.message); }
}

async function loadTgws() {
  try {
    const r = await api('/api/tgws/status');
    const chip = document.getElementById('tgwsChip');
    chip.className = 'chip ' + (r.listening ? 'c-ok' : 'c-am');
    chip.textContent = r.listening ? 'ВКЛЮЧЁН' : 'ОФФЛАЙН';
  } catch (_) {}
}

async function startTgws() {
  try {
    const r = await api('/api/tgws/start', { method: 'POST', body: '{}' });
    toast(r.message || 'TG WS-Proxy запущен');
    setTimeout(loadTgws, 600);
  } catch (e) { toast(e.message); }
}

async function loadDiagLogs() {
  try {
    const r = await api('/api/diag/logs');
    document.getElementById('diagLog').textContent = (r.lines || []).join('\n') || 'Логи пока пусты.';
  } catch (e) { toast(e.message); }
}

async function runDiag() {
  try {
    document.getElementById('diagLog').textContent = 'Запуск zerodpi doctor...';
    const r = await api('/api/diag/run', { method: 'POST', body: '{}' });
    document.getElementById('diagLog').textContent = r.output || 'Готово';
  } catch (e) { toast(e.message); }
}

async function loadQr() {
  try {
    const r = await api('/api/qr');
    currentQrCode = r.code || '';
    document.getElementById('qrCodeText').textContent = currentQrCode;
    document.getElementById('qrSvgBox').innerHTML = r.svg || '';
    document.getElementById('qrStratName').textContent = r.strategy || '—';
  } catch (e) { toast(e.message); }
}

async function loadSettings() {
  try {
    const s = await api('/api/settings');
    document.getElementById('setAutoReportOn').className = 'sw-opt' + (s.auto_report ? ' on' : '');
    document.getElementById('setAutoReportOff').className = 'sw-opt' + (!s.auto_report ? ' off-active' : '');
    document.getElementById('setCheckUpdOn').className = 'sw-opt' + (s.check_updates ? ' on' : '');
    document.getElementById('setCheckUpdOff').className = 'sw-opt' + (!s.check_updates ? ' off-active' : '');
    document.getElementById('setVersion').textContent = 'v' + (s.version || '1.0.0');
  } catch (_) {}
}

async function setSetting(field, val) {
  try {
    const body = {};
    body[field] = val;
    await api('/api/settings', { method: 'POST', body: JSON.stringify(body) });
    toast('Настройка сохранена');
    loadSettings();
  } catch (e) { toast(e.message); }
}

async function checkUpdates() {
  try {
    const el = document.getElementById('updResult');
    el.style.display = 'block';
    el.textContent = 'Проверка...';
    const r = await api('/api/update/check', { method: 'POST', body: '{}' });
    el.textContent = r.output || 'Готово';
  } catch (e) { toast(e.message); }
}

document.addEventListener('click', function (ev) {
  const tabBtn = ev.target.closest('[data-tab]');
  if (tabBtn) { openTab(tabBtn.getAttribute('data-tab')); return; }

  const actBtn = ev.target.closest('[data-action]');
  if (actBtn) {
    serviceAction(actBtn.getAttribute('data-action'), actBtn.getAttribute('data-confirm'));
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

  const applyBtn = ev.target.closest('[data-apply]');
  if (applyBtn) { applyStrategy(applyBtn.getAttribute('data-apply')); return; }
});

document.getElementById('btnReloadLists').addEventListener('click', reloadService);
document.getElementById('btnStartProbe').addEventListener('click', startProbe);
document.getElementById('btnAddRoute').addEventListener('click', addRoute);
document.getElementById('btnExportSingbox').addEventListener('click', exportSingbox);
document.getElementById('btnStartTgws').addEventListener('click', startTgws);
document.getElementById('btnRunDiag').addEventListener('click', runDiag);
document.getElementById('btnRefreshDiagLogs').addEventListener('click', loadDiagLogs);
document.getElementById('btnCopyQr').addEventListener('click', function () {
  if (currentQrCode) copyText(currentQrCode);
});
document.getElementById('btnReloadQr').addEventListener('click', loadQr);
document.getElementById('btnCheckUpdates').addEventListener('click', checkUpdates);

ensureCsrf().then(loadStatus).catch(function (e) { toast(e.message); });
setInterval(loadStatus, 4000);
})();
"#####;
