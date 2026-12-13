const DEFAULT_BRIDGE_URL = "http://127.0.0.1:18499";

const els = {
  badge: document.getElementById("traffic-badge"),
  badgeText: document.getElementById("badge-text"),
  strategyName: document.getElementById("strategy-name"),
  statsSummary: document.getElementById("stats-summary"),
  activeDomain: document.getElementById("active-domain"),
  btnBypass: document.getElementById("btn-bypass"),
  btnExclude: document.getElementById("btn-exclude"),
  btnReload: document.getElementById("btn-reload"),
  feedback: document.getElementById("feedback"),
  settingsPanel: document.getElementById("settings-panel"),
  bridgeUrl: document.getElementById("bridge-url"),
  bearerToken: document.getElementById("bearer-token"),
  btnSaveSettings: document.getElementById("btn-save-settings"),
};

let currentDomain = null;

function setFeedback(text, level = "") {
  els.feedback.textContent = text;
  els.feedback.className = level ? `feedback ${level}` : "feedback";
}

function setTrafficLight(light, running) {
  const normalized = ["green", "yellow", "red"].includes(light) ? light : "red";
  els.badge.className = `badge badge-${normalized}`;
  const labels = {
    green: running ? "Green" : "Offline",
    yellow: "Yellow",
    red: running ? "Red" : "Offline",
  };
  els.badgeText.textContent = labels[normalized];
}

function validateLoopbackBridgeUrl(raw) {
  try {
    const parsed = new URL((raw || DEFAULT_BRIDGE_URL).trim());
    if (parsed.protocol !== "http:" || parsed.hostname !== "127.0.0.1") {
      return DEFAULT_BRIDGE_URL;
    }
    return parsed.origin;
  } catch {
    return DEFAULT_BRIDGE_URL;
  }
}

async function loadSettings() {
  const stored = await chrome.storage.local.get(["bridgeUrl", "bearerToken"]);
  return {
    bridgeUrl: validateLoopbackBridgeUrl(stored.bridgeUrl),
    bearerToken: typeof stored.bearerToken === "string" ? stored.bearerToken.trim() : "",
  };
}

async function bridgeFetch(path, method = "GET", bodyObj = null) {
  const { bridgeUrl, bearerToken } = await loadSettings();
  if (!bearerToken) {
    els.settingsPanel.open = true;
    throw new Error("Укажите Bearer Token в настройках подключения");
  }

  const headers = {
    Authorization: `Bearer ${bearerToken}`,
  };
  const init = { method, headers };
  if (bodyObj !== null) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(bodyObj);
  }

  const resp = await fetch(`${bridgeUrl}${path}`, init);
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }

  if (resp.status === 401) {
    els.settingsPanel.open = true;
    throw new Error("Неверный Bearer Token (401)");
  }
  if (!resp.ok) {
    const msg = data && data.error ? data.error : `HTTP ${resp.status}`;
    throw new Error(msg);
  }
  return data;
}

async function resolveActiveDomain() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url) {
      return null;
    }
    const parsed = new URL(tab.url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}

async function refreshStatus() {
  try {
    const status = await bridgeFetch("/status", "GET");
    setTrafficLight(status.light, Boolean(status.running));
    els.strategyName.textContent = status.strategy_name || "—";
    els.statsSummary.textContent = `${status.packets_desynced ?? 0} / ${status.reflex_promoted_hosts ?? 0}`;
    if (!status.running) {
      setFeedback("Служба ZeroDPI не запущена (обновление списков применится при старте).", "warn");
    }
  } catch (err) {
    setTrafficLight("red", false);
    els.strategyName.textContent = "—";
    els.statsSummary.textContent = "0 / 0";
    setFeedback(err.message || "Мост zerodpi-tray недоступен", "err");
  }
}

async function handleDomainAction(endpoint, label) {
  if (!currentDomain) {
    return;
  }
  els.btnBypass.disabled = true;
  els.btnExclude.disabled = true;
  try {
    const res = await bridgeFetch(endpoint, "POST", { domain: currentDomain });
    const addedText = res.added ? "добавлен" : "уже был в списке";
    const reloadText = res.reloaded
      ? `списки обновлены (#${res.generation ?? "?"})`
      : "будет применён при запуске службы";
    setFeedback(`${res.domain}: ${addedText}, ${reloadText}.`, "ok");
    await refreshStatus();
  } catch (err) {
    setFeedback(`${label}: ${err.message}`, "err");
  } finally {
    const hasDomain = Boolean(currentDomain);
    els.btnBypass.disabled = !hasDomain;
    els.btnExclude.disabled = !hasDomain;
  }
}

async function handleReload() {
  els.btnReload.disabled = true;
  try {
    const res = await bridgeFetch("/reload", "POST", {});
    setFeedback(`Списки службы обновлены (поколение #${res.generation ?? "?"}).`, "ok");
    await refreshStatus();
  } catch (err) {
    setFeedback(`Reload: ${err.message}`, "err");
  } finally {
    els.btnReload.disabled = false;
  }
}

async function init() {
  const settings = await loadSettings();
  els.bridgeUrl.value = settings.bridgeUrl;
  els.bearerToken.value = settings.bearerToken;
  if (!settings.bearerToken) {
    els.settingsPanel.open = true;
  }

  currentDomain = await resolveActiveDomain();
  if (currentDomain) {
    els.activeDomain.textContent = currentDomain;
    els.btnBypass.disabled = false;
    els.btnExclude.disabled = false;
  } else {
    els.activeDomain.textContent = "Не HTTP(S) вкладка";
    els.btnBypass.disabled = true;
    els.btnExclude.disabled = true;
  }

  els.btnBypass.addEventListener("click", () => handleDomainAction("/add-bypass", "Обход"));
  els.btnExclude.addEventListener("click", () => handleDomainAction("/add-exclude", "Исключение"));
  els.btnReload.addEventListener("click", handleReload);

  els.btnSaveSettings.addEventListener("click", async () => {
    const bridgeUrl = validateLoopbackBridgeUrl(els.bridgeUrl.value);
    const bearerToken = els.bearerToken.value.trim();
    await chrome.storage.local.set({ bridgeUrl, bearerToken });
    els.bridgeUrl.value = bridgeUrl;
    setFeedback("Настройки сохранены.", "ok");
    await refreshStatus();
  });

  await refreshStatus();
}

document.addEventListener("DOMContentLoaded", init);
