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
    green: running ? "Активен" : "Оффлайн",
    yellow: running ? "Ожидание" : "Оффлайн",
    red: running ? "Ошибка" : "Оффлайн",
  };
  els.badgeText.textContent = labels[normalized];
}

function validateLoopbackBridgeUrl(raw) {
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "http:" || parsed.hostname !== "127.0.0.1" ||
        parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash || parsed.port === "0") {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

async function loadSettings() {
  const stored = await chrome.storage.local.get(["bridgeUrl", "bearerToken"]);
  return {
    bridgeUrl: validateLoopbackBridgeUrl(stored.bridgeUrl ?? DEFAULT_BRIDGE_URL),
    bearerToken: typeof stored.bearerToken === "string" ? stored.bearerToken.trim() : "",
  };
}

async function bridgeFetch(path, method = "GET", bodyObj = null) {
  const { bridgeUrl, bearerToken } = await loadSettings();
  if (!bridgeUrl) {
    els.settingsPanel.open = true;
    throw new Error("Укажите адрес моста http://127.0.0.1:порт");
  }
  if (!bearerToken) {
    els.settingsPanel.open = true;
    throw new Error("Укажите Bearer Token в настройках подключения");
  }

  const headers = {
    Authorization: `Bearer ${bearerToken}`,
  };
  const init = { method, headers, redirect: "error", credentials: "omit" };
  if (bodyObj !== null) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(bodyObj);
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 3500);
  init.signal = controller.signal;

  let resp, data;
  try {
    resp = await fetch(`${bridgeUrl}${path}`, init);
    if (resp.ok) {
      data = await resp.json();
      if (!data || typeof data !== "object") throw new Error("Некорректный ответ моста");
    } else {
      data = await resp.json().catch(() => null);
    }
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error("Таймаут подключения к zerodpi-tray (127.0.0.1)");
    }
    throw err;
  } finally {
    clearTimeout(timeoutId);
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
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    return host.startsWith("[") || /^\d+(\.\d+){3}$/.test(host) || !host.includes(".") ? null : host;
  } catch {
    return null;
  }
}

async function refreshStatus(preserveFeedback = false) {
  try {
    const status = await bridgeFetch("/status", "GET");
    setTrafficLight(status.light, Boolean(status.running));
    els.strategyName.textContent = status.strategy_name || "—";
    els.statsSummary.textContent = `${status.packets_desynced ?? 0} / ${status.reflex_promoted_hosts ?? 0}`;
    if (!status.running && !preserveFeedback) {
      setFeedback("Служба ZeroDPI не запущена (обновление списков применится при старте).", "warn");
    }
  } catch (err) {
    setTrafficLight("red", false);
    els.strategyName.textContent = "—";
    els.statsSummary.textContent = "0 / 0";
    if (!preserveFeedback) {
      const msg = err && err.name === "TypeError"
        ? "Мост zerodpi-tray недоступен — убедитесь, что ZeroDPI Tray запущен"
        : (err && err.message ? err.message : "Мост zerodpi-tray недоступен");
      setFeedback(msg, "err");
    }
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
      : res.reload_error
        ? `ошибка применения (${res.reload_error})`
        : "будет применён при запуске службы";
    setFeedback(`${res.domain}: ${addedText}, ${reloadText}.`, res.reload_error ? "warn" : "ok");
    await refreshStatus(true);
  } catch (err) {
    const msg = err && err.name === "TypeError"
      ? "Мост zerodpi-tray недоступен — убедитесь, что ZeroDPI Tray запущен"
      : (err && err.message ? err.message : "Ошибка запроса");
    setFeedback(`${label}: ${msg}`, "err");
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
    await refreshStatus(true);
  } catch (err) {
    const msg = err && err.name === "TypeError"
      ? "Мост zerodpi-tray недоступен — убедитесь, что ZeroDPI Tray запущен"
      : (err && err.message ? err.message : "Ошибка обновления");
    setFeedback(`Обновление: ${msg}`, "err");
  } finally {
    els.btnReload.disabled = false;
  }
}

async function init() {
  const settings = await loadSettings();
  els.bridgeUrl.value = settings.bridgeUrl;
  if (settings.bearerToken) els.bearerToken.placeholder = "Токен сохранён";
  if (!settings.bearerToken) {
    els.settingsPanel.open = true;
  }

  currentDomain = await resolveActiveDomain();
  if (currentDomain) {
    els.activeDomain.textContent = currentDomain;
    els.btnBypass.disabled = false;
    els.btnExclude.disabled = false;
  } else {
    els.activeDomain.textContent = "Нужна вкладка с доменным именем";
    els.btnBypass.disabled = true;
    els.btnExclude.disabled = true;
  }

  els.btnBypass.addEventListener("click", () => handleDomainAction("/add-bypass", "Обход"));
  els.btnExclude.addEventListener("click", () => handleDomainAction("/add-exclude", "Исключение"));
  els.btnReload.addEventListener("click", handleReload);

  els.btnSaveSettings.addEventListener("click", async () => {
    const bridgeUrl = validateLoopbackBridgeUrl(els.bridgeUrl.value);
    if (!bridgeUrl) return setFeedback("Укажите адрес http://127.0.0.1:порт без пути", "err");
    const previous = await loadSettings();
    const bearerToken = els.bearerToken.value.trim() || (previous.bridgeUrl === bridgeUrl ? previous.bearerToken : "");
    if (!/^[a-f0-9]{64}$/i.test(bearerToken)) return setFeedback("Введите 64-символьный токен для этого адреса", "err");
    await chrome.storage.local.set({ bridgeUrl, bearerToken });
    els.bearerToken.value = "";
    els.bearerToken.placeholder = "Токен сохранён";
    els.bridgeUrl.value = bridgeUrl;
    setFeedback("Настройки сохранены.", "ok");
    await refreshStatus();
  });

  await refreshStatus();
}

document.addEventListener("DOMContentLoaded", init);
