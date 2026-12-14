(() => {
  "use strict";

  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;

  let installedExecutable = "";
  let installedDir = "";
  let isInstalling = false;
  let isAddingAvExclusions = false;

  const el = {
    titlebar: document.getElementById("titlebar"),
    minBtn: document.getElementById("minBtn"),
    closeBtn: document.getElementById("closeBtn"),
    versionTag: document.getElementById("versionTag"),
    errorBox: document.getElementById("errorBox"),
    infoBox: document.getElementById("infoBox"),

    stepPages: [
      document.getElementById("step1"),
      document.getElementById("step2"),
      document.getElementById("step3"),
      document.getElementById("step4"),
    ],
    stepDots: Array.from(document.querySelectorAll("[data-step-dot]")),

    quickInstallBtn: document.getElementById("quickInstallBtn"),
    customSetupBtn: document.getElementById("customSetupBtn"),
    installDirInput: document.getElementById("installDirInput"),
    browseDirBtn: document.getElementById("browseDirBtn"),
    chkDesktop: document.getElementById("chkDesktop"),
    chkStartMenu: document.getElementById("chkStartMenu"),
    chkAutostartTray: document.getElementById("chkAutostartTray"),
    chkRegister: document.getElementById("chkRegister"),
    backToStep1Btn: document.getElementById("backToStep1Btn"),
    startInstallBtn: document.getElementById("startInstallBtn"),

    installDetailText: document.getElementById("installDetailText"),
    progressPercentText: document.getElementById("progressPercentText"),
    progressFill: document.getElementById("progressFill"),
    tasks: [
      document.getElementById("taskItem1"),
      document.getElementById("taskItem2"),
      document.getElementById("taskItem3"),
      document.getElementById("taskItem4"),
    ],

    finishedPathText: document.getElementById("finishedPathText"),
    finishCloseBtn: document.getElementById("finishCloseBtn"),
    launchAppBtn: document.getElementById("launchAppBtn"),
    avExcludeBtn: document.getElementById("avExcludeBtn"),
    avExcludeFinishBtn: document.getElementById("avExcludeFinishBtn"),
    avOpenDefenderBtn: document.getElementById("avOpenDefenderBtn"),
  };

  function showInfo(msg) {
    if (!el.infoBox) return;
    const msgEl = el.infoBox.querySelector(".toast-msg");
    if (msgEl) {
      msgEl.textContent = msg || "";
    } else {
      el.infoBox.textContent = msg || "";
    }
    el.infoBox.classList.toggle("hidden", !msg);
  }

  function showError(msg) {
    if (!el.errorBox) return;
    const msgEl = el.errorBox.querySelector(".toast-msg");
    if (!msg) {
      el.errorBox.classList.add("hidden");
      if (msgEl) msgEl.textContent = "";
      else el.errorBox.textContent = "";
      return;
    }
    if (msgEl) msgEl.textContent = msg;
    else el.errorBox.textContent = msg;
    el.errorBox.classList.remove("hidden");
  }

  function goToStep(stepNum) {
    showInfo("");
    el.stepPages.forEach((page, idx) => {
      page.classList.toggle("active", idx + 1 === stepNum);
    });
    el.stepDots.forEach((dot) => {
      const n = Number.parseInt(dot.getAttribute("data-step-dot"), 10);
      dot.classList.toggle("active", n === stepNum && stepNum < 4);
      dot.classList.toggle("done", n < stepNum || stepNum === 4);
    });
  }

  function updateProgressUI(stepIdx, percent, detail) {
    el.progressFill.style.width = `${percent}%`;
    el.progressPercentText.textContent = `${percent}%`;
    if (detail) {
      el.installDetailText.textContent = detail;
    }
    el.tasks.forEach((item, idx) => {
      const num = idx + 1;
      item.classList.toggle("done", num < stepIdx || percent >= 100);
      item.classList.toggle("active", num === stepIdx && percent < 100);
    });
  }

  async function addAvExclusions(button) {
    if (isAddingAvExclusions || isInstalling || !button || button.disabled) return;
    const dir = installedDir || el.installDirInput.value.trim();
    if (!dir) {
      showError("Сначала укажите папку установки");
      return;
    }
    isAddingAvExclusions = true;
    button.disabled = true;
    showError("");
    showInfo("Подтвердите запрос прав администратора (UAC)…");
    try {
      const res = await invoke("add_av_exclusions", { installDir: dir });
      showInfo(res.message);
    } catch (err) {
      showInfo("");
      showError(String(err));
    } finally {
      isAddingAvExclusions = false;
      button.disabled = false;
    }
  }

  async function runInstallation() {
    if (isInstalling) return;
    isInstalling = true;
    el.closeBtn.disabled = true;
    el.quickInstallBtn.disabled = true;
    el.customSetupBtn.disabled = true;
    el.startInstallBtn.disabled = true;
    showError("");
    goToStep(3);
    updateProgressUI(1, 5, "Инициализация установщика…");

    const options = {
      installDir: el.installDirInput.value.trim(),
      createDesktopShortcut: el.chkDesktop.checked,
      createStartMenuShortcut: el.chkStartMenu.checked,
      autostartTray: el.chkAutostartTray.checked,
      registerUninstaller: el.chkRegister.checked,
    };

    try {
      const result = await invoke("start_install", { options });
      installedExecutable = result.executablePath;
      installedDir = result.installDir;
      el.finishedPathText.textContent = `Установлено в: ${result.installDir}`;
      updateProgressUI(4, 100, "Установка успешно завершена!");

      setTimeout(() => {
        goToStep(4);
      }, 420);
    } catch (err) {
      const errStr = String(err);
      if (errStr.startsWith("NEEDS_ELEVATION:")) {
        const cleanMsg = errStr.replace(/^NEEDS_ELEVATION:\s*/, "");
        showInfo("Запрос прав администратора (UAC)…");
        try {
          const relaunched = await invoke("relaunch_installer_elevated");
          if (relaunched) {
            await invoke("window_close");
            return;
          }
        } catch (_) {}
        showInfo("");
        showError(cleanMsg);
      } else {
        showError(errStr);
      }
      goToStep(2);
    } finally {
      isInstalling = false;
      el.closeBtn.disabled = false;
      el.quickInstallBtn.disabled = false;
      el.customSetupBtn.disabled = false;
      el.startInstallBtn.disabled = false;
    }
  }

  function isEditableContextTarget(target) {
    if (!(target instanceof HTMLElement)) return false;
    if (target.disabled || target.readOnly) return false;
    const tag = target.tagName;
    if (tag === "TEXTAREA") return true;
    if (tag !== "INPUT") return false;
    const t = (target.type || "text").toLowerCase();
    return ["text", "search", "url", "email", "password", "number"].includes(t);
  }

  async function init() {
    el.quickInstallBtn.disabled = true;
    el.customSetupBtn.disabled = true;
    el.startInstallBtn.disabled = true;

    document.addEventListener("contextmenu", (e) => {
      if (!isEditableContextTarget(e.target)) {
        e.preventDefault();
      }
    });

    document.addEventListener("keydown", (e) => {
      const key = (e.key || "").toLowerCase();
      if (
        e.key === "F5" ||
        ((e.ctrlKey || e.metaKey) && (key === "r" || key === "p" || key === "s")) ||
        (e.altKey && (e.key === "ArrowLeft" || e.key === "ArrowRight"))
      ) {
        e.preventDefault();
      }
    });

    el.titlebar.addEventListener("mousedown", (e) => {
      if (e.target.closest(".window-controls")) return;
      if (e.buttons === 1) {
        invoke("window_start_drag").catch(() => {});
      }
    });

    el.minBtn.addEventListener("click", () => invoke("window_minimize"));
    el.closeBtn.addEventListener("click", () => {
      if (isInstalling) return;
      invoke("window_close");
    });

    el.customSetupBtn.addEventListener("click", () => {
      showError("");
      goToStep(2);
    });

    el.backToStep1Btn.addEventListener("click", () => {
      showError("");
      goToStep(1);
    });

    el.quickInstallBtn.addEventListener("click", () => runInstallation());
    el.startInstallBtn.addEventListener("click", () => runInstallation());

    el.browseDirBtn.addEventListener("click", async () => {
      if (el.browseDirBtn.disabled || isInstalling) return;
      el.browseDirBtn.disabled = true;
      try {
        const picked = await invoke("pick_install_dir", {
          currentDir: el.installDirInput.value.trim(),
        });
        if (picked) {
          el.installDirInput.value = picked;
        }
      } catch (err) {
        showError(`Ошибка выбора папки: ${err}`);
      } finally {
        el.browseDirBtn.disabled = false;
      }
    });

    el.launchAppBtn.addEventListener("click", async () => {
      if (!installedExecutable || el.launchAppBtn.disabled) return;
      el.launchAppBtn.disabled = true;
      try {
        await invoke("launch_installed_app", { executablePath: installedExecutable });
        await invoke("window_close");
      } catch (err) {
        el.launchAppBtn.disabled = false;
        showError(String(err));
      }
    });

    el.finishCloseBtn.addEventListener("click", () => invoke("window_close"));

    if (el.avExcludeBtn) {
      el.avExcludeBtn.addEventListener("click", () => addAvExclusions(el.avExcludeBtn));
    }
    if (el.avExcludeFinishBtn) {
      el.avExcludeFinishBtn.addEventListener("click", () => addAvExclusions(el.avExcludeFinishBtn));
    }
    if (el.avOpenDefenderBtn) {
      el.avOpenDefenderBtn.addEventListener("click", async () => {
        try {
          await invoke("open_defender_settings");
        } catch (err) {
          showError(String(err));
        }
      });
    }

    await listen("install-progress", (event) => {
      const p = event.payload;
      if (p) {
        updateProgressUI(p.step, p.percent, p.detail);
      }
    });

    try {
      const info = await invoke("get_installer_info");
      el.versionTag.textContent = `v${info.version}`;
      el.installDirInput.value = info.defaultInstallDir;
      el.quickInstallBtn.disabled = false;
      el.customSetupBtn.disabled = false;
      el.startInstallBtn.disabled = false;
    } catch (err) {
      showError(`Ошибка инициализации: ${err}`);
    }
  }

  window.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".toast-close").forEach((btn) => {
      btn.addEventListener("click", () => {
        const box = btn.closest("#errorBox, #infoBox");
        if (box) box.classList.add("hidden");
      });
    });
    init();
  });
})();
