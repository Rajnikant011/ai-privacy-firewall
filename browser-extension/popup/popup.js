/**
 * Toolbar Popup Controller
 * - Polls /health via background service worker
 * - Updates Enable/Disable toggle & X-Local-Token in chrome.storage.local
 */
(() => {
  "use strict";

  const statusDot = document.getElementById("status-dot");
  const statusTitle = document.getElementById("status-title");
  const statusDetail = document.getElementById("status-detail");
  const refreshBtn = document.getElementById("refresh-btn");
  const enabledToggle = document.getElementById("enabled-toggle");
  const toggleDesc = document.getElementById("toggle-desc");
  const tokenInput = document.getElementById("token-input");
  const revealBtn = document.getElementById("reveal-btn");
  const saveTokenBtn = document.getElementById("save-token-btn");
  const saveFeedback = document.getElementById("save-feedback");

  function renderStatus(status) {
    statusDot.className = "dot";
    if (!status || !status.online) {
      statusDot.classList.add("dot--offline");
      statusTitle.textContent = "Local Engine Offline";
      statusDetail.textContent = (status && status.error) || "Start engine on 127.0.0.1:8765";
      return;
    }

    if (!status.authValid) {
      statusDot.classList.add("dot--warn");
      statusTitle.textContent = "Token Mismatch";
      statusDetail.textContent = "Engine online, but X-Local-Token rejected";
      return;
    }

    statusDot.classList.add("dot--online");
    statusTitle.textContent = "Engine Online & Authenticated";
    statusDetail.textContent = `127.0.0.1:8765 • v${status.version || "1.0.0"} • RAM-only`;
  }

  function renderToggleState(enabled) {
    enabledToggle.checked = Boolean(enabled);
    toggleDesc.textContent = enabled
      ? "Active on ChatGPT, Gemini & Claude"
      : "Protection paused (PDFs pass uninspected)";
  }

  async function refreshStatus() {
    statusDot.className = "dot dot--checking";
    statusTitle.textContent = "Checking engine…";
    const resp = await chrome.runtime.sendMessage({ type: "GET_STATUS" });
    if (resp && resp.ok) {
      renderStatus(resp.status);
    } else {
      renderStatus({ online: false, error: "Could not contact service worker" });
    }
  }

  async function init() {
    const resp = await chrome.runtime.sendMessage({ type: "GET_SETTINGS" });
    if (resp && resp.ok && resp.settings) {
      renderToggleState(resp.settings.enabled);
      tokenInput.value = resp.settings.localToken || "";
    }
    await refreshStatus();
  }

  refreshBtn.addEventListener("click", () => {
    refreshStatus();
  });

  enabledToggle.addEventListener("change", async () => {
    const enabled = enabledToggle.checked;
    renderToggleState(enabled);
    await chrome.runtime.sendMessage({ type: "SAVE_SETTINGS", enabled });
  });

  revealBtn.addEventListener("click", () => {
    const isPassword = tokenInput.type === "password";
    tokenInput.type = isPassword ? "text" : "password";
    revealBtn.textContent = isPassword ? "Hide" : "Show";
  });

  saveTokenBtn.addEventListener("click", async () => {
    const trimmed = tokenInput.value.trim();
    saveFeedback.classList.remove("feedback--error");
    if (!trimmed) {
      saveFeedback.classList.add("feedback--error");
      saveFeedback.textContent = "Token cannot be empty";
      return;
    }

    await chrome.runtime.sendMessage({ type: "SAVE_SETTINGS", localToken: trimmed });
    saveFeedback.textContent = "Saved";
    setTimeout(() => {
      saveFeedback.textContent = "";
    }, 2500);
    await refreshStatus();
  });

  init();
})();
