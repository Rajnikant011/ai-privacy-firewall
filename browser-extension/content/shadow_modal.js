/**
 * Isolated Closed Shadow DOM UI
 * - Renders loading overlay, consent/redaction review modal, fail-closed modal, and toasts
 * - Closed shadow root reference never leaves module closure
 * - Zero innerHTML interpolation of filenames or document data (strict XSS safety)
 */
(() => {
  "use strict";

  const HOST_ID = "apf-privacy-firewall-host";
  let shadowRoot = null;
  let modalLayer = null;
  let toastLayer = null;
  let activeKeyHandler = null;

  const STYLES = `
    :host {
      all: initial;
      position: fixed;
      inset: 0;
      z-index: 2147483647;
      pointer-events: none;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
      color: #0f172a;
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    .apf-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.58);
      backdrop-filter: blur(4px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      pointer-events: auto;
      animation: apfFadeIn 140ms ease-out;
    }

    .apf-card {
      width: 100%;
      max-width: 620px;
      max-height: 88vh;
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 14px;
      box-shadow: 0 24px 48px -12px rgba(15, 23, 42, 0.28), 0 0 0 1px rgba(15, 23, 42, 0.04);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .apf-card--compact {
      max-width: 460px;
    }

    .apf-header {
      padding: 18px 22px 14px;
      border-bottom: 1px solid #e2e8f0;
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 14px;
      background: #f8fafc;
    }

    .apf-title-group {
      display: flex;
      align-items: flex-start;
      gap: 12px;
      min-width: 0;
    }

    .apf-icon-badge {
      width: 38px;
      height: 38px;
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      font-weight: 700;
      font-size: 16px;
    }

    .apf-icon-badge--shield {
      background: #eef2ff;
      color: #4338ca;
      border: 1px solid #c7d2fe;
    }

    .apf-icon-badge--danger {
      background: #fef2f2;
      color: #dc2626;
      border: 1px solid #fecaca;
    }

    .apf-icon-badge--warn {
      background: #fffbeb;
      color: #d97706;
      border: 1px solid #fde68a;
    }

    .apf-title {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      color: #0f172a;
      letter-spacing: -0.01em;
    }

    .apf-subtitle {
      margin: 3px 0 0;
      font-size: 12.5px;
      color: #475569;
      word-break: break-word;
    }

    .apf-local-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      background: #ecfdf5;
      color: #047857;
      border: 1px solid #a7f3d0;
      font-size: 11px;
      font-weight: 600;
      white-space: nowrap;
      flex-shrink: 0;
    }

    .apf-local-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #10b981;
    }

    .apf-summary-bar {
      padding: 10px 22px;
      background: #ffffff;
      border-bottom: 1px solid #f1f5f9;
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
    }

    .apf-counts {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .apf-pill {
      display: inline-flex;
      align-items: center;
      padding: 3px 9px;
      border-radius: 6px;
      font-size: 11.5px;
      font-weight: 600;
    }

    .apf-pill--critical {
      background: #fef2f2;
      color: #b91c1c;
      border: 1px solid #fecaca;
    }

    .apf-pill--contextual {
      background: #fffbeb;
      color: #b45309;
      border: 1px solid #fde68a;
    }

    .apf-pill--neutral {
      background: #f1f5f9;
      color: #334155;
      border: 1px solid #e2e8f0;
    }

    .apf-quick-actions {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .apf-link-btn {
      background: none;
      border: 1px solid #e2e8f0;
      border-radius: 6px;
      padding: 4px 8px;
      font-size: 11.5px;
      font-weight: 600;
      color: #334155;
      cursor: pointer;
      transition: background 120ms, border-color 120ms;
    }

    .apf-link-btn:hover {
      background: #f8fafc;
      border-color: #cbd5e1;
    }

    .apf-banner {
      margin: 12px 22px 0;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 12.5px;
      background: #fffbeb;
      border: 1px solid #fde68a;
      color: #92400e;
    }

    .apf-body {
      padding: 14px 22px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 10px;
      flex: 1 1 auto;
    }

    .apf-finding {
      display: flex;
      align-items: flex-start;
      gap: 12px;
      padding: 11px 13px;
      border: 1px solid #e2e8f0;
      border-radius: 10px;
      background: #ffffff;
      cursor: pointer;
      transition: border-color 120ms, background 120ms;
    }

    .apf-finding:hover {
      border-color: #cbd5e1;
      background: #f8fafc;
    }

    .apf-finding--selected {
      border-color: #a5b4fc;
      background: #fafbff;
    }

    .apf-checkbox {
      margin-top: 2px;
      width: 16px;
      height: 16px;
      accent-color: #4338ca;
      cursor: pointer;
      flex-shrink: 0;
    }

    .apf-finding-main {
      min-width: 0;
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .apf-finding-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }

    .apf-finding-label {
      font-size: 13px;
      font-weight: 600;
      color: #0f172a;
    }

    .apf-finding-meta {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-shrink: 0;
    }

    .apf-tier-tag {
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      padding: 2px 6px;
      border-radius: 4px;
    }

    .apf-tier-tag--critical {
      background: #fee2e2;
      color: #b91c1c;
    }

    .apf-tier-tag--contextual {
      background: #fef3c7;
      color: #92400e;
    }

    .apf-page-tag {
      font-size: 11px;
      font-weight: 600;
      color: #64748b;
      background: #f1f5f9;
      padding: 2px 6px;
      border-radius: 4px;
    }

    .apf-preview-code {
      display: inline-block;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      background: #f1f5f9;
      color: #0f172a;
      padding: 3px 7px;
      border-radius: 5px;
      border: 1px solid #e2e8f0;
      word-break: break-all;
      align-self: flex-start;
    }

    .apf-context {
      font-size: 11.5px;
      color: #64748b;
      word-break: break-word;
    }

    .apf-footer {
      padding: 14px 22px;
      border-top: 1px solid #e2e8f0;
      background: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
    }

    .apf-footer-right {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-left: auto;
    }

    .apf-btn {
      border: 1px solid transparent;
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      transition: background 120ms, border-color 120ms, opacity 120ms;
      white-space: nowrap;
    }

    .apf-btn:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }

    .apf-btn--secondary {
      background: #ffffff;
      border-color: #cbd5e1;
      color: #334155;
    }

    .apf-btn--secondary:hover:not(:disabled) {
      background: #f1f5f9;
    }

    .apf-btn--primary {
      background: #4338ca;
      color: #ffffff;
    }

    .apf-btn--primary:hover:not(:disabled) {
      background: #3730a3;
    }

    .apf-btn--danger-ghost {
      background: #ffffff;
      border-color: #fecaca;
      color: #b91c1c;
    }

    .apf-btn--danger-ghost:hover:not(:disabled) {
      background: #fef2f2;
    }

    .apf-loading-wrap {
      padding: 26px 24px;
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      gap: 14px;
    }

    .apf-spinner {
      width: 34px;
      height: 34px;
      border-radius: 50%;
      border: 3px solid #e2e8f0;
      border-top-color: #4338ca;
      animation: apfSpin 0.8s linear infinite;
    }

    .apf-code-block {
      background: #0f172a;
      color: #e2e8f0;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11.5px;
      padding: 10px 12px;
      border-radius: 8px;
      word-break: break-all;
      margin-top: 6px;
    }

    .apf-toast-stack {
      position: fixed;
      right: 20px;
      bottom: 20px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      pointer-events: none;
      max-width: 380px;
    }

    .apf-toast {
      pointer-events: auto;
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 11px 14px;
      border-radius: 10px;
      font-size: 13px;
      font-weight: 600;
      background: #0f172a;
      color: #f8fafc;
      box-shadow: 0 12px 24px -6px rgba(15, 23, 42, 0.35);
      border: 1px solid #334155;
      animation: apfFadeIn 150ms ease-out;
    }

    .apf-toast--success {
      border-left: 4px solid #10b981;
    }

    .apf-toast--warning {
      border-left: 4px solid #f59e0b;
    }

    .apf-toast--info {
      border-left: 4px solid #6366f1;
    }

    @keyframes apfSpin {
      to { transform: rotate(360deg); }
    }

    @keyframes apfFadeIn {
      from { opacity: 0; transform: translateY(4px); }
      to { opacity: 1; transform: translateY(0); }
    }
  `;

  function ensureShadowRoot() {
    if (shadowRoot && document.documentElement.contains(shadowRoot.host)) {
      return shadowRoot;
    }

    let host = document.getElementById(HOST_ID);
    if (!host) {
      host = document.createElement("div");
      host.id = HOST_ID;
      // Attach to documentElement so it works even before <body> is ready at document_start
      (document.documentElement || document.body).appendChild(host);
    }

    shadowRoot = host.attachShadow({ mode: "closed" });

    const styleEl = document.createElement("style");
    styleEl.textContent = STYLES;
    shadowRoot.appendChild(styleEl);

    modalLayer = document.createElement("div");
    toastLayer = document.createElement("div");
    toastLayer.className = "apf-toast-stack";

    shadowRoot.appendChild(modalLayer);
    shadowRoot.appendChild(toastLayer);
    return shadowRoot;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === "string") node.textContent = text;
    return node;
  }

  function clearKeyHandler() {
    if (activeKeyHandler) {
      window.removeEventListener("keydown", activeKeyHandler, true);
      activeKeyHandler = null;
    }
  }

  function closeModal() {
    clearKeyHandler();
    if (modalLayer) {
      modalLayer.replaceChildren();
    }
  }

  function registerEscapeHandler(onEscape) {
    clearKeyHandler();
    activeKeyHandler = (evt) => {
      if (evt.key === "Escape") {
        evt.preventDefault();
        evt.stopPropagation();
        onEscape();
      }
    };
    window.addEventListener("keydown", activeKeyHandler, true);
  }

  function showLoading(fileName, statusText = "Scanning PDF locally in RAM…", onCancel) {
    ensureShadowRoot();
    closeModal();

    const backdrop = el("div", "apf-backdrop");
    const card = el("div", "apf-card apf-card--compact");
    const wrap = el("div", "apf-loading-wrap");

    const spinner = el("div", "apf-spinner");
    const title = el("h2", "apf-title", statusText);
    const sub = el("p", "apf-subtitle", `${fileName} • 100% offline on 127.0.0.1:8765`);

    wrap.appendChild(spinner);
    wrap.appendChild(title);
    wrap.appendChild(sub);

    if (typeof onCancel === "function") {
      const cancelBtn = el("button", "apf-btn apf-btn--secondary", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () => {
        closeModal();
        onCancel();
      });
      wrap.appendChild(cancelBtn);
      registerEscapeHandler(() => {
        closeModal();
        onCancel();
      });
    }

    card.appendChild(wrap);
    backdrop.appendChild(card);
    modalLayer.replaceChildren(backdrop);
  }

  function showReviewModal(scanData) {
    ensureShadowRoot();
    closeModal();

    return new Promise((resolve) => {
      const findings = Array.isArray(scanData.findings) ? scanData.findings : [];
      const selectedIds = new Set(
        findings.filter((f) => f.default_selected).map((f) => f.finding_id)
      );

      const backdrop = el("div", "apf-backdrop");
      const card = el("div", "apf-card");

      // Header
      const header = el("div", "apf-header");
      const titleGroup = el("div", "apf-title-group");
      const iconBadge = el(
        "div",
        `apf-icon-badge ${scanData.summary?.critical > 0 ? "apf-icon-badge--danger" : "apf-icon-badge--warn"}`,
        "!"
      );
      const titleTextWrap = el("div");
      const title = el("h2", "apf-title", "Sensitive Data Detected in PDF");
      const subtitle = el(
        "p",
        "apf-subtitle",
        `${scanData.filename} (${scanData.page_count} ${scanData.page_count === 1 ? "page" : "pages"}) — Review items to permanently scrub before upload.`
      );
      titleTextWrap.appendChild(title);
      titleTextWrap.appendChild(subtitle);
      titleGroup.appendChild(iconBadge);
      titleGroup.appendChild(titleTextWrap);

      const localPill = el("span", "apf-local-pill");
      localPill.appendChild(el("span", "apf-local-dot"));
      localPill.appendChild(document.createTextNode("Offline 127.0.0.1"));

      header.appendChild(titleGroup);
      header.appendChild(localPill);
      card.appendChild(header);

      // Summary bar & quick selection
      const summaryBar = el("div", "apf-summary-bar");
      const counts = el("div", "apf-counts");
      counts.appendChild(
        el("span", "apf-pill apf-pill--critical", `${scanData.summary?.critical || 0} Critical`)
      );
      counts.appendChild(
        el("span", "apf-pill apf-pill--contextual", `${scanData.summary?.contextual || 0} Contextual`)
      );

      const quickActions = el("div", "apf-quick-actions");
      const btnAll = el("button", "apf-link-btn", "Select All");
      const btnCritical = el("button", "apf-link-btn", "Critical Only");
      const btnNone = el("button", "apf-link-btn", "None");
      btnAll.type = "button";
      btnCritical.type = "button";
      btnNone.type = "button";
      quickActions.append(btnAll, btnCritical, btnNone);

      summaryBar.append(counts, quickActions);
      card.appendChild(summaryBar);

      if (scanData.is_scanned_pdf) {
        card.appendChild(
          el(
            "div",
            "apf-banner",
            "Heads up: This PDF appears to contain scanned images with minimal selectable text. v1 inspects digital text only."
          )
        );
      }

      // Findings list
      const body = el("div", "apf-body");
      const checkboxMap = new Map();

      findings.forEach((item) => {
        const row = el(
          "label",
          `apf-finding ${selectedIds.has(item.finding_id) ? "apf-finding--selected" : ""}`
        );

        const cb = el("input", "apf-checkbox");
        cb.type = "checkbox";
        cb.checked = selectedIds.has(item.finding_id);
        checkboxMap.set(item.finding_id, { cb, row, tier: item.tier });

        const main = el("div", "apf-finding-main");
        const top = el("div", "apf-finding-top");
        top.appendChild(el("span", "apf-finding-label", item.label));

        const meta = el("div", "apf-finding-meta");
        meta.appendChild(
          el(
            "span",
            `apf-tier-tag ${item.tier === "critical" ? "apf-tier-tag--critical" : "apf-tier-tag--contextual"}`,
            item.tier
          )
        );
        meta.appendChild(el("span", "apf-page-tag", `Page ${item.page}`));
        top.appendChild(meta);

        const code = el("code", "apf-preview-code", item.masked_preview);
        const context = el("div", "apf-context", item.context_snippet);

        main.append(top, code, context);
        row.append(cb, main);
        body.appendChild(row);

        cb.addEventListener("change", () => {
          if (cb.checked) {
            selectedIds.add(item.finding_id);
            row.classList.add("apf-finding--selected");
          } else {
            selectedIds.delete(item.finding_id);
            row.classList.remove("apf-finding--selected");
          }
          syncPrimaryButton();
        });
      });

      card.appendChild(body);

      // Footer
      const footer = el("div", "apf-footer");
      const cancelBtn = el("button", "apf-btn apf-btn--secondary", "Cancel Upload");
      cancelBtn.type = "button";

      const footerRight = el("div", "apf-footer-right");
      const rawBtn = el("button", "apf-btn apf-btn--danger-ghost", "Upload Unredacted");
      rawBtn.type = "button";

      const redactBtn = el("button", "apf-btn apf-btn--primary");
      redactBtn.type = "button";

      function syncPrimaryButton() {
        const count = selectedIds.size;
        redactBtn.textContent =
          count > 0
            ? `Redact (${count}) & Upload`
            : "Select items to redact";
        redactBtn.disabled = count === 0;
      }
      syncPrimaryButton();

      function applyBulkFilter(predicate) {
        selectedIds.clear();
        checkboxMap.forEach(({ cb, row, tier }, id) => {
          const check = predicate(tier);
          cb.checked = check;
          row.classList.toggle("apf-finding--selected", check);
          if (check) selectedIds.add(id);
        });
        syncPrimaryButton();
      }

      btnAll.addEventListener("click", () => applyBulkFilter(() => true));
      btnCritical.addEventListener("click", () => applyBulkFilter((t) => t === "critical"));
      btnNone.addEventListener("click", () => applyBulkFilter(() => false));

      const finish = (result) => {
        closeModal();
        resolve(result);
      };

      cancelBtn.addEventListener("click", () => finish({ action: "cancel", findingIds: [] }));
      rawBtn.addEventListener("click", () => finish({ action: "upload_raw", findingIds: [] }));
      redactBtn.addEventListener("click", () => {
        if (selectedIds.size > 0) {
          finish({ action: "redact", findingIds: Array.from(selectedIds) });
        }
      });

      registerEscapeHandler(() => finish({ action: "cancel", findingIds: [] }));

      footerRight.append(rawBtn, redactBtn);
      footer.append(cancelBtn, footerRight);
      card.appendChild(footer);
      backdrop.appendChild(card);
      modalLayer.replaceChildren(backdrop);
    });
  }

  function showFailClosedModal({ fileName, errorType, message }) {
    ensureShadowRoot();
    closeModal();

    return new Promise((resolve) => {
      const backdrop = el("div", "apf-backdrop");
      const card = el("div", "apf-card apf-card--compact");

      const header = el("div", "apf-header");
      const titleGroup = el("div", "apf-title-group");
      const iconBadge = el("div", "apf-icon-badge apf-icon-badge--danger", "!");
      const titleWrap = el("div");

      const headingText =
        errorType === "AUTH"
          ? "Local Engine Authentication Failed"
          : errorType === "SCANNED_PDF"
          ? "Scanned / Image-Only PDF Detected"
          : errorType === "SIZE" || errorType === "INVALID_PDF"
          ? "PDF Inspection Blocked"
          : "Upload Paused — Local Engine Offline";

      titleWrap.appendChild(el("h2", "apf-title", headingText));
      titleWrap.appendChild(el("p", "apf-subtitle", fileName));
      titleGroup.append(iconBadge, titleWrap);
      header.appendChild(titleGroup);
      card.appendChild(header);

      const body = el("div", "apf-body");
      body.appendChild(
        el(
          "p",
          "apf-subtitle",
          message ||
            "The local AI Privacy Firewall engine on 127.0.0.1:8765 is unreachable. Uploads are paused by default (fail-closed) to prevent uninspected data leakage."
        )
      );

      if (errorType === "OFFLINE" || errorType === "TIMEOUT") {
        const hint = el("div");
        hint.appendChild(el("div", "apf-context", "Start the local Python engine in local-engine/:"));
        hint.appendChild(
          el("div", "apf-code-block", "uvicorn app.main:app --host 127.0.0.1 --port 8765")
        );
        body.appendChild(hint);
      } else if (errorType === "AUTH") {
        const authBanner = el(
          "div",
          "apf-banner",
          "Open the AI Privacy Firewall toolbar popup and verify your X-Local-Token matches LOCAL_AUTH_TOKEN in local-engine/.env."
        );
        authBanner.style.margin = "0";
        body.appendChild(authBanner);
      }

      card.appendChild(body);

      const footer = el("div", "apf-footer");
      const cancelBtn = el("button", "apf-btn apf-btn--secondary", "Cancel Upload");
      cancelBtn.type = "button";

      const right = el("div", "apf-footer-right");
      const overrideBtn = el(
        "button",
        "apf-btn apf-btn--danger-ghost",
        "Override & Upload Unscanned"
      );
      overrideBtn.type = "button";

      const showRetry = !["SCANNED_PDF", "SIZE", "INVALID_PDF"].includes(errorType);
      const retryBtn = el("button", "apf-btn apf-btn--primary", "Retry Scan");
      retryBtn.type = "button";

      const finish = (decision) => {
        closeModal();
        resolve(decision);
      };

      cancelBtn.addEventListener("click", () => finish("cancel"));
      overrideBtn.addEventListener("click", () => finish("override"));
      retryBtn.addEventListener("click", () => finish("retry"));
      registerEscapeHandler(() => finish("cancel"));

      if (showRetry) {
        right.append(overrideBtn, retryBtn);
      } else {
        right.append(overrideBtn);
      }
      footer.append(cancelBtn, right);
      card.appendChild(footer);
      backdrop.appendChild(card);
      modalLayer.replaceChildren(backdrop);
    });
  }

  function showToast(message, variant = "success") {
    ensureShadowRoot();
    const toast = el("div", `apf-toast apf-toast--${variant}`, message);
    toastLayer.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 4500);
  }

  globalThis.__APFShadowUI = {
    showLoading,
    showReviewModal,
    showFailClosedModal,
    showToast,
    closeModal,
  };
})();
