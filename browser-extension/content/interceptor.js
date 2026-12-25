/**
 * Capture-phase PDF Upload Interceptor
 * - Intercepts <input type="file"> change events, drag-and-drop PDFs, and pasted PDF files
 * - Relays PDFs binary-safely to the service worker for offline scanning & redaction
 * - Re-injects sanitized PDFs cleanly via DataTransfer without triggering infinite loops
 * - Enforces Fail-Closed behavior with explicit user override if the local engine is unavailable
 */
(() => {
  "use strict";

  const ui = globalThis.__APFShadowUI;
  if (!ui) {
    return;
  }

  let firewallEnabled = true;
  let settingsInitialized = false;
  let isProcessingUpload = false;

  const bypassedInputs = new WeakSet();
  const bypassedEvents = new WeakSet();

  async function syncSettings() {
    try {
      const resp = await chrome.runtime.sendMessage({ type: "GET_SETTINGS" });
      if (resp && resp.ok && resp.settings) {
        firewallEnabled = Boolean(resp.settings.enabled);
      }
    } catch {
      // Fail-closed: keep firewallEnabled at its safe default (true)
    } finally {
      settingsInitialized = true;
    }
  }

  syncSettings();

  if (chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName === "local" && changes.enabled) {
        firewallEnabled = Boolean(changes.enabled.newValue);
        settingsInitialized = true;
      }
    });
  }

  function isPdfFile(file) {
    if (!file) return false;
    const type = (file.type || "").toLowerCase();
    const name = (file.name || "").toLowerCase();
    return type === "application/pdf" || name.endsWith(".pdf");
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    const chunkSize = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize)));
    }
    return btoa(parts.join(""));
  }

  function base64ToUint8Array(base64) {
    const binary = atob(base64);
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  async function sendToBackground(message) {
    try {
      return await chrome.runtime.sendMessage(message);
    } catch (err) {
      return {
        ok: false,
        errorType: "OFFLINE",
        message:
          err instanceof Error && err.message.includes("Extension context invalidated")
            ? "Extension was reloaded. Please refresh this page and retry."
            : "Failed to communicate with AI Privacy Firewall background worker.",
      };
    }
  }

  /**
   * Process a single PDF file through: Scan -> Consent Modal -> Permanent Redaction.
   * Returns a sanitized (or user-overridden) File, or null if the user cancelled.
   */
  async function processSinglePdf(file) {
    let base64Data;
    try {
      const buffer = await file.arrayBuffer();
      base64Data = arrayBufferToBase64(buffer);
    } catch {
      const decision = await ui.showFailClosedModal({
        fileName: file.name,
        errorType: "INVALID_PDF",
        message: "Browser could not read the selected PDF file bytes.",
      });
      return decision === "override" ? file : null;
    }

    // 1. Scan loop (supports Retry on Fail-Closed modal)
    let scanResponse = null;
    while (true) {
      let userCancelledDuringLoad = false;
      ui.showLoading(file.name, "Scanning PDF locally in RAM…", () => {
        userCancelledDuringLoad = true;
      });

      scanResponse = await sendToBackground({
        type: "SCAN_PDF",
        payload: { fileName: file.name, base64Data },
      });

      if (userCancelledDuringLoad) {
        return null;
      }

      if (scanResponse && scanResponse.ok) {
        ui.closeModal();
        break;
      }

      const failDecision = await ui.showFailClosedModal({
        fileName: file.name,
        errorType: (scanResponse && scanResponse.errorType) || "OFFLINE",
        message: scanResponse && scanResponse.message,
      });

      if (failDecision === "cancel") {
        return null;
      }
      if (failDecision === "override") {
        ui.showToast(`Unscanned override: ${file.name}`, "warning");
        return file;
      }
      // "retry" loops again
    }

    const scanData = scanResponse.data;
    const findings = Array.isArray(scanData.findings) ? scanData.findings : [];

    // 2. Scanned / Image-only PDF guard (v1 scans digital text only)
    if (findings.length === 0 && scanData.is_scanned_pdf) {
      const scannedDecision = await ui.showFailClosedModal({
        fileName: file.name,
        errorType: "SCANNED_PDF",
        message:
          "No selectable text was found in this PDF. It appears to be scanned or image-based, which cannot be text-inspected in v1.",
      });
      if (scannedDecision === "override") {
        ui.showToast(`Uploaded unscanned image PDF: ${file.name}`, "warning");
        return file;
      }
      return null;
    }

    // 3. Clean digital PDF
    if (findings.length === 0) {
      ui.showToast(`Clean PDF: No sensitive data detected in ${file.name}`, "info");
      return file;
    }

    // 4. Consent & Review Modal inside Closed Shadow DOM
    const reviewDecision = await ui.showReviewModal(scanData);
    if (reviewDecision.action === "cancel") {
      return null;
    }
    if (reviewDecision.action === "upload_raw") {
      ui.showToast(`Uploaded without redaction: ${file.name}`, "warning");
      return file;
    }

    // 5. Permanent PyMuPDF Redaction loop
    while (true) {
      let userCancelledDuringRedact = false;
      ui.showLoading(file.name, "Permanently scrubbing approved secrets…", () => {
        userCancelledDuringRedact = true;
      });

      const redactResponse = await sendToBackground({
        type: "REDACT_PDF",
        payload: {
          fileName: file.name,
          base64Data,
          findingIds: reviewDecision.findingIds,
        },
      });

      if (userCancelledDuringRedact) {
        return null;
      }

      if (redactResponse && redactResponse.ok && redactResponse.base64Data) {
        ui.closeModal();
        const sanitizedBytes = base64ToUint8Array(redactResponse.base64Data);
        const sanitizedFile = new File([sanitizedBytes], file.name, {
          type: "application/pdf",
          lastModified: Date.now(),
        });
        const count = redactResponse.redactedCount || reviewDecision.findingIds.length;
        ui.showToast(
          `Protected: ${count} ${count === 1 ? "secret" : "secrets"} permanently redacted from ${file.name}`,
          "success"
        );
        return sanitizedFile;
      }

      const failDecision = await ui.showFailClosedModal({
        fileName: file.name,
        errorType: (redactResponse && redactResponse.errorType) || "OFFLINE",
        message: redactResponse && redactResponse.message,
      });

      if (failDecision === "cancel") {
        return null;
      }
      if (failDecision === "override") {
        ui.showToast(`Unredacted override: ${file.name}`, "warning");
        return file;
      }
    }
  }

  /**
   * Process a FileList preserving any non-PDF files alongside sanitized PDFs.
   * Returns null if the user cancelled any PDF in the batch.
   */
  async function processFileBatch(files) {
    const output = [];
    for (const file of files) {
      if (isPdfFile(file)) {
        const processed = await processSinglePdf(file);
        if (!processed) {
          return null;
        }
        output.push(processed);
      } else {
        output.push(file);
      }
    }
    return output;
  }

  function buildDataTransfer(files) {
    const dt = new DataTransfer();
    for (const file of files) {
      dt.items.add(file);
    }
    return dt;
  }

  async function handleFileInputChange(event) {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || input.type !== "file") {
      return;
    }

    if (bypassedInputs.has(input)) {
      bypassedInputs.delete(input);
      return;
    }

    if (!settingsInitialized) {
      await syncSettings();
    }
    if (!firewallEnabled) {
      return;
    }

    const originalFiles = input.files ? Array.from(input.files) : [];
    if (!originalFiles.some(isPdfFile)) {
      return;
    }

    event.preventDefault();
    event.stopImmediatePropagation();

    if (isProcessingUpload) {
      return;
    }
    isProcessingUpload = true;

    // Clear input immediately so site scripts cannot read uninspected files
    try {
      input.value = "";
    } catch {
      // Ignore read-only edge cases
    }

    try {
      const processedFiles = await processFileBatch(originalFiles);
      if (!processedFiles) {
        return;
      }

      const dt = buildDataTransfer(processedFiles);
      input.files = dt.files;
      bypassedInputs.add(input);
      input.dispatchEvent(new Event("change", { bubbles: true }));
    } finally {
      isProcessingUpload = false;
    }
  }

  async function handleDropEvent(event) {
    if (bypassedEvents.has(event)) {
      return;
    }

    const dt = event.dataTransfer;
    const originalFiles = dt && dt.files ? Array.from(dt.files) : [];
    if (!originalFiles.some(isPdfFile)) {
      return;
    }

    if (!settingsInitialized) {
      await syncSettings();
    }
    if (!firewallEnabled) {
      return;
    }

    event.preventDefault();
    event.stopImmediatePropagation();

    if (isProcessingUpload) {
      return;
    }
    isProcessingUpload = true;

    const dropTarget =
      event.target instanceof Element
        ? event.target
        : event.target && event.target.parentElement
        ? event.target.parentElement
        : document.body;

    const { clientX, clientY } = event;

    try {
      const processedFiles = await processFileBatch(originalFiles);
      if (!processedFiles || !dropTarget) {
        return;
      }

      const newDt = buildDataTransfer(processedFiles);
      const syntheticDrop = new DragEvent("drop", {
        bubbles: true,
        cancelable: true,
        dataTransfer: newDt,
        clientX,
        clientY,
      });
      bypassedEvents.add(syntheticDrop);
      dropTarget.dispatchEvent(syntheticDrop);
    } finally {
      isProcessingUpload = false;
    }
  }

  async function handlePasteEvent(event) {
    if (bypassedEvents.has(event)) {
      return;
    }

    const cd = event.clipboardData;
    const originalFiles = cd && cd.files ? Array.from(cd.files) : [];
    if (!originalFiles.some(isPdfFile)) {
      return;
    }

    if (!settingsInitialized) {
      await syncSettings();
    }
    if (!firewallEnabled) {
      return;
    }

    event.preventDefault();
    event.stopImmediatePropagation();

    if (isProcessingUpload) {
      return;
    }
    isProcessingUpload = true;

    const pasteTarget =
      event.target instanceof Element
        ? event.target
        : document.activeElement || document.body;

    try {
      const processedFiles = await processFileBatch(originalFiles);
      if (!processedFiles || !pasteTarget) {
        return;
      }

      const newDt = buildDataTransfer(processedFiles);
      const syntheticPaste = new ClipboardEvent("paste", {
        bubbles: true,
        cancelable: true,
        clipboardData: newDt,
      });
      bypassedEvents.add(syntheticPaste);
      pasteTarget.dispatchEvent(syntheticPaste);
    } finally {
      isProcessingUpload = false;
    }
  }

  // Register in capture phase at document_start so firewall runs before site handlers
  window.addEventListener("change", handleFileInputChange, true);
  window.addEventListener("drop", handleDropEvent, true);
  window.addEventListener("paste", handlePasteEvent, true);
})();
