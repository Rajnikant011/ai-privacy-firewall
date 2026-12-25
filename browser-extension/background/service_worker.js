/**
 * Background Service Worker (MV3)
 * - Strictly communicates only with http://127.0.0.1:8765
 * - Manages X-Local-Token & protection toggle in chrome.storage.local
 * - Performs binary-safe base64 <-> Uint8Array relay for PDF scanning & redaction
 */

const ENGINE_BASE_URL = "http://127.0.0.1:8765";
const DEFAULT_SETTINGS = {
  enabled: true,
  localToken: "apf-local-dev-token-change-me",
};

const HEALTH_TIMEOUT_MS = 2500;
const PROCESS_TIMEOUT_MS = 30000;

chrome.runtime.onInstalled.addListener(async () => {
  const existing = await chrome.storage.local.get(["enabled", "localToken"]);
  const updates = {};
  if (typeof existing.enabled !== "boolean") {
    updates.enabled = DEFAULT_SETTINGS.enabled;
  }
  if (typeof existing.localToken !== "string" || !existing.localToken.trim()) {
    updates.localToken = DEFAULT_SETTINGS.localToken;
  }
  if (Object.keys(updates).length > 0) {
    await chrome.storage.local.set(updates);
  }
});

async function getSettings() {
  const stored = await chrome.storage.local.get(["enabled", "localToken"]);
  return {
    enabled: typeof stored.enabled === "boolean" ? stored.enabled : DEFAULT_SETTINGS.enabled,
    localToken:
      typeof stored.localToken === "string" && stored.localToken.trim()
        ? stored.localToken.trim()
        : DEFAULT_SETTINGS.localToken,
  };
}

/**
 * Chunked ArrayBuffer -> Base64 conversion to prevent call-stack overflow on large PDFs.
 */
function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  const parts = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    parts.push(String.fromCharCode.apply(null, slice));
  }
  return btoa(parts.join(""));
}

/**
 * Base64 -> Uint8Array conversion preserving exact binary PDF bytes.
 */
function base64ToUint8Array(base64) {
  const binary = atob(base64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function checkEngineStatus() {
  const settings = await getSettings();
  try {
    const res = await fetchWithTimeout(
      `${ENGINE_BASE_URL}/health`,
      {
        method: "GET",
        headers: { "X-Local-Token": settings.localToken },
        cache: "no-store",
      },
      HEALTH_TIMEOUT_MS
    );

    if (!res.ok) {
      return {
        online: false,
        authValid: false,
        enabled: settings.enabled,
        error: `Engine returned HTTP ${res.status}`,
      };
    }

    const body = await res.json();
    return {
      online: true,
      authValid: Boolean(body.auth_valid),
      enabled: settings.enabled,
      version: body.version || "1.0.0",
      error: body.auth_valid ? null : "X-Local-Token mismatch with local engine",
    };
  } catch (err) {
    const isAbort = err && err.name === "AbortError";
    return {
      online: false,
      authValid: false,
      enabled: settings.enabled,
      error: isAbort
        ? "Local engine timed out on 127.0.0.1:8765"
        : "Local engine offline or unreachable on 127.0.0.1:8765",
    };
  }
}

async function classifyHttpError(res) {
  let detail = `Engine returned HTTP ${res.status}`;
  try {
    const data = await res.json();
    if (data && typeof data.detail === "string") {
      detail = data.detail;
    }
  } catch {
    // Ignore non-JSON error body
  }

  if (res.status === 401 || res.status === 403) {
    return { ok: false, errorType: "AUTH", message: detail };
  }
  if (res.status === 413) {
    return { ok: false, errorType: "SIZE", message: detail };
  }
  if (res.status === 422) {
    return { ok: false, errorType: "INVALID_PDF", message: detail };
  }
  return { ok: false, errorType: "SERVER", message: detail };
}

async function handleScanPdf({ fileName, base64Data }) {
  const settings = await getSettings();
  const pdfBytes = base64ToUint8Array(base64Data);
  const form = new FormData();
  form.append("file", new Blob([pdfBytes], { type: "application/pdf" }), fileName || "document.pdf");

  try {
    const res = await fetchWithTimeout(
      `${ENGINE_BASE_URL}/scan-pdf`,
      {
        method: "POST",
        headers: { "X-Local-Token": settings.localToken },
        body: form,
        cache: "no-store",
      },
      PROCESS_TIMEOUT_MS
    );

    if (!res.ok) {
      return await classifyHttpError(res);
    }

    const data = await res.json();
    return { ok: true, data };
  } catch (err) {
    const isAbort = err && err.name === "AbortError";
    return {
      ok: false,
      errorType: isAbort ? "TIMEOUT" : "OFFLINE",
      message: isAbort
        ? "Local PDF scan timed out. Please retry."
        : "Cannot reach local privacy engine at http://127.0.0.1:8765.",
    };
  }
}

async function handleRedactPdf({ fileName, base64Data, findingIds }) {
  const settings = await getSettings();
  const pdfBytes = base64ToUint8Array(base64Data);
  const form = new FormData();
  form.append("file", new Blob([pdfBytes], { type: "application/pdf" }), fileName || "document.pdf");
  form.append("finding_ids", JSON.stringify(Array.isArray(findingIds) ? findingIds : []));

  try {
    const res = await fetchWithTimeout(
      `${ENGINE_BASE_URL}/redact-pdf`,
      {
        method: "POST",
        headers: { "X-Local-Token": settings.localToken },
        body: form,
        cache: "no-store",
      },
      PROCESS_TIMEOUT_MS
    );

    if (!res.ok) {
      return await classifyHttpError(res);
    }

    const redactedBuffer = await res.arrayBuffer();
    const redactedCount = Number(res.headers.get("X-Redacted-Count") || "0");
    const metadataWiped = res.headers.get("X-Metadata-Wiped") === "true";

    return {
      ok: true,
      base64Data: arrayBufferToBase64(redactedBuffer),
      redactedCount,
      metadataWiped,
    };
  } catch (err) {
    const isAbort = err && err.name === "AbortError";
    return {
      ok: false,
      errorType: isAbort ? "TIMEOUT" : "OFFLINE",
      message: isAbort
        ? "Local PDF redaction timed out. Please retry."
        : "Cannot reach local privacy engine at http://127.0.0.1:8765.",
    };
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }

  (async () => {
    switch (message.type) {
      case "GET_SETTINGS": {
        const settings = await getSettings();
        sendResponse({ ok: true, settings });
        break;
      }
      case "SAVE_SETTINGS": {
        const current = await getSettings();
        const next = {
          enabled: typeof message.enabled === "boolean" ? message.enabled : current.enabled,
          localToken:
            typeof message.localToken === "string" && message.localToken.trim()
              ? message.localToken.trim()
              : current.localToken,
        };
        await chrome.storage.local.set(next);
        sendResponse({ ok: true, settings: next });
        break;
      }
      case "GET_STATUS": {
        const status = await checkEngineStatus();
        sendResponse({ ok: true, status });
        break;
      }
      case "SCAN_PDF": {
        const result = await handleScanPdf(message.payload || {});
        sendResponse(result);
        break;
      }
      case "REDACT_PDF": {
        const result = await handleRedactPdf(message.payload || {});
        sendResponse(result);
        break;
      }
      default:
        sendResponse({ ok: false, errorType: "UNKNOWN", message: "Unsupported message type." });
    }
  })().catch((err) => {
    sendResponse({
      ok: false,
      errorType: "INTERNAL",
      message: err instanceof Error ? err.message : "Unexpected service worker error.",
    });
  });

  return true; // Keep message channel open for async response
});
