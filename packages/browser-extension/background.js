/*
 * background.js — forwards page WebAuthn bridge messages to the native
 * messaging host, which talks to passkeyd over a Unix socket.
 */
const NATIVE_HOST = "org.linuxpasskey.host";
const extApi = globalThis.browser || globalThis.chrome;

// Gives the daemon enough time to run an approval prompt, while still returning
// control to the page if the host or daemon is wedged.
const NATIVE_TIMEOUT_MS = 120000;

function normalizeResponse(response) {
  if (response && typeof response === "object") return response;
  return { ok: false, fallback: true, error: "native_host_invalid_response" };
}

function nativeError(error) {
  return {
    ok: false,
    fallback: true,
    error: String((error && error.message) || error || "native_host_unavailable"),
  };
}

if (globalThis.browser && globalThis.browser.runtime) {
  globalThis.browser.runtime.onMessage.addListener((message) => {
    if (!message || message.source !== "linux-passkey-content") return undefined;
    return globalThis.browser.runtime
      .sendNativeMessage(NATIVE_HOST, message.payload)
      .then(normalizeResponse)
      .catch(nativeError);
  });
} else {
  extApi.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || message.source !== "linux-passkey-content") return false;

    let settled = false;
    const finish = (response) => {
      if (settled) return;
      settled = true;
      sendResponse(normalizeResponse(response));
    };

    const timer = setTimeout(() => {
      finish({ ok: false, fallback: true, error: "native_host_timeout" });
    }, NATIVE_TIMEOUT_MS);

    try {
      extApi.runtime.sendNativeMessage(NATIVE_HOST, message.payload, (response) => {
        clearTimeout(timer);
        const lastError = extApi.runtime.lastError;
        if (lastError) {
          finish(nativeError(lastError));
          return;
        }
        finish(response);
      });
    } catch (error) {
      clearTimeout(timer);
      finish(nativeError(error));
    }

    return true;
  });
}
