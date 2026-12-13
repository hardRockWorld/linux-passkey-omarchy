const NATIVE_HOST = "org.linuxpasskey.host";
const extApi = globalThis.browser || globalThis.chrome;

extApi.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.source !== "linux-passkey-content") return false;

  if (globalThis.browser && globalThis.browser.runtime) {
    return globalThis.browser.runtime
      .sendNativeMessage(NATIVE_HOST, message.payload)
      .then((response) => response || { ok: false, fallback: true })
      .catch((err) => ({ ok: false, fallback: true, error: String(err && err.message ? err.message : err) }));
  }

  extApi.runtime.sendNativeMessage(NATIVE_HOST, message.payload, (response) => {
    if (extApi.runtime.lastError) {
      sendResponse({ ok: false, fallback: true, error: extApi.runtime.lastError.message });
      return;
    }
    sendResponse(response || { ok: false, fallback: true });
  });
  return true;
});
