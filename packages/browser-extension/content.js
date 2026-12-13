/*
 * content.js — isolated-world relay between the page shim (injected.js) and the
 * extension service worker.
 *
 * On Chromium and current Firefox the manifest already injects injected.js into
 * the MAIN world at document_start. This file also injects it dynamically as a
 * fallback for browsers that ignore the "world" content-script key or for
 * pages where the manifest script did not run. The DOM attribute set by
 * injected.js is shared across worlds, so double injection stays safe.
 */
(() => {
  "use strict";

  const extApi = globalThis.browser || globalThis.chrome;
  if (!extApi || !extApi.runtime || !extApi.runtime.id) return;

  const CHANNEL_PAGE = "linux-passkey-page";
  const CHANNEL_BRIDGE = "linux-passkey-bridge";

  function ensureInjected() {
    const root = document.documentElement;
    if (!root) return false;
    if (root.getAttribute("data-linux-passkey-injected") === "1") return true;
    if (root.getAttribute("data-linux-passkey-injecting") === "1") return false;
    root.setAttribute("data-linux-passkey-injecting", "1");

    const script = document.createElement("script");
    script.src = extApi.runtime.getURL("injected.js");
    script.async = false;
    script.onload = () => {
      script.remove();
      root.setAttribute("data-linux-passkey-injected", "1");
      root.removeAttribute("data-linux-passkey-injecting");
    };
    script.onerror = () => {
      script.remove();
      root.removeAttribute("data-linux-passkey-injecting");
    };
    (document.head || root).prepend(script);
    return true;
  }

  if (!ensureInjected()) {
    // document_start can precede documentElement; retry once the parser creates it.
    const observer = new MutationObserver(() => {
      if (document.documentElement) {
        observer.disconnect();
        ensureInjected();
      }
    });
    observer.observe(document, { childList: true, subtree: true });
  }

  function targetOrigin() {
    return window.location.origin === "null" ? "*" : window.location.origin;
  }

  function postBridgeResponse(requestId, response) {
    try {
      window.postMessage(
        {
          source: CHANNEL_BRIDGE,
          requestId,
          response: response || { ok: false, fallback: true },
        },
        targetOrigin()
      );
    } catch (error) {
      /* Frame may be detached. */
    }
  }

  function isExtensionContextError(error) {
    const message = String((error && error.message) || error || "");
    return /context invalidated|Extension context|receiving end does not exist/i.test(message);
  }

  function handlePageMessage(event) {
    if (event.source !== window || !event.data) return;
    if (event.data.source !== CHANNEL_PAGE) return;

    const requestId = event.data.requestId;
    const payload = event.data.payload;
    if (!requestId || !payload || typeof payload !== "object") return;

    const message = { source: "linux-passkey-content", payload };

    const fallback = (error) => {
      postBridgeResponse(requestId, {
        ok: false,
        fallback: true,
        error: isExtensionContextError(error) ? "extension_reloaded" : String((error && error.message) || error),
      });
    };

    try {
      if (globalThis.browser && globalThis.browser.runtime && globalThis.browser.runtime.sendMessage) {
        globalThis.browser.runtime.sendMessage(message).then(
          (response) => postBridgeResponse(requestId, response),
          (error) => fallback(error)
        );
        return;
      }

      extApi.runtime.sendMessage(message, (response) => {
        const lastError = extApi.runtime.lastError;
        if (lastError) {
          fallback(lastError);
          return;
        }
        postBridgeResponse(requestId, response);
      });
    } catch (error) {
      fallback(error);
    }
  }

  window.addEventListener("message", handlePageMessage, false);
})();
