(() => {
  const extApi = globalThis.browser || globalThis.chrome;
  const script = document.createElement("script");
  script.src = extApi.runtime.getURL("injected.js");
  script.onload = () => script.remove();
  (document.head || document.documentElement).prepend(script);

  function postBridgeResponse(requestId, response) {
    window.postMessage(
      {
        source: "linux-passkey-bridge",
        requestId,
        response: response || { ok: false, fallback: true }
      },
      window.location.origin
    );
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.source !== "linux-passkey-page") {
      return;
    }
    const req = { source: "linux-passkey-content", payload: event.data.payload };
    if (globalThis.browser && globalThis.browser.runtime) {
      globalThis.browser.runtime
        .sendMessage(req)
        .then((response) => postBridgeResponse(event.data.requestId, response))
        .catch(() => postBridgeResponse(event.data.requestId, { ok: false, fallback: true }));
      return;
    }
    extApi.runtime.sendMessage(req, (response) => {
      postBridgeResponse(event.data.requestId, response);
    });
  });
})();
