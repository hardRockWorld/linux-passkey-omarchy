(() => {
  if (!window.PublicKeyCredential || !navigator.credentials) return;

  const nativeCreate = navigator.credentials.create.bind(navigator.credentials);
  const nativeGet = navigator.credentials.get.bind(navigator.credentials);

  function callBridge(payload) {
    return new Promise((resolve) => {
      const requestId = Math.random().toString(36).slice(2);
      const handler = (event) => {
        if (event.source !== window || !event.data || event.data.source !== "linux-passkey-bridge") return;
        if (event.data.requestId !== requestId) return;
        window.removeEventListener("message", handler);
        resolve(event.data.response);
      };
      window.addEventListener("message", handler);
      window.postMessage({ source: "linux-passkey-page", requestId, payload }, window.location.origin);
    });
  }

  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;

  navigator.credentials.create = async (options) => {
    const pk = options && options.publicKey;
    const attachment = pk && pk.authenticatorSelection && pk.authenticatorSelection.authenticatorAttachment;
    if (!pk || attachment === "cross-platform") {
      return nativeCreate(options);
    }
    const resp = await callBridge({
      op: "webauthn_create",
      rpId: (pk.rp && pk.rp.id) || window.location.hostname,
      rpName: (pk.rp && pk.rp.name) || window.location.hostname,
      username: (pk.user && pk.user.name) || "user",
      displayName: (pk.user && pk.user.displayName) || ""
    });
    if (resp && resp.fallback) return nativeCreate(options);
    if (!resp || !resp.ok) throw new DOMException("Passkey creation cancelled", "NotAllowedError");
    return resp;
  };

  navigator.credentials.get = async (options) => {
    const pk = options && options.publicKey;
    if (!pk) return nativeGet(options);
    const resp = await callBridge({
      op: "webauthn_get",
      rpId: pk.rpId || window.location.hostname
    });
    if (resp && resp.fallback) return nativeGet(options);
    if (!resp || !resp.ok) throw new DOMException("Passkey sign-in cancelled", "NotAllowedError");
    return resp;
  };
})();
