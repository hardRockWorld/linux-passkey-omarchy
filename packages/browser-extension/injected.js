/*
 * injected.js — page-world WebAuthn platform-authenticator shim for Linux Passkey.
 *
 * Runs in the page's MAIN world so websites see a Touch ID / Windows Hello-style
 * user-verifying platform authenticator backed by passkeyd + polkit/fingerprint:
 *   - PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable() -> true
 *   - PublicKeyCredential.getClientCapabilities() reports userVerifyingPlatformAuthenticator: true
 *   - navigator.credentials.create/get route platform & default passkey calls to passkeyd
 *   - cross-platform requests, conditional mediation, and unknown-credential lookups
 *     fall back cleanly to the browser's native WebAuthn (which reaches passkeyd's
 *     virtual HID device or physical hardware keys).
 */
(() => {
  "use strict";

  if (window.__linuxPasskeyShimInstalled) return;
  window.__linuxPasskeyShimInstalled = true;
  try {
    document.documentElement.setAttribute("data-linux-passkey-injected", "1");
  } catch (error) {
    /* documentElement can be missing at document_start on exotic documents. */
  }

  const PublicKeyCredentialCtor = window.PublicKeyCredential;
  const credentialsApi = navigator.credentials;
  if (!PublicKeyCredentialCtor || !credentialsApi) return;

  const nativeCreate = credentialsApi.create.bind(credentialsApi);
  const nativeGet = credentialsApi.get.bind(credentialsApi);
  const nativeGetClientCapabilities =
    typeof PublicKeyCredentialCtor.getClientCapabilities === "function"
      ? PublicKeyCredentialCtor.getClientCapabilities.bind(PublicKeyCredentialCtor)
      : null;

  const CHANNEL_PAGE = "linux-passkey-page";
  const CHANNEL_BRIDGE = "linux-passkey-bridge";
  const DEFAULT_TIMEOUT_MS = 90000;
  const PING_TIMEOUT_MS = 4000;

  let requestCounter = 0;

  // ---------------------------------------------------------------------
  // base64url <-> ArrayBuffer helpers
  // ---------------------------------------------------------------------

  function b64uToBuffer(value) {
    if (value === null || value === undefined || value === "") return new ArrayBuffer(0);
    let text = String(value).replace(/-/g, "+").replace(/_/g, "/");
    const remainder = text.length % 4;
    if (remainder) text += "=".repeat(4 - remainder);
    let binary;
    try {
      binary = atob(text);
    } catch (error) {
      throw new TypeError("Invalid base64url data from passkeyd");
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  function bufferToB64u(value) {
    if (value === null || value === undefined) return "";
    let bytes;
    if (value instanceof ArrayBuffer) {
      bytes = new Uint8Array(value);
    } else if (ArrayBuffer.isView(value)) {
      bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    } else {
      return "";
    }
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function toSerializable(value) {
    if (value === null || value === undefined) return value;
    if (value instanceof ArrayBuffer) return bufferToB64u(value);
    if (ArrayBuffer.isView(value)) {
      return bufferToB64u(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
    }
    if (Array.isArray(value)) return value.map(toSerializable);
    if (typeof value === "object") {
      const out = {};
      for (const key of Object.keys(value)) {
        try {
          out[key] = toSerializable(value[key]);
        } catch (error) {
          /* Skip circular or exotic values rather than failing the request. */
        }
      }
      return out;
    }
    return value;
  }

  // ---------------------------------------------------------------------
  // Page <-> content-script bridge
  // ---------------------------------------------------------------------

  const targetOrigin = window.location.origin === "null" ? "*" : window.location.origin;

  function callBridge(payload, signal, timeoutMs) {
    return new Promise((resolve, reject) => {
      const requestId =
        "lp-" + Date.now().toString(36) + "-" + (requestCounter += 1).toString(36) + "-" +
        Math.random().toString(36).slice(2, 8);

      let settled = false;
      let timer = null;

      const cleanup = () => {
        window.removeEventListener("message", onMessage);
        if (timer !== null) clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
      };

      const finish = (fn, argument) => {
        if (settled) return;
        settled = true;
        cleanup();
        fn(argument);
      };

      const onMessage = (event) => {
        if (event.source !== window || !event.data) return;
        if (event.data.source !== CHANNEL_BRIDGE) return;
        if (event.data.requestId !== requestId) return;
        finish(resolve, event.data.response || { ok: false, fallback: true });
      };

      const onAbort = () => {
        finish(reject, new DOMException("The operation was aborted.", "AbortError"));
        try {
          window.postMessage(
            {
              source: CHANNEL_PAGE,
              requestId,
              payload: { op: "webauthn_cancel", requestId },
            },
            targetOrigin
          );
        } catch (error) {
          /* The page may be navigating away. */
        }
      };

      if (signal && signal.aborted) {
        reject(new DOMException("The operation was aborted.", "AbortError"));
        return;
      }

      timer = setTimeout(
        () => {
          try {
            window.postMessage(
              {
                source: CHANNEL_PAGE,
                requestId,
                payload: { op: "webauthn_cancel", requestId },
              },
              targetOrigin
            );
          } catch (error) {
            /* Frame may be gone. */
          }
          finish(resolve, { ok: false, timeout: true, fallback: false });
        },
        Math.max(1000, timeoutMs || DEFAULT_TIMEOUT_MS)
      );

      window.addEventListener("message", onMessage);
      if (signal) signal.addEventListener("abort", onAbort);

      const outbound = Object.assign({}, payload, { requestId });
      try {
        window.postMessage({ source: CHANNEL_PAGE, requestId, payload: outbound }, targetOrigin);
      } catch (error) {
        finish(resolve, { ok: false, fallback: true, error: "bridge_unavailable" });
      }
    });
  }

  // ---------------------------------------------------------------------
  // WebAuthn-shaped response objects
  // ---------------------------------------------------------------------

  function buildAttestationResponse(data) {
    const response = Object.create(
      window.AuthenticatorAttestationResponse
        ? window.AuthenticatorAttestationResponse.prototype
        : Object.prototype
    );

    const clientDataJSON = b64uToBuffer(data.clientDataJSON);
    const attestationObject = b64uToBuffer(data.attestationObject);
    const authenticatorData = data.authenticatorData ? b64uToBuffer(data.authenticatorData) : new ArrayBuffer(0);
    const spki = data.publicKeySpki || data.publicKey;
    const publicKey = spki ? b64uToBuffer(spki) : null;
    const transports = Array.isArray(data.transports) && data.transports.length ? data.transports.slice() : ["internal"];
    const publicKeyAlgorithm =
      typeof data.publicKeyAlgorithm === "number" ? data.publicKeyAlgorithm : -7;

    Object.defineProperties(response, {
      clientDataJSON: { value: clientDataJSON, enumerable: true, configurable: true },
      attestationObject: { value: attestationObject, enumerable: true, configurable: true },
    });

    response.getTransports = () => transports.slice();
    response.getAuthenticatorData = () => authenticatorData;
    response.getPublicKey = () => publicKey;
    response.getPublicKeyAlgorithm = () => publicKeyAlgorithm;
    response.toJSON = () => ({
      clientDataJSON: bufferToB64u(clientDataJSON),
      attestationObject: bufferToB64u(attestationObject),
      transports: transports.slice(),
      authenticatorData: bufferToB64u(authenticatorData),
      publicKey: publicKey ? bufferToB64u(publicKey) : null,
      publicKeyAlgorithm,
    });

    return response;
  }

  function buildAssertionResponse(data) {
    const response = Object.create(
      window.AuthenticatorAssertionResponse
        ? window.AuthenticatorAssertionResponse.prototype
        : Object.prototype
    );

    const clientDataJSON = b64uToBuffer(data.clientDataJSON);
    const authenticatorData = b64uToBuffer(data.authenticatorData);
    const signature = b64uToBuffer(data.signature);
    const userHandle = data.userHandle ? b64uToBuffer(data.userHandle) : null;

    Object.defineProperties(response, {
      clientDataJSON: { value: clientDataJSON, enumerable: true, configurable: true },
      authenticatorData: { value: authenticatorData, enumerable: true, configurable: true },
      signature: { value: signature, enumerable: true, configurable: true },
      userHandle: { value: userHandle, enumerable: true, configurable: true },
    });

    response.toJSON = () => ({
      clientDataJSON: bufferToB64u(clientDataJSON),
      authenticatorData: bufferToB64u(authenticatorData),
      signature: bufferToB64u(signature),
      userHandle: userHandle ? bufferToB64u(userHandle) : null,
    });

    return response;
  }

  function buildCredential(data, response) {
    const rawId = b64uToBuffer(data.rawId || data.credentialId);
    const credential = Object.create(PublicKeyCredentialCtor.prototype);
    const extensionResults = data.clientExtensionResults || {};

    Object.defineProperties(credential, {
      id: { value: bufferToB64u(rawId), enumerable: true, configurable: true },
      rawId: { value: rawId, enumerable: true, configurable: true },
      type: { value: "public-key", enumerable: true, configurable: true },
      authenticatorAttachment: { value: "platform", enumerable: true, configurable: true },
      response: { value: response, enumerable: true, configurable: true },
    });

    credential.getClientExtensionResults = () => extensionResults;
    credential.toJSON = () => ({
      id: credential.id,
      rawId: bufferToB64u(rawId),
      type: "public-key",
      authenticatorAttachment: "platform",
      response: response.toJSON(),
      clientExtensionResults: extensionResults,
    });

    return credential;
  }

  function toDomException(response, fallbackMessage) {
    const name = (response && response.error) || "NotAllowedError";
    const message = (response && response.message) || fallbackMessage;
    try {
      return new DOMException(message, name);
    } catch (error) {
      return new DOMException(fallbackMessage, "NotAllowedError");
    }
  }

  // ---------------------------------------------------------------------
  // Request option extraction
  // ---------------------------------------------------------------------

  function extractExtensions(options) {
    const extensions = options && options.extensions;
    if (!extensions || typeof extensions !== "object") return {};
    return toSerializable(extensions);
  }

  function extractCreateRequest(publicKeyOptions) {
    const selection = publicKeyOptions.authenticatorSelection || {};
    const rp = publicKeyOptions.rp || {};
    const user = publicKeyOptions.user || {};

    const algorithms = [];
    for (const parameter of publicKeyOptions.pubKeyCredParams || []) {
      if (parameter && (parameter.alg === -7 || parameter.alg === -8)) algorithms.push(parameter.alg);
    }

    const residentKey = selection.residentKey;
    const discoverable =
      residentKey === "required" ||
      residentKey === "preferred" ||
      selection.requireResidentKey === true ||
      residentKey === undefined;

    const excludeCredentialIds = [];
    for (const descriptor of publicKeyOptions.excludeCredentials || []) {
      if (descriptor && descriptor.id) excludeCredentialIds.push(bufferToB64u(descriptor.id));
    }

    return {
      op: "webauthn_create",
      origin: window.location.origin,
      rpId: rp.id || window.location.hostname,
      rpName: rp.name || rp.id || window.location.hostname,
      challenge: bufferToB64u(publicKeyOptions.challenge),
      userId: user.id ? bufferToB64u(user.id) : "",
      username: user.name || "user",
      displayName: user.displayName || user.name || "user",
      algs: algorithms.length ? algorithms : [-7, -8],
      discoverable,
      residentKey: residentKey || (discoverable ? "preferred" : "discouraged"),
      userVerification: selection.userVerification || publicKeyOptions.userVerification || "preferred",
      attestation: publicKeyOptions.attestation || "none",
      timeout: publicKeyOptions.timeout || 60000,
      extensions: extractExtensions(publicKeyOptions),
      excludeCredentialIds,
    };
  }

  function extractGetRequest(publicKeyOptions) {
    const allowCredentialIds = [];
    for (const descriptor of publicKeyOptions.allowCredentials || []) {
      if (descriptor && descriptor.id) allowCredentialIds.push(bufferToB64u(descriptor.id));
    }

    return {
      op: "webauthn_get",
      origin: window.location.origin,
      rpId: publicKeyOptions.rpId || window.location.hostname,
      challenge: bufferToB64u(publicKeyOptions.challenge),
      allowCredentialIds,
      userVerification: publicKeyOptions.userVerification || "preferred",
      timeout: publicKeyOptions.timeout || 60000,
      extensions: extractExtensions(publicKeyOptions),
    };
  }

  // ---------------------------------------------------------------------
  // Interception
  // ---------------------------------------------------------------------

  async function interceptedCreate(options) {
    const publicKeyOptions = options && options.publicKey;
    if (!publicKeyOptions) return nativeCreate(options);

    const selection = publicKeyOptions.authenticatorSelection || {};
    if (selection.authenticatorAttachment === "cross-platform") return nativeCreate(options);
    if (options.mediation === "conditional") return nativeCreate(options);

    let request;
    try {
      request = extractCreateRequest(publicKeyOptions);
    } catch (error) {
      return nativeCreate(options);
    }

    const response = await callBridge(request, options.signal, request.timeout + 15000);

    if (!response || response.fallback) return nativeCreate(options);
    if (response.timeout) throw new DOMException("The operation timed out.", "NotAllowedError");
    if (!response.ok) throw toDomException(response, "Passkey creation was cancelled.");

    return buildCredential(response, buildAttestationResponse(response));
  }

  async function interceptedGet(options) {
    const publicKeyOptions = options && options.publicKey;
    if (!publicKeyOptions) return nativeGet(options);

    if (options.mediation === "conditional") return nativeGet(options);

    let request;
    try {
      request = extractGetRequest(publicKeyOptions);
    } catch (error) {
      return nativeGet(options);
    }

    const response = await callBridge(request, options.signal, request.timeout + 15000);

    if (!response || response.fallback) return nativeGet(options);
    if (response.timeout) throw new DOMException("The operation timed out.", "NotAllowedError");
    if (!response.ok) throw toDomException(response, "Passkey sign-in was cancelled.");

    return buildCredential(response, buildAssertionResponse(response));
  }

  try {
    credentialsApi.create = function create(options) {
      return interceptedCreate(options);
    };
    credentialsApi.get = function get(options) {
      return interceptedGet(options);
    };
  } catch (error) {
    /* Some pages freeze navigator.credentials; fall back to the browser. */
    return;
  }

  // ---------------------------------------------------------------------
  // Capability probes
  // ---------------------------------------------------------------------

  let availabilityPromise = null;

  function probeAvailability() {
    if (availabilityPromise) return availabilityPromise;
    availabilityPromise = callBridge(
      { op: "ping", origin: window.location.origin },
      null,
      PING_TIMEOUT_MS
    )
      .then((response) => !!(response && response.ok))
      .catch(() => false);
    availabilityPromise.then((available) => {
      if (!available) availabilityPromise = null;
    });
    return availabilityPromise;
  }

  function replaceStatic(name, implementation) {
    try {
      Object.defineProperty(PublicKeyCredentialCtor, name, {
        value: implementation,
        configurable: true,
        writable: true,
      });
    } catch (error) {
      try {
        PublicKeyCredentialCtor[name] = implementation;
      } catch (innerError) {
        /* Read-only in this browser; leave the native implementation alone. */
      }
    }
  }

  replaceStatic("isUserVerifyingPlatformAuthenticatorAvailable", function isUVPAA() {
    return probeAvailability();
  });

  if (nativeGetClientCapabilities) {
    replaceStatic("getClientCapabilities", async function getClientCapabilities() {
      const [caps, available] = await Promise.all([
        nativeGetClientCapabilities().catch(() => ({})),
        probeAvailability(),
      ]);
      const merged = Object.assign({}, caps || {});
      if (available) {
        merged.userVerifyingPlatformAuthenticator = true;
        if ("passkeyPlatformAuthenticator" in merged) {
          merged.passkeyPlatformAuthenticator = true;
        }
      }
      return merged;
    });
  }
})();
