// Passkey login and registration. The server sends WebAuthn options as
// JSON with base64url byte strings; the browser API wants ArrayBuffers.
(function () {
  "use strict";
  var toBuf = function (s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); });
  };
  var toB64 = function (buf) {
    var s = "";
    new Uint8Array(buf).forEach(function (b) { s += String.fromCharCode(b); });
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  // Browsers inside other apps (Messenger, Instagram …) lack passkeys or
  // refuse them only when you try.
  var inApp = /FBAN|FBAV|FB_IAB|Instagram|; wv\)/.test(navigator.userAgent);
  var supported = !!window.PublicKeyCredential && !inApp;

  async function post(path, body) {
    var res = await fetch(path, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : "{}",
    });
    var data = {};
    try { data = await res.json(); } catch (e) { /* not JSON */ }
    if (!res.ok) throw new Error(data.error || "Something went wrong (" + res.status + "). Try again.");
    return data;
  }

  function friendly(err) {
    if (err.name === "NotAllowedError" || err.name === "AbortError") return new Error("Cancelled. Try again when you are ready.");
    if (err.name === "InvalidStateError") return new Error("This device already has a passkey for you.");
    if (err.name === "SecurityError") return new Error("Passkeys need HTTPS and the address in HAFLEET_PUBLIC_URL.");
    return err;
  }

  async function login() {
    var o = (await post("/login/passkey/begin")).publicKey;
    o.challenge = toBuf(o.challenge);
    (o.allowCredentials || []).forEach(function (c) { c.id = toBuf(c.id); });
    var c;
    try { c = await navigator.credentials.get({ publicKey: o }); } catch (e) { throw friendly(e); }
    var r = c.response;
    return post("/login/passkey/finish", {
      id: c.id, rawId: toB64(c.rawId), type: c.type,
      response: {
        clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData),
        signature: toB64(r.signature), userHandle: r.userHandle ? toB64(r.userHandle) : null,
      },
    });
  }

  async function register() {
    var o = (await post("/account/passkeys/begin")).publicKey;
    o.challenge = toBuf(o.challenge);
    o.user.id = toBuf(o.user.id);
    (o.excludeCredentials || []).forEach(function (c) { c.id = toBuf(c.id); });
    var c;
    try { c = await navigator.credentials.create({ publicKey: o }); } catch (e) { throw friendly(e); }
    var r = c.response;
    return post("/account/passkeys/finish", {
      id: c.id, rawId: toB64(c.rawId), type: c.type,
      response: {
        clientDataJSON: toB64(r.clientDataJSON), attestationObject: toB64(r.attestationObject),
        transports: r.getTransports ? r.getTransports() : [],
      },
    });
  }

  function wire(attr, run) {
    document.querySelectorAll("[" + attr + "]").forEach(function (btn) {
      var box = btn.closest(".card") || document;
      var errEl = box.querySelector("[data-passkey-error]");
      if (!supported) {
        btn.disabled = true;
        var u = box.querySelector("[data-passkey-unsupported]");
        if (u) u.hidden = false;
        return;
      }
      btn.addEventListener("click", async function () {
        btn.disabled = true;
        if (errEl) errEl.hidden = true;
        try {
          var out = await run();
          location.assign(out.redirect || "/");
        } catch (e) {
          if (errEl) { errEl.textContent = e.message; errEl.hidden = false; }
          btn.disabled = false;
        }
      });
    });
  }
  wire("data-passkey-login", login);
  wire("data-passkey-register", register);
})();
