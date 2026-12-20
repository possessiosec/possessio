// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Script of the passkey pages served by the gate in front of a legacy application (re-onboarding, S-0018).
// It only drives the browser ceremony (navigator.credentials) and the JSON endpoints under /.possessio/; every
// decision is the server's. No inline code, no third-party code, no storage: the page reads its texts and its
// next address from data-* attributes the server wrote, and writes only through textContent.
(function () {
  "use strict";
  var root = document.getElementById("pk");
  if (!root) return;
  var ONBOARD = "/.possessio/onboard", PASSKEY = "/.possessio/passkey";
  var msg = document.getElementById("pk-msg");

  function t(key) { return root.getAttribute("data-t-" + key) || ""; }

  function say(text, kind) {
    if (!msg) return;
    msg.textContent = text;
    if (kind) msg.setAttribute("data-kind", kind); else msg.removeAttribute("data-kind");
  }

  // next is written by the server after its own check (relative, same origin); checked again here.
  function nextURL() {
    var n = root.getAttribute("data-next") || "/";
    if (n.charAt(0) !== "/" || n.charAt(1) === "/" || n.charAt(1) === "\\" || n.indexOf("/.possessio/") === 0) return "/";
    // encodeURI tira metacaractere de HTML cru vindo do atributo; o %xx que já vinha volta como era
    return encodeURI(n).replace(/%25([0-9A-Fa-f]{2})/g, "%$1");
  }

  function go(url) { window.location.assign(url); }

  // ---- base64url and the WebAuthn JSON forms (same rules as web/src/passkey.ts) ----
  function b64uDecode(s) {
    if (typeof s !== "string") throw new Error("expected base64url");
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function b64uEncode(buf) {
    if (!buf) return undefined;
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function withIds(list) {
    if (!Array.isArray(list)) return undefined;
    return list.map(function (c) { var o = Object.assign({}, c); o.id = b64uDecode(c.id); return o; });
  }
  function creationOptions(o) {
    var P = window.PublicKeyCredential;
    if (P && typeof P.parseCreationOptionsFromJSON === "function") return P.parseCreationOptionsFromJSON(o);
    var out = Object.assign({}, o);
    out.challenge = b64uDecode(o.challenge);
    out.user = Object.assign({}, o.user, { id: b64uDecode(o.user.id) });
    if (o.excludeCredentials) out.excludeCredentials = withIds(o.excludeCredentials);
    return out;
  }
  function requestOptions(o) {
    var P = window.PublicKeyCredential;
    if (P && typeof P.parseRequestOptionsFromJSON === "function") return P.parseRequestOptionsFromJSON(o);
    var out = Object.assign({}, o);
    out.challenge = b64uDecode(o.challenge);
    if (o.allowCredentials) out.allowCredentials = withIds(o.allowCredentials);
    return out;
  }
  function credJSON(c) {
    if (typeof c.toJSON === "function") return c.toJSON();
    var r = c.response, response = { clientDataJSON: b64uEncode(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = b64uEncode(r.attestationObject);
      if (typeof r.getTransports === "function") response.transports = r.getTransports();
    } else {
      response.authenticatorData = b64uEncode(r.authenticatorData);
      response.signature = b64uEncode(r.signature);
      if (r.userHandle) response.userHandle = b64uEncode(r.userHandle);
    }
    var out = { id: c.id, rawId: b64uEncode(c.rawId), type: c.type, response: response };
    if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
    out.clientExtensionResults = typeof c.getClientExtensionResults === "function" ? c.getClientExtensionResults() : {};
    return out;
  }

  function supported() { return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext); }

  // ---- HTTP: same origin, JSON answers, the server never redirects these endpoints ----
  function post(path, body, type) {
    return fetch(path, {
      method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store",
      headers: { "Content-Type": type, "Accept": "application/json" }, body: body
    }).then(function (res) {
      return res.text().then(function (text) {
        var data = {};
        try { data = text ? JSON.parse(text) : {}; } catch (e) { data = {}; }
        return { status: res.status, data: data };
      });
    });
  }
  function postForm(path, fields) {
    var p = new URLSearchParams();
    Object.keys(fields).forEach(function (k) { p.append(k, fields[k]); });
    return post(path, p.toString(), "application/x-www-form-urlencoded");
  }
  function postJSON(path, obj) { return post(path, JSON.stringify(obj), "application/json"); }

  function failText(err) {
    var name = err && err.name;
    if (name === "NotAllowedError" || name === "AbortError") return t("cancelled");
    if (name === "InvalidStateError") return t("exists");
    if (err && err.name === "TypeError") return t("network");
    return t("failed");
  }
  function errorText(data) {
    switch (data && data.error) {
      case "code_invalid": return t("errcode");
      case "onboarding_ended": return t("ended");
      case "held_for_review": return t("held");
      case "unsupported_browser": return t("unsupported");
      default: return t("failed");
    }
  }

  function busy(btn, on) { if (btn) btn.disabled = !!on; }

  function el(tag, attrs, text) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text) e.textContent = text;
    return e;
  }

  // continueButton puts the way on (to next) right after the message.
  function continueButton() {
    var a = el("a", { href: nextURL(), "class": "pk-button" }, t("continue"));
    root.insertBefore(a, msg ? msg.nextSibling : null);
    a.focus();
  }

  // ---- flows ----

  // checking: the page only offered the DBSC registration; give the browser a moment and go on.
  function checking() {
    var link = document.getElementById("pk-continue");
    if (!link) return;
    window.setTimeout(function () { window.location.replace(link.getAttribute("href")); }, 1200);
  }

  // create runs navigator.credentials.create with the server's options and registers the answer.
  function create(options, btn, hide) {
    return navigator.credentials.create({ publicKey: creationOptions(options) }).then(function (cred) {
      if (!cred) throw { name: "NotAllowedError" };
      return postJSON(ONBOARD + "/register", credJSON(cred));
    }).then(function (reg) {
      if (reg.status !== 200) { say(errorText(reg.data), "bad"); busy(btn, false); return; }
      hide.classList.add("pk-hidden");
      if (reg.data.status === "held") say(t("held"), "warn");
      else if (reg.data.status === "quarantined") say(t("quarantined"), "ok");
      else say(t("created"), "ok");
      continueButton();
    });
  }

  // onboard-create: login and password already proven by the application; one tap creates the passkey.
  function onboardCreate() {
    var btn = document.getElementById("pk-create");
    if (!btn) return;
    if (!supported()) { btn.disabled = true; say(t("unsupported"), "bad"); return; }
    btn.addEventListener("click", function () {
      busy(btn, true);
      say(t("working"));
      postForm(ONBOARD + "/options", {}).then(function (r) {
        if (r.status !== 200 || !r.data.publicKey) { busy(btn, false); say(r.status === 400 ? t("ended") : errorText(r.data), "bad"); return null; }
        return create(r.data.publicKey, btn, btn.parentNode);
      }).catch(function (err) { busy(btn, false); say(failText(err), "bad"); });
    });
  }

  // onboard-code: code from the e-mail → creation options → navigator.credentials.create → register.
  function onboardCode() {
    var form = document.getElementById("pk-code-form");
    if (!form) return;
    if (!supported()) { say(t("unsupported"), "bad"); return; }
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var btn = form.querySelector("button"), code = form.querySelector("input[name=code]");
      busy(btn, true);
      say(t("working"));
      postForm(ONBOARD + "/code", { code: code ? code.value.trim() : "" }).then(function (r) {
        if (r.status !== 200 || !r.data.publicKey) { busy(btn, false); say(errorText(r.data), "bad"); return null; }
        return create(r.data.publicKey, btn, form);
      }).catch(function (err) { busy(btn, false); say(failText(err), "bad"); });
    });
  }

  // signin: options → navigator.credentials.get → verify; reverify asks the login and the e-mail code.
  function signin() {
    var btn = document.getElementById("pk-go");
    if (!btn) return;
    if (!supported()) { btn.disabled = true; say(t("unsupported"), "bad"); return; }
    btn.addEventListener("click", function () {
      busy(btn, true);
      say(t("working"));
      postForm(PASSKEY + "/options", {}).then(function (r) {
        if (r.status !== 200 || !r.data.publicKey) throw { server: r.data };
        return navigator.credentials.get({ publicKey: requestOptions(r.data.publicKey) });
      }).then(function (cred) {
        if (!cred) throw { name: "NotAllowedError" };
        return postJSON(PASSKEY + "/verify", credJSON(cred));
      }).then(function (v) {
        if (v.status === 200 && v.data.status === "ok") { say(t("signedin"), "ok"); go(nextURL()); return; }
        if (v.status === 200 && v.data.next === "reverify") { btn.classList.add("pk-hidden"); reverify(); say(""); return; }
        busy(btn, false);
        say(errorText(v.data), v.data.error === "held_for_review" ? "warn" : "bad");
      }).catch(function (err) {
        busy(btn, false);
        say(err && err.server ? errorText(err.server) : failText(err), "bad");
      });
    });
  }

  function step(title, input, label) {
    var box = el("div", { "class": "pk-step" });
    if (title) box.appendChild(el("p", { "class": "pk-lead" }, title));
    var lab = el("label", {}, label);
    lab.appendChild(input);
    box.appendChild(lab);
    var b = el("button", { type: "button" }, t("confirm"));
    box.appendChild(b);
    root.insertBefore(box, msg);
    input.focus();
    return { box: box, button: b };
  }

  function reverify() {
    var field = root.getAttribute("data-login-field") || "username";
    var format = root.getAttribute("data-login-format") || "form";
    var input = el("input", { autocomplete: "username", required: "" });
    var s = step(t("reverify"), input, t("login"));
    s.button.addEventListener("click", function () {
      busy(s.button, true);
      var v = input.value.trim(), body = {};
      body[field] = v;
      var p = format === "json" ? postJSON(PASSKEY + "/reverify", body) : postForm(PASSKEY + "/reverify", body);
      p.then(function () {
        s.box.classList.add("pk-hidden");
        codeStep(PASSKEY + "/code", function () { say(t("signedin"), "ok"); go(nextURL()); });
      }).catch(function (err) { busy(s.button, false); say(failText(err), "bad"); });
    });
  }

  // codeStep asks the e-mail code and posts it; done runs on 200.
  function codeStep(path, done) {
    var input = el("input", { inputmode: "numeric", autocomplete: "one-time-code", required: "" });
    var s = step(t("sent"), input, t("code"));
    s.button.addEventListener("click", function () {
      busy(s.button, true);
      postForm(path, { code: input.value.trim() }).then(function (r) {
        if (r.status === 200) { s.box.classList.add("pk-hidden"); done(r.data); return; }
        busy(s.button, false);
        say(errorText(r.data), "bad");
      }).catch(function (err) { busy(s.button, false); say(failText(err), "bad"); });
    });
  }

  // link: the legacy login of another account inside a passkey session waits for that account's e-mail code.
  function link() {
    codeStep(PASSKEY + "/link", function () {
      say(t("linked"), "ok");
      continueButton();
    });
  }

  switch (root.getAttribute("data-flow")) {
    case "checking": checking(); break;
    case "onboard-code": onboardCode(); break;
    case "onboard-create": onboardCreate(); break;
    case "signin": signin(); break;
    case "link": link(); break;
  }
})();
