// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Service Worker da assinatura transparente do navegador (S-0046, spec/suite/browser-sign.md). Instalado pela
// página de partida do gate, sem ação do usuário. Cada pedido para a origem (e para as origens extras que o gate
// listar) sai assinado com RFC 9421: método, URL de destino, Content-Digest (RFC 9530) do corpo, created, nonce e
// keyid. A chave é ECDSA P-256 criada NÃO exportável pelo WebCrypto e guardada no IndexedDB desta origem.
//
// Se a aplicação tem Service Worker próprio, o gate serve, no lugar do script dela, um invólucro que importa este
// arquivo e depois o original (BK-BS40); os ouvintes de fetch da aplicação rodam primeiro e o fetch global sai
// assinado.
"use strict";
(() => {
  if (self.__possessioBS) return;
  const PREFIX = "/.possessio/bs/";
  const CROSS = JSON.parse(self.__POSSESSIO_BS_CROSS__ || "[]");
  const DB = "possessio-bs";
  const STORE = "state";
  const nativeFetch = self.fetch.bind(self);
  const enc = new TextEncoder();

  const b64 = (buf) => {
    let s = "";
    const a = new Uint8Array(buf);
    for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
    return btoa(s);
  };
  const b64url = (buf) => b64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const sfString = (s) => '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';

  // ---- IndexedDB: um registro só, com a CryptoKey privada (clonável, não exportável) ----
  const idb = () =>
    new Promise((res, rej) => {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(STORE);
      r.onsuccess = () => {
        // nunca segura o banco aberto: limpeza do armazenamento (deleteDatabase) não pode ficar bloqueada por nós
        r.result.onversionchange = () => r.result.close();
        res(r.result);
      };
      r.onerror = () => rej(r.error);
    });
  const idbGet = async () => {
    const db = await idb();
    return new Promise((res, rej) => {
      const t = db.transaction(STORE, "readonly").objectStore(STORE).get("k");
      t.onsuccess = () => {
        db.close();
        res(t.result || null);
      };
      t.onerror = () => {
        db.close();
        rej(t.error);
      };
    });
  };
  const idbPut = async (v) => {
    const db = await idb();
    return new Promise((res, rej) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).put(v, "k");
      tx.oncomplete = () => {
        db.close();
        res();
      };
      tx.onerror = () => {
        db.close();
        rej(tx.error);
      };
    });
  };

  // ---- chave e registro ----
  let state = null; // {priv, jwk, keyid, offset, registered}
  let ensuring = null;
  let pass = null; // passe do desafio anti-robô (possessio-pass)

  const thumbprint = async (jwk) =>
    b64url(await crypto.subtle.digest("SHA-256", enc.encode(`{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`)));

  async function register(st) {
    const c = await nativeFetch(PREFIX + "challenge", { credentials: "omit", cache: "no-store" });
    if (!c.ok) throw new Error("challenge " + c.status);
    const { nonce, now } = await c.json();
    const msg = enc.encode(`possessio-bs-register\n${nonce}\n${self.location.origin}`);
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, st.priv, msg);
    const r = await nativeFetch(PREFIX + "register", {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jwk: { kty: "EC", crv: "P-256", x: st.jwk.x, y: st.jwk.y }, nonce, sig: b64url(sig) }),
    });
    if (!r.ok) throw new Error("register " + r.status);
    const out = await r.json();
    if (out.keyid !== st.keyid) throw new Error("keyid");
    st.offset = out.now * 1000 - Date.now();
    st.registered = true;
    await idbPut(st);
    void now;
  }

  async function ensure(force) {
    if (state && state.registered && !force) return state;
    if (ensuring) return ensuring;
    ensuring = (async () => {
      let st = state || (await idbGet());
      if (!st) {
        const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
        const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
        st = { priv: kp.privateKey, jwk: { x: jwk.x, y: jwk.y }, keyid: await thumbprint(jwk), offset: 0, registered: false };
        await idbPut(st);
      }
      if (!st.registered || force) await register(st);
      state = st;
      return st;
    })();
    try {
      return await ensuring;
    } finally {
      ensuring = null;
    }
  }

  // ---- assinatura RFC 9421 ----
  const signable = (url) => url.origin === self.location.origin || CROSS.includes(url.origin);

  async function sign(st, method, target, digest, headers) {
    const comps = ["@method", "@target-uri"];
    if (digest) comps.push("content-digest");
    const nonce = b64url(crypto.getRandomValues(new Uint8Array(18)));
    const created = Math.floor((Date.now() + (st.offset || 0)) / 1000);
    const params =
      "(" + comps.map(sfString).join(" ") + ")" +
      `;created=${created};nonce=${sfString(nonce)};keyid=${sfString(st.keyid)};alg="ecdsa-p256-sha256";tag="possessio-bs"`;
    let base = `"@method": ${method}\n"@target-uri": ${target}\n`;
    if (digest) base += `"content-digest": ${digest}\n`;
    base += `"@signature-params": ${params}`;
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, st.priv, enc.encode(base));
    headers.set("signature-input", "bs=" + params);
    headers.set("signature", "bs=:" + b64(sig) + ":");
  }

  const zeroBits = (d) => {
    let n = 0;
    for (const b of d) {
      if (b === 0) {
        n += 8;
        continue;
      }
      return n + Math.clz32(b) - 24;
    }
    return n;
  };
  // prova de trabalho do desafio anti-robô (BK-CH12), em lotes paralelos como o SDK Web
  async function solvePow(token) {
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== "v1") return null;
    const raw = atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"));
    if (raw.length !== 59 || raw.charCodeAt(0) !== 1) return null;
    const bits = raw.charCodeAt(25);
    const batch = 512;
    for (let i = 0; i < 1 << 26; i += batch) {
      const ns = Array.from({ length: batch }, (_, k) => (i + k).toString(36));
      const ds = await Promise.all(ns.map((n) => crypto.subtle.digest("SHA-256", enc.encode(`${token}~${n}`))));
      for (let k = 0; k < ds.length; k++) if (zeroBits(new Uint8Array(ds[k])) >= bits) return ns[k];
    }
    return null;
  }

  async function send(st, req, body, extra) {
    const url = new URL(req.url);
    url.hash = "";
    const headers = new Headers(req.headers);
    for (const h of ["signature", "signature-input", "content-digest", "possessio-pow", "possessio-pass"]) headers.delete(h);
    let digest = null;
    if (body !== null) {
      digest = "sha-256=:" + b64(await crypto.subtle.digest("SHA-256", body)) + ":";
      headers.set("content-digest", digest);
    }
    if (pass) headers.set("possessio-pass", pass);
    for (const [k, v] of Object.entries(extra || {})) headers.set(k, v);
    await sign(st, req.method.toUpperCase(), url.href, digest, headers);
    const nav = req.mode === "navigate";
    const init = {
      method: req.method,
      headers,
      body: body === null ? undefined : body,
      credentials: nav ? "include" : req.credentials,
      // no-cors derrubaria os cabeçalhos da assinatura; o mesmo pedido em same-origin devolve a mesma resposta
      mode: nav || req.mode === "no-cors" ? (url.origin === self.location.origin ? "same-origin" : "cors") : req.mode,
      redirect: nav ? "manual" : req.redirect,
      cache: req.cache === "only-if-cached" ? "default" : req.cache,
      referrer: req.referrer,
      referrerPolicy: req.referrerPolicy,
      integrity: req.integrity,
    };
    const res = await nativeFetch(new Request(url.href, init));
    const p = res.headers.get("possessio-pass");
    if (p) pass = p;
    return res;
  }

  async function signedFetch(req) {
    const url = new URL(req.url);
    if (!signable(url) || url.pathname.startsWith(PREFIX)) return nativeFetch(req);
    let st = await ensure(false);
    let body = null;
    if (req.method !== "GET" && req.method !== "HEAD") {
      body = await req.clone().arrayBuffer(); // corpo maior que o que a borda mostra ao gate: BK-BS15
    }
    let res = await send(st, req, body);
    const err = res.headers.get("possessio-bs-error");
    if (res.status === 401 && err === "bsig.UNKNOWN_KEY") {
      st = await ensure(true); // gate esqueceu a chave (prazo, armazenamento novo): registra de novo e repete
      res = await send(st, req, body);
    } else if (res.status === 401 && err === "bsig.STALE") {
      st = await ensure(true); // relógio do aparelho fora: o registro acerta a diferença
      res = await send(st, req, body);
    }
    if (res.status === 401 && res.headers.get("possessio-bs-error") === "bsig.SESSION_KEY_MISMATCH" && req.mode === "navigate") {
      // este navegador perdeu a chave da sessão (armazenamento limpo): o gate apagou o cookie; recarrega para o login
      return Response.redirect(req.url, 303);
    }
    if (res.status === 429) {
      const ch = res.headers.get("possessio-challenge") || "";
      if (ch.startsWith("pow ")) {
        const tok = ch.slice(4);
        const n = await solvePow(tok);
        if (n !== null) res = await send(st, req, body, { "possessio-pow": `${tok}~${n}` });
      }
    }
    return res;
  }

  // ---- ouvintes de fetch da aplicação (SW próprio importado pelo invólucro) ----
  const appListeners = [];
  const realAdd = self.addEventListener.bind(self);
  function adopt(load) {
    const add = self.addEventListener;
    self.addEventListener = (type, fn, opts) => (type === "fetch" ? appListeners.push(fn) : realAdd(type, fn, opts));
    let onfetch = null;
    try {
      Object.defineProperty(self, "onfetch", { configurable: true, get: () => onfetch, set: (f) => { onfetch = f; if (f) appListeners.push(f); } });
    } catch (_) {
      /* navegador não deixa redefinir onfetch: só addEventListener é capturado */
    }
    try {
      load();
    } finally {
      self.addEventListener = add;
    }
  }

  self.fetch = (input, init) => signedFetch(new Request(input, init));

  realAdd("install", () => self.skipWaiting());
  realAdd("activate", (e) => e.waitUntil(self.clients.claim()));
  realAdd("message", (e) => {
    if (!e.data || e.data.type !== "possessio-bs-ensure" || !e.ports[0]) return;
    e.waitUntil(
      ensure(false).then(
        () => e.ports[0].postMessage({ ok: true }),
        (err) => e.ports[0].postMessage({ ok: false, error: String(err) }),
      ),
    );
  });
  realAdd("fetch", (e) => {
    const req = e.request;
    if (appListeners.length) {
      let answer = null;
      const ev = {
        type: "fetch",
        request: req,
        clientId: e.clientId,
        resultingClientId: e.resultingClientId,
        preloadResponse: e.preloadResponse,
        handled: e.handled,
        waitUntil: (p) => e.waitUntil(p),
        respondWith: (p) => {
          if (answer === null) answer = p;
        },
      };
      for (const fn of appListeners) {
        try {
          fn.call(self, ev);
        } catch (err) {
          console.error(err);
        }
        if (answer !== null) break;
      }
      if (answer !== null) {
        e.respondWith(answer);
        return;
      }
    }
    const url = new URL(req.url);
    if (!signable(url) || url.pathname.startsWith(PREFIX)) return;
    e.respondWith(signedFetch(req));
  });

  self.__possessioBS = { adopt, ensure };
})();
