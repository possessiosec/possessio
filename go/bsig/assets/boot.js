// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Página de partida da assinatura do navegador (S-0046): registra o Service Worker do gate com escopo "/", pede a
// ele a chave (criada e registrada em segundo plano) e recarrega o mesmo endereço, agora assinado. Sem nenhuma
// ação do usuário. Navegador sem Service Worker, sem WebCrypto ou sem IndexedDB fica na página com o aviso; três
// tentativas em um minuto na mesma aba param o ciclo (BK-BS05).
"use strict";
(async () => {
  const say = (id) => {
    for (const el of document.querySelectorAll("[data-state]")) el.hidden = el.dataset.state !== id;
  };
  const report = (what) => {
    try {
      fetch("/.possessio/bs/report?e=" + encodeURIComponent(what), { method: "POST", credentials: "omit", keepalive: true });
    } catch (_) {
      /* só telemetria */
    }
  };
  const supported =
    window.isSecureContext && "serviceWorker" in navigator && !!(self.crypto && crypto.subtle) && "indexedDB" in self;
  if (!supported) {
    say("unsupported");
    report("unsupported");
    return;
  }
  const K = "possessio-bs-tries";
  let tries = { n: 0, t: Date.now() };
  try {
    const v = JSON.parse(sessionStorage.getItem(K) || "null");
    if (v && Date.now() - v.t < 60000) tries = v;
  } catch (_) {
    /* sessionStorage indisponível: segue sem contador */
  }
  if (tries.n >= 3) {
    say("failed");
    report("loop");
    return;
  }
  try {
    sessionStorage.setItem(K, JSON.stringify({ n: tries.n + 1, t: tries.t }));
  } catch (_) {
    /* idem */
  }
  try {
    const reg = await navigator.serviceWorker.register("/.possessio/bs/sw.js", { scope: "/", updateViaCache: "none" });
    await navigator.serviceWorker.ready;
    const worker = reg.active || navigator.serviceWorker.controller;
    await new Promise((resolve, reject) => {
      const ch = new MessageChannel();
      const timer = setTimeout(() => reject(new Error("timeout")), 20000);
      ch.port1.onmessage = (e) => {
        clearTimeout(timer);
        e.data && e.data.ok ? resolve() : reject(new Error((e.data && e.data.error) || "erro"));
      };
      worker.postMessage({ type: "possessio-bs-ensure" }, [ch.port2]);
    });
    location.replace(location.href);
  } catch (err) {
    say("failed");
    report("failed");
  }
})();
