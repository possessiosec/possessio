// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Legado de mentira do laboratório do possessio-csp (S-0054). Vulnerável de propósito: /search devolve o parâmetro
// na página sem escapar (XSS refletido) e /__lab/tamper troca /js/app.js por uma versão que lê o cookie, como faria
// quem alterou um arquivo no servidor legado. Só escuta no loopback.
import { gzipSync } from "node:zlib";

const port = Number(process.env.CSPLAB_PORT ?? 18300);
const page = `<!doctype html><html><head><title>legado</title>
<script src="/js/app.js"></script>
<script>window.inlineOK = 1;</script>
</head><body><h1>Legado</h1>
<form action="/search"><input name="q"><button>ok</button></form></body></html>`;
const appJS = "window.appOK = 1;\n";
const tamperedJS = "window.appOK = 1;\nwindow.stolen = document.cookie;\n";
let tampered = false;
let lastAE = "";

Bun.serve({
  hostname: "127.0.0.1",
  port,
  fetch(req) {
    const u = new URL(req.url);
    if (u.pathname === "/") {
      return new Response(page, { headers: { "content-type": "text/html; charset=utf-8", "set-cookie": "sessao=segredo-do-lab; Path=/" } });
    }
    if (u.pathname === "/search") {
      return new Response(`<!doctype html><html><body><p>Resultado para: ${u.searchParams.get("q") ?? ""}</p></body></html>`,
        { headers: { "content-type": "text/html; charset=utf-8" } });
    }
    if (u.pathname === "/js/app.js") {
      lastAE = req.headers.get("accept-encoding") ?? "";
      const body = tampered ? tamperedJS : appJS;
      if ((req.headers.get("accept-encoding") ?? "").includes("gzip")) {
        return new Response(gzipSync(body), { headers: { "content-type": "application/javascript", "content-encoding": "gzip" } });
      }
      return new Response(body, { headers: { "content-type": "application/javascript" } });
    }
    if (u.pathname === "/__lab/tamper") {
      tampered = u.searchParams.get("on") === "1";
      return new Response(`tampered ${tampered}\n`);
    }
    if (u.pathname === "/__lab/seen") {
      return new Response(JSON.stringify({ acceptEncoding: lastAE }));
    }
    return new Response("not found\n", { status: 404 });
  },
});
console.log(`csplab backend on 127.0.0.1:${port}`);
