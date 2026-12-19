// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Checks in a real browser what bun cannot: IndexedDB keeps the non-extractable key across a reload,
// the key cannot be exported, and a proof made in the page verifies. Run: bun run test:browser
// (needs Playwright with Chromium; not part of `bun test`). POSSESSIO_BROWSER=webkit or firefox picks another engine.
import * as playwright from "playwright";
import { createServer } from "node:http";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const root = new URL("../..", import.meta.url).pathname;
const out = mkdtempSync(join(tmpdir(), "possessio-web-"));
// The page imports the package the way an app does. Building src/index.ts itself as the entry
// point drops the re-exported code under "sideEffects": false (Bun 1.3), so a small entry imports it.
const entry = join(out, "entry.ts");
writeFileSync(entry, `import * as P from ${JSON.stringify(join(root, "src/index.ts"))};\nwindow.P = P; window.ready = true;\n`);
execFileSync("bun", ["build", entry, "--outfile", join(out, "possessio.js"), "--format", "esm"], { stdio: "inherit" });
const bundle = readFileSync(join(out, "possessio.js"));
const page0 = `<!doctype html><meta charset="utf-8"><script type="module" src="/possessio.js"></script>`;
const server = createServer((req, res) => {
  if (req.url === "/possessio.js") { res.writeHead(200, { "content-type": "text/javascript" }); res.end(bundle); return; }
  if (req.url?.startsWith("/api/")) {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ dpop: req.headers["dpop"] ?? null, authorization: req.headers["authorization"] ?? null }));
    return;
  }
  res.writeHead(200, { "content-type": "text/html" }); res.end(page0);
}).listen(0, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const origin = `http://127.0.0.1:${server.address().port}`;

const engine = process.env.POSSESSIO_BROWSER ?? "chromium";
const browser = await playwright[engine].launch();
const page = await browser.newPage();
const fail = (m) => { console.error("FAIL:", m); process.exitCode = 1; };
try {
  await page.goto(origin + "/"); await page.waitForFunction(() => window.ready);
  const first = await page.evaluate(async () => {
    const s = new P.WebSession();
    const info = await s.startSession();
    const key = await s.current();
    let exported = true;
    try { await crypto.subtle.exportKey("jwk", key.privateKey); } catch { exported = false; }
    return { jkt: info.jkt, extractable: key.privateKey.extractable, exported };
  });
  if (first.extractable || first.exported) fail("private key is extractable");
  await page.reload(); await page.waitForFunction(() => window.ready);
  const second = await page.evaluate(async (origin) => {
    const s = new P.WebSession();
    const key = await s.current();
    const c = new P.PossessioWebClient({ allowedOrigins: [origin], session: s });
    const r = await c.fetch(origin + "/api/v1/a?x=1", { method: "POST", body: "{}", accessToken: "token-a" });
    const seen = await r.json();
    const [h, p, sig] = seen.dpop.split(".");
    const header = JSON.parse(new TextDecoder().decode(P.base64url.decode(h)));
    const claims = JSON.parse(new TextDecoder().decode(P.base64url.decode(p)));
    const curve = header.jwk.crv, hash = curve === "P-384" ? "SHA-384" : "SHA-256";
    const pub = await crypto.subtle.importKey("jwk", header.jwk, { name: "ECDSA", namedCurve: curve }, false, ["verify"]);
    const ok = header.alg === (curve === "P-384" ? "ES384" : "ES256") && await crypto.subtle.verify({ name: "ECDSA", hash }, pub, P.base64url.decode(sig), new TextEncoder().encode(h + "." + p));
    return { jkt: key?.jkt, ok, htu: claims.htu, htm: claims.htm, auth: seen.authorization, jktHeader: await P.thumbprint(header.jwk) };
  }, origin);
  if (second.jkt !== first.jkt) fail("key not kept across reload");
  if (!second.ok) fail("proof signature does not verify");
  if (second.jktHeader !== first.jkt) fail("proof jwk is not the session key");
  if (second.htu !== origin + "/api/v1/a" || second.htm !== "POST") fail(`claims ${second.htm} ${second.htu}`);
  if (second.auth !== "DPoP token-a") fail("authorization header");
  if (!process.exitCode) console.log(`ok: ${engine} ${(await browser.version())} (IndexedDB key kept across reload, not extractable, proof verifies)`);
} finally {
  await browser.close(); server.close();
}
