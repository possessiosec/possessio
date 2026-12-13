#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/vectors/passkey.json (formatos do possessio-passkey, spec/passkey-and-dbsc.md §2.1)
// com uma implementação independente (WebCrypto do Bun), para que Swift, Kotlin, o servidor e a integração JVM sejam
// testados contra o mesmo resultado. Determinístico: rodar de novo não muda o arquivo.
//
// Uso: bun tools/vectors/passkey.ts
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const OUT = join(import.meta.dir, "../../spec/vectors/passkey.json");
const enc = new TextEncoder();
const b64u = (b: ArrayBuffer | Uint8Array) => Buffer.from(new Uint8Array(b)).toString("base64url");
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

/** RFC 3986: só A-Z a-z 0-9 - . _ ~ ficam; o resto vira %XX maiúsculo, byte a byte do UTF-8. */
function pct(s: string): string {
  let out = "";
  for (const b of enc.encode(s)) {
    const c = String.fromCharCode(b);
    out += /[A-Za-z0-9\-._~]/.test(c) ? c : "%" + b.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}

// PKCE. O primeiro é o exemplo do apêndice B da RFC 7636, conferido contra o valor publicado.
const verifiers = [
  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
  b64u(new Uint8Array(32)),
  "a".repeat(43),
  "A-._~".repeat(25) + "xyz",
];
const pkce = await Promise.all(verifiers.map(async (v) => ({ verifier: v, challenge: b64u(await sha256(enc.encode(v))) })));
if (pkce[0].challenge !== "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") throw new Error("PKCE diverge da RFC 7636 apêndice B");
if (pkce[3].verifier.length !== 128) throw new Error("verifier de 128 caracteres esperado");

const pkceInvalid = [
  "a".repeat(42), // curto
  "a".repeat(129), // longo
  "a".repeat(42) + "+", // fora do conjunto não reservado
  "a".repeat(42) + " ",
  "a".repeat(42) + "=",
  "a".repeat(42) + "é",
];

const JKT = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"; // RFC 9449 §6.1 (exemplo de jkt)

type AuthIn = { endpoint: string; clientId: string; redirectUri: string; scope: string; state: string; verifier: string; dpopJkt: string };
async function authUrl(i: AuthIn) {
  const challenge = b64u(await sha256(enc.encode(i.verifier)));
  const params: [string, string][] = [
    ["response_type", "code"],
    ["client_id", i.clientId],
    ["redirect_uri", i.redirectUri],
    ...(i.scope === "" ? [] : [["scope", i.scope] as [string, string]]),
    ["state", i.state],
    ["code_challenge", challenge],
    ["code_challenge_method", "S256"],
    ["dpop_jkt", i.dpopJkt],
  ];
  const q = params.map(([k, v]) => `${pct(k)}=${pct(v)}`).join("&");
  return i.endpoint + (i.endpoint.includes("?") ? "&" : "?") + q;
}

const authorizationInputs: AuthIn[] = [
  {
    endpoint: "https://id.example.com/realms/app/protocol/openid-connect/auth",
    clientId: "mobile-app",
    redirectUri: "com.example.app:/oauth2redirect",
    scope: "openid accounts:read",
    state: "af0ifjsldkj-STATE_1",
    verifier: verifiers[0],
    dpopJkt: JKT,
  },
  {
    endpoint: "https://id.example.com/authorize?tenant=a%20b",
    clientId: "app ação/1",
    redirectUri: "https://app.example.com/cb?x=1",
    scope: "",
    state: "s~t.a_t-e",
    verifier: verifiers[2],
    dpopJkt: JKT,
  },
];
const authorization = await Promise.all(authorizationInputs.map(async (i) => ({ ...i, url: await authUrl(i) })));

const authorizationInvalid = [
  { reason: "not-https", endpoint: "http://id.example.com/auth" },
  { reason: "fragment", endpoint: "https://id.example.com/auth#x" },
  { reason: "relative", endpoint: "/auth" },
  { reason: "reserved-param", endpoint: "https://id.example.com/auth?dpop_jkt=x" },
  { reason: "reserved-param", endpoint: "https://id.example.com/auth?a=1&code_challenge_method=plain" },
];
const badJkt = ["", "short", JKT + "A", JKT.slice(0, 42) + "+"];

// Retorno do navegador. outcome: "code:<código>", "error:<código>" ou "refused".
const redirect = "com.example.app:/oauth2redirect";
const web = "https://app.example.com/cb";
const callbacks = [
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?code=SplxlOBeZQQYbYS6WxSbIA&state=st1`, outcome: "code:SplxlOBeZQQYbYS6WxSbIA" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?state=st1&code=a%2Fb%20c`, outcome: "code:a/b c" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?code=c&state=other`, outcome: "refused" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?code=c`, outcome: "refused" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?code=c&state=st1&state=st1`, outcome: "refused" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?code=c&code=d&state=st1`, outcome: "refused" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?state=st1`, outcome: "refused" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?code=&state=st1`, outcome: "refused" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?error=access_denied&error_description=no&state=st1`, outcome: "error:access_denied" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}?error=access_denied&state=bad`, outcome: "refused" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `com.example.evil:/oauth2redirect?code=c&state=st1`, outcome: "refused" },
  { redirectUri: redirect, state: "st1", issuer: null, url: `${redirect}/x?code=c&state=st1`, outcome: "refused" },
  { redirectUri: web, state: "st1", issuer: null, url: `https://app.example.com:8443/cb?code=c&state=st1`, outcome: "refused" },
  { redirectUri: web, state: "st1", issuer: null, url: `https://evil.example.com/cb?code=c&state=st1`, outcome: "refused" },
  { redirectUri: web, state: "st1", issuer: null, url: `https://APP.example.com/cb?code=c&state=st1`, outcome: "code:c" },
  { redirectUri: web, state: "st1", issuer: "https://id.example.com", url: `${web}?code=c&state=st1&iss=https%3A%2F%2Fid.example.com`, outcome: "code:c" },
  { redirectUri: web, state: "st1", issuer: "https://id.example.com", url: `${web}?code=c&state=st1&iss=https%3A%2F%2Fevil.example.com`, outcome: "refused" },
  { redirectUri: web, state: "st1", issuer: "https://id.example.com", url: `${web}?code=c&state=st1`, outcome: "refused" },
  { redirectUri: web, state: "st1", issuer: "https://id.example.com", url: `${web}?error=login_required&state=st1&iss=https%3A%2F%2Fid.example.com`, outcome: "error:login_required" },
];

const tokenInputs = [
  { code: "SplxlOBeZQQYbYS6WxSbIA", redirectUri: redirect, clientId: "mobile-app", verifier: verifiers[0] },
  { code: "a/b c+d", redirectUri: "https://app.example.com/cb?x=1", clientId: "app ação/1", verifier: verifiers[2] },
];
const tokenRequest = tokenInputs.map((t) => ({
  ...t,
  body: [["grant_type", "authorization_code"], ["code", t.code], ["redirect_uri", t.redirectUri], ["client_id", t.clientId], ["code_verifier", t.verifier]]
    .map(([k, v]) => `${pct(k)}=${pct(v)}`).join("&"),
}));

// Hash da operação (BK-W9).
async function opHash(method: string, path: string, fields: [string, string][]) {
  const sorted = [...fields].sort((a, b) => Buffer.compare(Buffer.from(enc.encode(a[0])), Buffer.from(enc.encode(b[0]))));
  const parts: Uint8Array[] = [enc.encode("possessio-op/1")];
  for (const e of [method, path, ...sorted.flat()]) {
    const bytes = enc.encode(e);
    parts.push(enc.encode(`${bytes.length}:`), bytes);
  }
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { all.set(p, o); o += p.length; }
  return { input: b64u(all), op: b64u(await sha256(all)) };
}
const opInputs: { method: string; path: string; fields: [string, string][] }[] = [
  { method: "POST", path: "/v1/transfers", fields: [["to", "BR1234"], ["amount", "100.00"], ["currency", "BRL"]] },
  { method: "POST", path: "/v1/transfers", fields: [["amount", "100.00"], ["currency", "BRL"], ["to", "BR1234"]] },
  { method: "POST", path: "/v1/transfers", fields: [["amount", "1000.00"], ["currency", "BRL"], ["to", "BR1234"]] },
  { method: "DELETE", path: "/v1/devices/d1", fields: [] },
  { method: "POST", path: "/v1/passkeys", fields: [["nome", "São Paulo"], ["Z", ""], ["a", "1:2"]] },
  // Sem o prefixo de tamanho, estes dois colidiriam ("ab"+"c" e "a"+"bc").
  { method: "POST", path: "/x", fields: [["ab", "c"]] },
  { method: "POST", path: "/x", fields: [["a", "bc"]] },
];
const operation = await Promise.all(opInputs.map(async (i) => ({ ...i, ...(await opHash(i.method, i.path, i.fields)) })));
if (operation[0].op !== operation[1].op) throw new Error("ordem dos campos não pode mudar o hash");
if (operation[5].op === operation[6].op) throw new Error("fronteiras de campo colidiram");
const operationInvalid = [
  { reason: "method", method: "post", path: "/x", fields: [] },
  { reason: "method", method: "", path: "/x", fields: [] },
  { reason: "method", method: "PO ST", path: "/x", fields: [] },
  { reason: "path", method: "POST", path: "x", fields: [] },
  { reason: "path", method: "POST", path: "/x?a=1", fields: [] },
  { reason: "path", method: "POST", path: "/x#a", fields: [] },
  { reason: "duplicate", method: "POST", path: "/x", fields: [["a", "1"], ["a", "2"]] },
];

const out = {
  $comment: "Gerado por tools/vectors/passkey.ts (WebCrypto do Bun). Formatos de spec/passkey-and-dbsc.md §2.1. Não edite à mão.",
  pkce,
  pkceInvalid,
  authorization,
  authorizationInvalid,
  badJkt,
  callbacks,
  tokenRequest,
  operation,
  operationInvalid,
};
writeFileSync(OUT, JSON.stringify(out, null, 2) + "\n");
console.log(`ok: ${OUT}`);
