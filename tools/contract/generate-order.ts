#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/contract/validator-order-cases.json: a matriz de ordem das checagens do validador.
//
// Cada caso é um proof DPoP de verdade com uma ou duas falhas escolhidas (typ, alg, jwk, assinatura, htm, htu,
// iat, nonce, jti, ath, jkt esperado, replay). O gerador conhece, por construção, os fatos de cada proof e os
// grava em spec/contract/validator-order-facts.json. O ESPERADO não é escrito aqui: sai do modelo formal
// (`lake exe oracle validator`, formal/Oracle.lean). O gate e a integração JVM rodam os casos pelo runner
// neutro. Com duas falhas ao mesmo tempo, o motivo devolvido mostra qual checagem vem primeiro, então modelo
// e implementações têm de concordar na ordem, não só no conjunto de checagens.
// Uso: bun tools/contract/generate-order.ts   (precisa de `lake`; reconstrói o oráculo se preciso)
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { signDeterministic } from "./ecdsa";

const ROOT = join(import.meta.dir, "../..");
const CASES = join(ROOT, "spec/contract/validator-order-cases.json");
const FACTS = join(ROOT, "spec/contract/validator-order-facts.json");
const vectors = JSON.parse(readFileSync(join(ROOT, "spec/vectors/vectors.json"), "utf8"));
const enc = new TextEncoder();
const b64u = (b: ArrayBuffer | Uint8Array) => Buffer.from(new Uint8Array(b)).toString("base64url");
const sha256 = async (s: string) => new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));

type Jwk = { kty: string; crv: string; x: string; y: string; d: string };
const KEY: Jwk = vectors.keys.primary;
const OTHER: Jwk = vectors.keys.leadingZeroX;
const pub = (k: Jwk) => ({ kty: k.kty, crv: k.crv, x: k.x, y: k.y });
const jktOf = async (k: Jwk) => b64u(await sha256(`{"crv":"P-256","kty":"EC","x":"${k.x}","y":"${k.y}"}`));
const NOW = 1_800_000_000;
const HTU = "https://api.example.com/v1/accounts";
const TOKEN = "access-token-example";
const NONCE = "n-1";
const SHORT_JTI = "abc";
const KJKT = await jktOf(KEY);
const OJKT = await jktOf(OTHER);
const ATH = b64u(await sha256(TOKEN));
const WRONG_ATH = b64u(await sha256("outro-token"));

// As falhas. `dim` agrupa as que não se combinam entre si.
const FAILURES = [
  { name: "typ", dim: "typ" }, { name: "alg", dim: "alg" }, { name: "jwk", dim: "jwk" }, { name: "sig", dim: "sig" },
  { name: "htm", dim: "htm" }, { name: "htu", dim: "htu" }, { name: "iat-old", dim: "iat" }, { name: "iat-future", dim: "iat" },
  { name: "nonce-missing", dim: "nonce" }, { name: "nonce-wrong", dim: "nonce" }, { name: "jti-short", dim: "jti" },
  { name: "ath-wrong", dim: "ath" }, { name: "ath-missing", dim: "ath" }, { name: "jkt-other", dim: "jkt" },
  { name: "replay", dim: "replay" },
] as const;
type F = (typeof FAILURES)[number]["name"];

let counter = 0;
const freshJti = () => `order-jti-${String(++counter).padStart(4, "0")}`;

// Monta um proof com as falhas pedidas e devolve os bytes e os fatos que o modelo recebe.
async function build(fs: Set<F>, jti: string, needNonce: boolean, withToken: boolean) {
  const header: Record<string, unknown> = { typ: fs.has("typ") ? "JWT" : "dpop+jwt", alg: fs.has("alg") ? "HS256" : "ES256",
    jwk: fs.has("jwk") ? { ...pub(KEY), d: KEY.d } : pub(KEY) };
  const iat = fs.has("iat-old") ? NOW - 301 : fs.has("iat-future") ? NOW + 61 : NOW;
  const payload: Record<string, unknown> = { jti, htm: "GET", htu: HTU, iat };
  let nonce: string | null = null;
  if (fs.has("nonce-wrong")) nonce = "n-x"; else if (needNonce && !fs.has("nonce-missing")) nonce = NONCE;
  if (nonce !== null) payload.nonce = nonce;
  let ath: string | null = null;
  if (withToken && !fs.has("ath-missing")) ath = fs.has("ath-wrong") ? WRONG_ATH : ATH;
  if (ath !== null) payload.ath = ath;
  const h = b64u(enc.encode(JSON.stringify(header)));
  const p = b64u(enc.encode(JSON.stringify(payload)));
  const jwt = `${h}.${p}.${await signDeterministic(fs.has("sig") ? OTHER : KEY, `${h}.${p}`)}`;
  const facts = { typ: header.typ, alg: header.alg, jwkOk: !fs.has("jwk"), jkt: KJKT, sigOk: !fs.has("sig"), htm: "GET", htu: HTU, iat,
    ...(nonce !== null ? { nonce } : {}), jti, ...(ath !== null ? { ath } : {}) };
  return { jwt, facts };
}

type Step = { request: Record<string, unknown>; facts: Record<string, unknown> };
async function makeCase(names: F[]) {
  const fs = new Set<F>(names);
  const needNonce = fs.has("nonce-missing") || fs.has("nonce-wrong");
  const withToken = fs.has("ath-wrong") || fs.has("ath-missing");
  const config = { now: NOW, maxAge: 300, skew: 60, requireNonce: needNonce, nonces: needNonce ? [NONCE] : [] as string[] };
  const reqSide = (wrong: boolean) => ({
    method: wrong && fs.has("htm") ? "POST" : "GET",
    htu: wrong && fs.has("htu") ? "https://api.example.com/v1/other" : HTU,
    ...(withToken ? { accessToken: TOKEN } : {}),
    ...(wrong && fs.has("jkt-other") ? { expectedJkt: OJKT } : {}),
  });
  const steps: Step[] = [];
  const jti = fs.has("jti-short") ? SHORT_JTI : freshJti();
  if (fs.has("replay")) {
    // primeiro um proof limpo, aceito, com o mesmo jti e a mesma chave; o segundo traz as outras falhas
    const first = await build(new Set<F>(), jti, needNonce, withToken);
    const r = reqSide(false);
    steps.push({ request: { dpop: [first.jwt], ...r }, facts: { headers: [first.facts], ...r, ...(withToken ? { tokenHash: ATH } : {}) } });
  }
  const second = await build(fs, jti, needNonce, withToken);
  const r = reqSide(true);
  steps.push({ request: { dpop: [second.jwt], ...r }, facts: { headers: [second.facts], ...r, ...(withToken ? { tokenHash: ATH } : {}) } });
  const id = names.length ? `order-${names.join("+")}` : "order-none";
  const description = names.length ? `Falhas ao mesmo tempo: ${names.join(", ")}` : "Nenhuma falha: proof aceito";
  return { id, description, config, steps };
}

const combos: F[][] = [[]];
for (const f of FAILURES) combos.push([f.name]);
for (let i = 0; i < FAILURES.length; i++) for (let j = i + 1; j < FAILURES.length; j++) {
  const a = FAILURES[i], b = FAILURES[j];
  if (a.dim === b.dim) continue;
  if ((a.name === "jti-short" && b.name === "replay") || (a.name === "replay" && b.name === "jti-short")) continue; // o primeiro proof não seria aceito
  combos.push([a.name, b.name]);
}
const built = [];
for (const c of combos) built.push(await makeCase(c));

// Nonce desconhecido quando o nonce não é exigido mas há verificador: o modelo recusa (a checagem vale sempre que o nonce vem).
{
  const jti = freshJti();
  const config = { now: NOW, maxAge: 300, skew: 60, requireNonce: false, nonces: [NONCE] };
  const b = await build(new Set<F>(["nonce-wrong"]), jti, false, false);
  built.push({ id: "order-nonce-wrong-not-required", description: "Nonce desconhecido com nonce não exigido e verificador configurado", config,
    steps: [{ request: { dpop: [b.jwt], method: "GET", htu: HTU }, facts: { headers: [b.facts], method: "GET", htu: HTU } }] });
}

const facts = { $comment: "Gerado por tools/contract/generate-order.ts. Fatos de cada proof, conhecidos por construção; entrada de `lake exe oracle validator`.",
  cases: built.map((c) => ({ id: c.id, config: { ...c.config, malformedJtis: [SHORT_JTI] }, steps: c.steps.map((s) => s.facts) })) };
writeFileSync(FACTS, JSON.stringify(facts, null, 1) + "\n");

const oracle = Bun.spawnSync(["lake", "exe", "oracle", "validator", FACTS], { cwd: join(ROOT, "formal"), stdout: "pipe", stderr: "pipe" });
if (oracle.exitCode !== 0) { console.error(`oráculo falhou:\n${oracle.stderr.toString()}`); process.exit(1); }
const expected = new Map<string, any[]>();
for (const line of oracle.stdout.toString().split("\n")) if (line.trim().startsWith("{")) { const o = JSON.parse(line); expected.set(o.id, o.outcomes); }

const cases = built.map((c) => {
  const outs = expected.get(c.id);
  if (!outs || outs.length !== c.steps.length) throw new Error(`oráculo sem resposta para ${c.id}`);
  return { id: c.id, kind: "validator", description: c.description, config: c.config,
    steps: c.steps.map((s, i) => ({ request: s.request, expect: outs[i] })) };
});
const out = { $comment: "Gerado por tools/contract/generate-order.ts; o esperado de cada passo vem do modelo formal (formal/Oracle.lean). Não editar à mão.",
  version: 1, cases };
writeFileSync(CASES, JSON.stringify(out, null, 1) + "\n");
const reasons: Record<string, number> = {};
for (const c of cases) { const e = c.steps[c.steps.length - 1].expect; const k = e.ok ? "ok" : e.reason; reasons[k] = (reasons[k] ?? 0) + 1; }
console.log(`ok: ${cases.length} casos de ordem em ${CASES}`);
console.log(Object.entries(reasons).map(([k, v]) => `${k}=${v}`).join(" "));
