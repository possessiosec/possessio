#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/contract/validator-cases.json: casos de contrato do validador de servidor
// (proof DPoP, vínculo do token, vínculo ao aparelho), com proofs assinados aqui por WebCrypto.
// Qualquer implementação (Possessio, PoC, adaptador de gateway) roda os mesmos casos.
// Uso: bun tools/contract/generate.ts
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "../..");
const OUT = join(ROOT, "spec/contract/validator-cases.json");
const vectors = JSON.parse(readFileSync(join(ROOT, "spec/vectors/vectors.json"), "utf8"));
const enc = new TextEncoder();
const b64u = (b: ArrayBuffer | Uint8Array) => Buffer.from(new Uint8Array(b)).toString("base64url");
const sha256 = async (s: string) => new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));

type Jwk = { kty: string; crv: string; x: string; y: string; d: string };
const KEY: Jwk = vectors.keys.primary;
const OTHER: Jwk = vectors.keys.leadingZeroX;
const KEY384: Jwk = vectors.p384.key; // S-0064
const pub = (k: Jwk) => ({ kty: k.kty, crv: k.crv, x: k.x, y: k.y });
const jkt = async (k: Jwk) => b64u(await sha256(`{"crv":"${k.crv}","kty":"EC","x":"${k.x}","y":"${k.y}"}`));

// hash: o da curva da chave, salvo quando o caso quer a assinatura com o hash errado.
async function signRaw(k: Jwk, data: string, hash?: string) {
  const key = await crypto.subtle.importKey("jwk", { ...k, ext: true }, { name: "ECDSA", namedCurve: k.crv }, false, ["sign"]);
  const h = hash ?? (k.crv === "P-384" ? "SHA-384" : "SHA-256");
  return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: h }, key, enc.encode(data)));
}

function rawToDer(raw: Uint8Array) {
  const int = (v: Uint8Array) => {
    let i = 0;
    while (i < v.length - 1 && v[i] === 0) i++;
    let b = v.slice(i);
    if (b[0] & 0x80) b = new Uint8Array([0, ...b]);
    return [0x02, b.length, ...b];
  };
  const body = [...int(raw.slice(0, raw.length / 2)), ...int(raw.slice(raw.length / 2))];
  return new Uint8Array([0x30, body.length, ...body]);
}

const NOW = 1_800_000_000;
const HTU = "https://api.example.com/v1/accounts";
const TOKEN = "access-token-example";
let counter = 0;
const jti = () => `contract-jti-${String(++counter).padStart(4, "0")}`;

type Opts = {
  key?: Jwk; signWith?: Jwk; header?: Record<string, unknown>; headerRaw?: string; payload?: Record<string, unknown>;
  payloadRaw?: string; der?: boolean; drop?: string[]; hash?: string;
};
async function proof(o: Opts = {}) {
  const key = o.key ?? KEY;
  const header = { typ: "dpop+jwt", alg: key.crv === "P-384" ? "ES384" : "ES256", jwk: pub(key), ...(o.header ?? {}) };
  const payload: Record<string, unknown> = { jti: jti(), htm: "GET", htu: HTU, iat: NOW, ...(o.payload ?? {}) };
  for (const d of o.drop ?? []) delete payload[d];
  const h = b64u(enc.encode(o.headerRaw ?? JSON.stringify(header)));
  const p = b64u(enc.encode(o.payloadRaw ?? JSON.stringify(payload)));
  const raw = await signRaw(o.signWith ?? key, `${h}.${p}`, o.hash);
  return `${h}.${p}.${b64u(o.der ? rawToDer(raw) : raw)}`;
}

// Troca os 2 bits finais (que deveriam ser zero) do último caractere de um base64url de 32 bytes.
const flipTrailingBits = (s: string) => {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const i = A.indexOf(s[s.length - 1]);
  return s.slice(0, -1) + A[i ^ 1];
};
const ath = b64u(await sha256(TOKEN));
const KJKT = await jkt(KEY);
const K384JKT = await jkt(KEY384);
const config = (extra: Record<string, unknown> = {}) => ({ now: NOW, maxAge: 300, skew: 60, requireNonce: false, nonces: [] as string[], ...extra });
const req = (dpop: string[], extra: Record<string, unknown> = {}) => ({ dpop, method: "GET", htu: HTU, ...extra });
const ok = { ok: true, jkt: KJKT };
const no = (reason: string) => ({ ok: false, reason });

const replayed = await proof();
const goodWithToken = await proof({ payload: { ath } });
const burnProbe = await proof({ payload: { ath } });

const validator = [
  ["valid-minimal", "Proof válido sem token nem nonce", config(), [[req([await proof()]), ok]]],
  ["valid-with-token", "Proof com ath e jkt esperado", config(), [[req([goodWithToken], { accessToken: TOKEN, expectedJkt: KJKT }), ok]]],
  ["replay", "Mesmo proof duas vezes: o segundo cai por jti", config(), [[req([replayed]), ok], [req([replayed]), no("JTI")]]],
  ["invalid-does-not-burn-jti", "Proof recusado por ath não grava o jti", config(),
    [[req([burnProbe], { accessToken: "outro-token" }), no("ATH")], [req([burnProbe], { accessToken: TOKEN }), ok]]],
  ["missing", "Sem cabeçalho DPoP", config(), [[req([]), no("MISSING")]]],
  ["multiple-headers", "Dois cabeçalhos DPoP", config(), [[req([await proof(), await proof()]), no("MULTIPLE")]]],
  ["comma-in-header", "Dois proofs no mesmo cabeçalho", config(), [[req([`${await proof()}, ${await proof()}`]), no("MULTIPLE")]]],
  ["malformed-parts", "JWT com duas partes", config(), [[req(["abc.def"]), no("MALFORMED")]]],
  // Espaço em volta do valor (OWS, RFC 9110 §5.5) é só SP e HTAB; qualquer outro controle é parte do valor e recusa.
  ["ows-space-tab", "Proof com espaço e tab em volta: OWS do HTTP, aceito", config(), [[req([" \t" + (await proof()) + "\t "]), ok]]],
  ["control-nul", "Proof com NUL antes: recusado, não aparado", config(), [[req(["\u0000" + (await proof())]), no("MALFORMED")]]],
  ["control-newline", "Proof com quebra de linha depois: recusado, não aparado", config(), [[req([(await proof()) + "\n"]), no("MALFORMED")]]],
  ["control-cr-vt", "Proof com CR e VT em volta: recusado, não aparado", config(), [[req(["\r" + (await proof()) + "\u000b"]), no("MALFORMED")]]],
  ["malformed-base64", "Base64url inválido", config(), [[req(["!!.??.##"]), no("MALFORMED")]]],
  ["typ", "typ diferente de dpop+jwt", config(), [[req([await proof({ header: { typ: "JWT" } })]), no("TYP")]]],
  ["alg-none", "alg none", config(), [[req([await proof({ header: { alg: "none" } })]), no("ALG")]]],
  ["alg-hs256", "alg HS256", config(), [[req([await proof({ header: { alg: "HS256" } })]), no("ALG")]]],
  ["jwk-private", "jwk com membro privado d", config(), [[req([await proof({ header: { jwk: { ...pub(KEY), d: KEY.d } } })]), no("JWK")]]],
  ["jwk-off-curve", "Ponto fora da curva", config(), [[req([await proof({ header: { jwk: { ...pub(KEY), y: KEY.x } } })]), no("JWK")]]],
  ["signature-other-key", "Assinado por outra chave", config(), [[req([await proof({ signWith: OTHER })]), no("SIGNATURE")]]],
  ["signature-der", "Assinatura em DER em vez de R||S", config(), [[req([await proof({ der: true })]), no("SIGNATURE")]]],
  ["htm", "Método diferente", config(), [[req([await proof()], { method: "POST" }), no("HTM")]]],
  ["htu", "URL diferente", config(), [[req([await proof()], { htu: "https://api.example.com/v1/other" }), no("HTU")]]],
  ["htu-trailing-dot", "Host com ponto final no proof e na URL pública: recusado, não normalizado", config(),
    [[req([await proof({ payload: { htu: "https://api.example.com./v1/accounts" } })], { htu: "https://api.example.com./v1/accounts" }), no("HTU")]]],
  ["htu-port-leading-zero", "Porta com zero à esquerda (0443) é forma não canônica: recusada", config(), [[req([await proof()], { htu: "https://api.example.com:0443/v1/accounts" }), no("HTU")]]],
  ["htu-port-leading-zero-custom", "Porta 08443 é forma não canônica de 8443: recusada", config(),
    [[req([await proof({ payload: { htu: "https://api.example.com:8443/v1/accounts" } })], { htu: "https://api.example.com:08443/v1/accounts" }), no("HTU")]]],
  ["jwk-padded", "jwk com padding em x (base64url não canônico)", config(), [[req([await proof({ header: { jwk: { ...pub(KEY), x: KEY.x + "=" } } })]), no("JWK")]]],
  ["jwk-trailing-bits", "jwk com bits finais diferentes de zero em x", config(), [[req([await proof({ header: { jwk: { ...pub(KEY), x: flipTrailingBits(KEY.x) } } })]), no("JWK")]]],
  ["json-unicode-minus", "Escape \\u com sinal (\\u-041) no payload", config(),
    [[req([await proof({ payloadRaw: `{"jti":"${jti()}","htm":"GET","htu":"${HTU}","iat":${NOW},"x":"\\u-041"}` })]), no("MALFORMED")]]],
  ["json-unicode-plus", "Escape \\u com sinal (\\u+041) no payload", config(),
    [[req([await proof({ payloadRaw: `{"jti":"${jti()}","htm":"GET","htu":"${HTU}","iat":${NOW},"x":"\\u+041"}` })]), no("MALFORMED")]]],
  ["htu-normalized", "Maiúsculas, porta padrão e query na URL da requisição", config(),
    [[req([await proof()], { htu: "HTTPS://API.example.com:443/v1/accounts?page=2" }), ok]]],
  ["iat-old", "iat além da idade máxima", config(), [[req([await proof({ payload: { iat: NOW - 301 } })]), no("IAT")]]],
  ["iat-future", "iat além da tolerância", config(), [[req([await proof({ payload: { iat: NOW + 61 } })]), no("IAT")]]],
  ["iat-edge", "iat exatamente na idade máxima", config(), [[req([await proof({ payload: { iat: NOW - 300 } })]), ok]]],
  ["iat-fractional", "iat não inteiro", config(), [[req([await proof({ payload: { iat: NOW + 0.5 } })]), no("IAT")]]],
  ["nonce-required-missing", "Nonce exigido e ausente", config({ requireNonce: true, nonces: ["n-1"] }), [[req([await proof()]), no("NONCE")]]],
  ["nonce-wrong", "Nonce desconhecido", config({ requireNonce: true, nonces: ["n-1"] }), [[req([await proof({ payload: { nonce: "n-x" } })]), no("NONCE")]]],
  ["nonce-right", "Nonce válido", config({ requireNonce: true, nonces: ["n-1"] }), [[req([await proof({ payload: { nonce: "n-1" } })]), ok]]],
  ["ath-missing", "Token presente sem ath no proof", config(), [[req([await proof()], { accessToken: TOKEN }), no("ATH")]]],
  ["ath-wrong", "ath de outro token", config(), [[req([await proof({ payload: { ath } })], { accessToken: "outro-token" }), no("ATH")]]],
  ["jkt-mismatch", "Chave diferente do cnf.jkt", config(), [[req([await proof()], { expectedJkt: await jkt(OTHER) }), no("JKT_MISMATCH")]]],
  ["crit", "Header com crit", config(), [[req([await proof({ header: { crit: ["x"], x: 1 } })]), no("MALFORMED")]]],
  ["duplicate-member", "Membro JSON duplicado", config(),
    [[req([await proof({ payloadRaw: `{"htm":"POST","jti":"${jti()}","htm":"GET","htu":"${HTU}","iat":${NOW}}` })]), no("MALFORMED")]]],
  ["oversized", "Cabeçalho acima de 8 KiB", config(), [[req(["a".repeat(9000) + ".b.c"]), no("MALFORMED")]]],
  ["jti-short", "jti com menos de 8 caracteres", config(), [[req([await proof({ payload: { jti: "abc" } })]), no("MALFORMED")]]],
  ["jti-missing", "Sem jti", config(), [[req([await proof({ drop: ["jti"] })]), no("MALFORMED")]]],
  // S-0064: ES384 (P-384) aceito por padrão ao lado do ES256; a curva vem do alg; a lista do operador fecha o ES256.
  ["es384-valid", "Proof ES384 com chave P-384: aceito por padrão", config(), [[req([await proof({ key: KEY384 })]), { ok: true, jkt: K384JKT }]]],
  ["es384-with-token", "Proof ES384 com ath e jkt esperado", config(),
    [[req([await proof({ key: KEY384, payload: { ath } })], { accessToken: TOKEN, expectedJkt: K384JKT }), { ok: true, jkt: K384JKT }]]],
  ["es384-alg-p256-key", "alg ES384 com chave P-256: JWK, a curva vem do alg", config(),
    [[req([await proof({ header: { alg: "ES384" }, hash: "SHA-384" })]), no("JWK")]]],
  ["es256-alg-p384-key", "alg ES256 com chave P-384: JWK", config(),
    [[req([await proof({ key: KEY384, header: { alg: "ES256" }, hash: "SHA-256" })]), no("JWK")]]],
  ["es384-sha256", "ES384 assinado com SHA-256: SIGNATURE", config(),
    [[req([await proof({ key: KEY384, hash: "SHA-256" })]), no("SIGNATURE")]]],
  ["es384-der", "ES384 com assinatura em DER: SIGNATURE", config(), [[req([await proof({ key: KEY384, der: true })]), no("SIGNATURE")]]],
  ["es384-jwk-p256-length", "jwk P-384 com coordenada do tamanho de P-256: JWK", config(),
    [[req([await proof({ key: KEY384, header: { jwk: { ...pub(KEY384), x: KEY.x } } })]), no("JWK")]]],
  ["algs-es384-only", "Lista do operador só com ES384: ES256 é ALG", config({ algs: ["ES384"] }), [[req([await proof()]), no("ALG")]]],
  ["algs-es384-only-accepts", "Lista do operador só com ES384: ES384 passa", config({ algs: ["ES384"] }),
    [[req([await proof({ key: KEY384 })]), { ok: true, jkt: K384JKT }]]],
  ["p256-proof-p384-binding", "Token ligado à chave P-384 com proof de chave P-256: JKT_MISMATCH", config(),
    [[req([await proof({ payload: { ath } })], { accessToken: TOKEN, expectedJkt: K384JKT }), no("JKT_MISMATCH")]]],
].map(([id, description, cfg, steps]) => ({
  id, kind: "validator", description, config: cfg,
  steps: (steps as [unknown, unknown][]).map(([request, expect]) => ({ request, expect })),
}));

const X5T = vectors.certificate.x5tS256;
const binding = [
  ["unbound-bearer", "Token sem cnf como Bearer", null, "Bearer", null, null, { ok: true, result: "BEARER" }],
  ["jkt-as-bearer", "Token com cnf.jkt enviado como Bearer", { jkt: KJKT }, "Bearer", KJKT, null, no("DOWNGRADE")],
  ["jkt-without-proof", "Token com cnf.jkt sem proof", { jkt: KJKT }, "DPoP", null, null, no("MISSING_PROOF")],
  ["jkt-other-key", "Proof de outra chave", { jkt: KJKT }, "DPoP", "outra", null, no("JKT_MISMATCH")],
  ["jkt-ok", "Token com cnf.jkt e proof da chave", { jkt: KJKT }, "DPoP", KJKT, null, { ok: true, result: "DPOP" }],
  ["x5t-without-certificate", "Token com cnf.x5t#S256 sem certificado", { "x5t#S256": X5T }, "Bearer", null, null, no("MISSING_CERTIFICATE")],
  ["x5t-other-certificate", "Certificado diferente", { "x5t#S256": X5T }, "Bearer", null, "outro", no("CERTIFICATE_MISMATCH")],
  ["both-ok", "Os dois vínculos conferem", { jkt: KJKT, "x5t#S256": X5T }, "DPoP", KJKT, X5T, { ok: true, result: "DPOP_AND_MTLS" }],
  ["both-missing-certificate", "Os dois vínculos, sem certificado", { jkt: KJKT, "x5t#S256": X5T }, "DPoP", KJKT, null, no("MISSING_CERTIFICATE")],
].map(([id, description, cnf, scheme, proofJkt, presentedX5t, expect]) => ({
  id, kind: "binding", description, input: { cnf, scheme, proofJkt, presentedX5t }, expect,
}));

const device = (deviceId: string, subject: string, jkts: string[], x5t: string | null, active: boolean) => ({ deviceId, subject, registeredJkts: jkts, certificateX5t: x5t, active });
const D = device("device-1", "user-1", [KJKT], X5T, true);
const devices = [
  ["device-ok", "Aparelho ativo, mesmo usuário, jkt registrado", D, "user-1", KJKT, null, { ok: true, deviceId: "device-1" }],
  ["device-ok-with-certificate", "Com certificado registrado", D, "user-1", KJKT, X5T, { ok: true, deviceId: "device-1" }],
  ["device-unknown", "Aparelho fora do cadastro", null, "user-1", KJKT, null, no("UNKNOWN_DEVICE")],
  ["device-revoked", "Aparelho revogado", device("device-1", "user-1", [KJKT], null, false), "user-1", KJKT, null, no("REVOKED")],
  ["device-other-user", "Aparelho de outro usuário", D, "user-2", KJKT, null, no("USER_MISMATCH")],
  ["device-key-not-registered", "Chave não registrada", D, "user-1", "outra", null, no("KEY_NOT_REGISTERED")],
  ["device-no-proof", "Sem proof", D, "user-1", null, null, no("KEY_NOT_REGISTERED")],
  ["device-other-certificate", "Certificado diferente do registrado", D, "user-1", KJKT, "outro", no("CERTIFICATE_MISMATCH")],
].map(([id, description, record, subject, proofJkt, presentedX5t, expect]) => ({
  id, kind: "device", description, input: { device: record, subject, proofJkt, presentedX5t }, expect,
}));

mkdirSync(join(ROOT, "spec/contract"), { recursive: true });
writeFileSync(OUT, JSON.stringify({
  $comment: "Gerado por tools/contract/generate.ts. Contrato do validador: veja spec/contract/README.md. Não edite à mão.",
  version: 1,
  cases: [...validator, ...binding, ...devices],
}, null, 2) + "\n");
console.log(`ok: ${validator.length + binding.length + devices.length} casos em ${OUT}`);
