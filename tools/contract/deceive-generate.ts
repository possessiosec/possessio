#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/contract/deceive-cases.json: casos neutros de linguagem do possessio-deceive (BK-V10..V42),
// condição 2 do S-0015: o deceive precisa passar nestes casos.
// Valores com chave (canary, caminho só para leitores) são calculados aqui com HMAC-SHA256.
// Uso: bun tools/contract/deceive-generate.ts
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHmac } from "node:crypto";

const ROOT = join(import.meta.dir, "../..");
const OUT = join(ROOT, "spec/contract/deceive-cases.json");
const cases: any[] = [];
const add = (id: string, kind: string, description: string, body: object) => cases.push({ id, kind, description, ...body });

// ---------- BK-V10: classificação ----------
const T = { invalidSignatureRepeats: 3, windowSeconds: 600, unknownRouteThreshold: 20, maxTrackedSources: 100000 };
for (const o of ["JTI_REPLAY", "TOKEN_BOUND_TO_OTHER_DEVICE", "CERT_REVOKED_WITH_TOKEN", "CERT_UNKNOWN_WITH_TOKEN", "CANARY_USED"]) {
  add(`classify-certain-${o.toLowerCase()}`, "classify", `${o} desvia na primeira vez`, { thresholds: T, steps: [{ source: "a", outcome: o, expect: true }] });
}
for (const o of ["VALID", "EXPIRED_TOKEN", "CLOCK_SKEW", "OTHER_REFUSAL"]) {
  add(`classify-never-${o.toLowerCase()}`, "classify", `${o} nunca desvia, mesmo repetido`, { thresholds: T, steps: [{ source: "a", outcome: o, repeat: 200, expect: false }] });
}
add("classify-invalid-signature-third", "classify", "assinatura inválida só desvia na terceira dentro da janela", {
  thresholds: T, steps: [{ source: "a", outcome: "INVALID_SIGNATURE", repeat: 2, expect: false }, { source: "a", outcome: "INVALID_SIGNATURE", expect: true }] });
add("classify-invalid-signature-window", "classify", "fora da janela não soma", {
  thresholds: T, steps: [{ source: "a", outcome: "INVALID_SIGNATURE", repeat: 2, expect: false },
    { advanceSeconds: 660, source: "a", outcome: "INVALID_SIGNATURE", expect: false }] });
add("classify-per-source", "classify", "contagem por origem", {
  thresholds: T, steps: [{ source: "a", outcome: "INVALID_SIGNATURE", repeat: 2, expect: false }, { source: "b", outcome: "INVALID_SIGNATURE", expect: false }] });
add("classify-scan", "classify", "varredura só com 20 caminhos inexistentes distintos", {
  thresholds: T, steps: [
    { source: "a", outcome: "UNKNOWN_ROUTE", path: "/same", repeat: 50, expect: false },
    ...Array.from({ length: 19 }, (_, i) => ({ source: "s", outcome: "UNKNOWN_ROUTE", path: `/p${i}`, expect: false })),
    { source: "s", outcome: "UNKNOWN_ROUTE", path: "/p19", expect: true }] });
add("classify-bounded", "classify", "a origem menos recente sai da memória e recomeça do zero", {
  thresholds: { ...T, maxTrackedSources: 2 }, steps: [
    { source: "a", outcome: "INVALID_SIGNATURE", repeat: 2, expect: false }, { source: "b", outcome: "INVALID_SIGNATURE", expect: false },
    { source: "c", outcome: "INVALID_SIGNATURE", expect: false }, { source: "a", outcome: "INVALID_SIGNATURE", expect: false }] });

// ---------- tradução dos motivos do gate ----------
const reasons: [boolean, string | null, string][] = [
  [false, "proof.SIGNATURE", "INVALID_SIGNATURE"], [false, "proof.JTI", "JTI_REPLAY"], [false, "proof.IAT", "CLOCK_SKEW"],
  [false, "proof.NONCE", "OTHER_REFUSAL"], [false, "proof.MISSING", "OTHER_REFUSAL"], [false, "token.EXPIRED", "EXPIRED_TOKEN"],
  [false, "token.NOT_YET_VALID", "CLOCK_SKEW"], [false, "token.SIGNATURE", "OTHER_REFUSAL"],
  [false, "binding.JKT_MISMATCH", "TOKEN_BOUND_TO_OTHER_DEVICE"], [false, "binding.CERTIFICATE_MISMATCH", "TOKEN_BOUND_TO_OTHER_DEVICE"],
  [false, "binding.DOWNGRADE", "OTHER_REFUSAL"], [false, "device.USER_MISMATCH", "TOKEN_BOUND_TO_OTHER_DEVICE"],
  [false, "device.CERTIFICATE_MISMATCH", "CERT_UNKNOWN_WITH_TOKEN"], [false, "device.REVOKED", "OTHER_REFUSAL"],
  [false, "device.KEY_NOT_REGISTERED", "OTHER_REFUSAL"], [false, "unavailable.REGISTRY", "OTHER_REFUSAL"],
  [false, "something.NEW", "OTHER_REFUSAL"], [false, null, "OTHER_REFUSAL"], [true, null, "VALID"], [true, "proof.SIGNATURE", "VALID"]];
reasons.forEach(([f, r, e], i) => add(`gate-reason-${i}`, "gateReason", `${f ? "repassada" : "recusada"} ${r}`, { forwarded: f, reason: r, expect: e }));

// ---------- BK-V16: KS e prontidão ----------
const ks = (a: number[], b: number[]) => {
  const x = [...a].sort((p, q) => p - q), y = [...b].sort((p, q) => p - q);
  let i = 0, j = 0, d = 0;
  while (i < x.length && j < y.length) {
    const v = Math.min(x[i], y[j]);
    while (i < x.length && x[i] <= v) i++;
    while (j < y.length && y[j] <= v) j++;
    d = Math.max(d, Math.abs(i / x.length - j / y.length));
  }
  return d;
};
for (const [a, b] of [[[1, 2, 3], [1, 2, 3]], [[1, 2, 3], [10, 11, 12]], [[1, 2, 3, 4], [3, 4, 5, 6]], [[5, 1, 9, 2, 7], [3, 3, 8]]]) {
  add(`ks-${cases.length}`, "ks", "Kolmogorov-Smirnov de duas amostras", { a, b, expect: ks(a, b) });
}
const range = (from: number, n: number) => Array.from({ length: n }, (_, i) => from + i);
const READY = { windowDays: 14, endpointsObserved: 20, endpointsLearned: 19, fieldsObserved: 200, fieldsLearned: 196, validatorsPass: true,
  realLatencyMs: range(100, 200), fakeLatencyMs: range(101, 200), realSizeBytes: range(100, 200), fakeSizeBytes: range(101, 200), falsePositives: 0, wouldDivert: 60 };
const far = range(5000, 200);
const readiness: [string, object, string[]][] = [
  ["all", {}, []], ["window", { windowDays: 13 }, ["window"]], ["endpoints", { endpointsLearned: 17 }, ["endpoint coverage"]],
  ["fields", { fieldsLearned: 189 }, ["field coverage"]], ["validators", { validatorsPass: false }, ["validators"]],
  ["fp", { falsePositives: 1 }, ["false positives"]], ["events", { wouldDivert: 49 }, ["events"]],
  ["latency", { fakeLatencyMs: far }, ["latency"]], ["size", { fakeSizeBytes: far }, ["size"]],
  ["no-samples", { realLatencyMs: [], fakeLatencyMs: [] }, ["latency"]], ["zero-observed", { endpointsObserved: 0, endpointsLearned: 0 }, ["endpoint coverage"]],
  ["many", { windowDays: 7, falsePositives: 2, wouldDivert: 0 }, ["window", "false positives", "events"]]];
for (const [n, over, fail] of readiness) {
  add(`readiness-${n}`, "readiness", "BK-V16 com os critérios padrão", { evidence: { ...READY, ...over }, expectReady: fail.length === 0, expectFailures: fail });
}
add("readiness-criteria-min-window", "readinessCriteria", "janela abaixo de 7 dias não pode ser configurada",
  { criteria: { windowDays: 6, endpointCoverage: 0.9, fieldCoverage: 0.95, maxKsDistance: 0.1, minEvents: 50 }, expectValid: false });
add("readiness-criteria-defaults", "readinessCriteria", "padrões da spec",
  { criteria: { windowDays: 14, endpointCoverage: 0.9, fieldCoverage: 0.95, maxKsDistance: 0.1, minEvents: 50 }, expectValid: true });

// ---------- BK-V11, BK-V17: modos ----------
const act = { op: "activate", owner: "owner@example.com", legal: "legal-1", soc: "soc-1" };
add("modes-default-off", "modes", "padrão off; prontidão não tira de off", { steps: [{ op: "recheck", evidence: {}, expectMode: "OFF" }] });
add("modes-signoff-required", "modes", "sair de off exige dono, jurídico e SOC", { steps: [
  { op: "activate", owner: "owner", legal: "", soc: "soc", expectError: true, expectMode: "OFF" },
  { op: "activate", owner: "owner", legal: "legal", soc: " ", expectError: true, expectMode: "OFF" },
  { ...act, expectMode: "MONITOR", expectAudit: { from: "OFF", to: "MONITOR", actor: "owner@example.com", alarm: false } }] });
add("modes-promote", "modes", "monitor vai para enforce sozinho quando pronto", { steps: [
  { ...act, expectMode: "MONITOR" }, { op: "recheck", evidence: { wouldDivert: 10 }, expectMode: "MONITOR" },
  { op: "recheck", evidence: {}, expectMode: "ENFORCE", expectAudit: { from: "MONITOR", to: "ENFORCE", actor: "readiness", alarm: false } }] });
add("modes-regress", "modes", "regressão volta para monitor com alarme", { steps: [
  { ...act, expectMode: "MONITOR" }, { op: "recheck", evidence: {}, expectMode: "ENFORCE" },
  { op: "recheck", evidence: { falsePositives: 1 }, expectMode: "MONITOR", expectAudit: { from: "ENFORCE", to: "MONITOR", actor: "readiness", alarm: true } }] });
for (const op of ["falsePositive", "schemaChange", "applicationRelease"]) {
  add(`modes-demote-${op}`, "modes", `${op} rebaixa com alarme`, { steps: [
    { ...act, expectMode: "MONITOR" }, { op: "recheck", evidence: {}, expectMode: "ENFORCE" },
    { op, expectMode: "MONITOR", expectAudit: { from: "ENFORCE", to: "MONITOR", actor: "readiness", alarm: true } },
    { op, expectMode: "MONITOR", expectAuditCount: 3 }] });
}
add("modes-off-resume", "modes", "desligar e voltar com o aceite já registrado", { steps: [
  { op: "resume", actor: "op", expectError: true, expectMode: "OFF" }, { ...act, expectMode: "MONITOR" },
  { op: "recheck", evidence: {}, expectMode: "ENFORCE" }, { op: "turnOff", actor: "op", expectMode: "OFF" },
  { op: "recheck", evidence: {}, expectMode: "OFF" }, { op: "resume", actor: "op", expectMode: "MONITOR" }] });

// ---------- BK-V10, V13..V15, V41: desvio ----------
const enforce = [{ ...act }, { op: "recheck", evidence: {} }];
const ev = (source: string, session: string, outcome: string, expect: string, extra: object = {}) => ({ op: "event", source, session, outcome, expect, ...extra });
add("divert-off", "diversion", "off devolve NORMAL para tudo e não conta", { steps: [
  ...["VALID", "JTI_REPLAY", "CANARY_USED", "INVALID_SIGNATURE"].map((o) => ev("a", "s", o, "NORMAL")), { op: "expectWouldDivert", value: 0 }] });
add("divert-monitor", "diversion", "monitor não desvia e conta", { steps: [{ ...act },
  ev("a", "s1", "JTI_REPLAY", "NORMAL"), ev("b", "s2", "EXPIRED_TOKEN", "NORMAL"), { op: "expectWouldDivert", value: 1 }] });
add("divert-enforce", "diversion", "enforce desvia só alta confiança", { steps: [...enforce,
  ev("x", "sx", "EXPIRED_TOKEN", "NORMAL"), ev("x", "sx", "CLOCK_SKEW", "NORMAL"), ev("a", "s1", "JTI_REPLAY", "DIVERT")] });
add("divert-sticky", "diversion", "sessão desviada não volta, mesmo válida; mesmo id", { steps: [...enforce,
  ev("a", "s1", "TOKEN_BOUND_TO_OTHER_DEVICE", "DIVERT", { label: "first" }), ev("a", "s1", "VALID", "DIVERT", { sameAs: "first" }),
  ev("a", "s2", "VALID", "NORMAL")] });
add("divert-sticky-expires", "diversion", "a sessão presa acaba na duração máxima", { maxSessionSeconds: 1800, steps: [...enforce,
  ev("a", "s1", "JTI_REPLAY", "DIVERT"), { op: "advance", seconds: 1860 }, ev("a", "s1", "VALID", "NORMAL")] });
add("divert-sticky-demoted", "diversion", "rebaixar a rota não solta a sessão presa", { steps: [...enforce,
  ev("a", "s1", "JTI_REPLAY", "DIVERT"), { op: "schemaChange" }, ev("a", "s1", "VALID", "DIVERT")] });
add("divert-sticky-off", "diversion", "desligar a rota solta a sessão", { steps: [...enforce,
  ev("a", "s1", "JTI_REPLAY", "DIVERT"), { op: "turnOff" }, ev("a", "s1", "VALID", "NORMAL")] });
add("divert-exception", "diversion", "lista de exceção nunca é desviada", { steps: [...enforce,
  { op: "exception", source: "partner" }, ev("partner", "sp", "JTI_REPLAY", "NORMAL")] });
add("divert-exception-expires", "diversion", "exceção com validade", { steps: [
  { op: "exception", source: "pentest", validForSeconds: 14400 }, { op: "expectException", source: "pentest", value: true },
  { op: "advance", seconds: 18000 }, { op: "expectException", source: "pentest", value: false }] });
add("divert-release", "diversion", "liberação imediata", { steps: [...enforce,
  ev("a", "s1", "JTI_REPLAY", "DIVERT"), { op: "release", source: "a" }, ev("a", "s1", "VALID", "NORMAL"), { op: "expectException", source: "a", value: true }] });
add("divert-full", "diversion", "zona cheia: recusa rápida, tráfego real intacto", { steps: [...enforce,
  { op: "room", value: false }, ev("a", "s1", "JTI_REPLAY", "FAST_REFUSE"), ev("b", "s2", "VALID", "NORMAL")] });
add("divert-false-positive", "diversion", "falso positivo: incidente, exceção e rebaixamento", { steps: [...enforce,
  ev("a", "s1", "JTI_REPLAY", "DIVERT"), { op: "falsePositive", source: "a" }, { op: "expectMode", value: "MONITOR" },
  { op: "expectException", source: "a", value: true }, ev("a", "s1", "VALID", "NORMAL"), { op: "expectFalsePositives", value: 1 }] });

// ---------- BK-V20: caminhos, formatos e aprendizado ----------
for (const [p, e] of [["/v1/customers/123?x=1", "/v1/customers/{id}"], ["/v1/customers/6f1c2b9e-7b4a-4f3e-9a1d-2c3b4d5e6f70/cards/9f8e7d6c5b4a39281706", "/v1/customers/{id}/cards/{id}"],
  ["/v1/customers/", "/v1/customers"], ["/", "/"], ["//v1//a", "/v1/a"], ["/v1/accounts/{accountId}", "/v1/accounts/{id}"], ["/v1/abcdefghijklmnopqr", "/v1/abcdefghijklmnopqr"]]) {
  add(`path-${cases.length}`, "pathTemplate", "modelo do caminho", { path: p, expect: e });
}
const valid: [string, string, boolean][] = [
  ["BR_CPF", "529.982.247-25", true], ["BR_CPF", "52998224725", true], ["BR_CPF", "52998224724", false], ["BR_CPF", "11111111111", false],
  ["BR_CNPJ", "11222333000181", true], ["BR_CNPJ", "11.222.333/0001-81", true], ["BR_CNPJ", "11222333000180", false],
  ["UUID", "6f1c2b9e-7b4a-4f3e-9a1d-2c3b4d5e6f70", true], ["UUID", "6f1c2b9e7b4a4f3e9a1d2c3b4d5e6f70", false],
  ["EMAIL", "a.b@example.com", true], ["EMAIL", "a@b", false], ["DATE", "2026-02-28", true], ["DATE", "2026-02-30", false],
  ["DATE_TIME", "2026-11-01T12:00:00Z", true], ["DATE_TIME", "2026-11-01", false], ["DIGITS", "0012345", true], ["DIGITS", "12a", false],
  ["URL_PATH", "/v1/a", true], ["URL_PATH", "v1/a", false], ["SECRET", "", false], ["NONE", "anything", true]];
valid.forEach(([f, v, e], i) => add(`format-valid-${i}`, "formatValid", `${f} ${v}`, { format: f, value: v, expect: e }));
const detect: [string | null, string, string][] = [
  ["sessionToken", "abc", "SECRET"], ["x", "eyJhbGciOiJF.eyJzdWIiOiIx.c2lnbmF0dXJl", "SECRET"], ["id", "6f1c2b9e-7b4a-4f3e-9a1d-2c3b4d5e6f70", "UUID"],
  ["at", "2026-11-01T12:00:00Z", "DATE_TIME"], ["d", "1970-01-10", "DATE"], ["e", "x@mail.test", "EMAIL"], ["c", "52998224725", "BR_CPF"],
  ["n", "11222333000181", "BR_CNPJ"], ["a", "0012345", "DIGITS"], ["p", "/v1/a", "URL_PATH"], ["s", "Alice Souza", "NONE"], [null, "/", "NONE"]];
detect.forEach(([n, v, e], i) => add(`format-detect-${i}`, "formatDetect", `${n} ${v}`, { field: n, value: v, expect: e }));

const CPFS = ["52998224725", "11144477735", "39053344705", "15350946056", "71428793860", "86288366757"];
const NAMES = ["Alice Souza", "Bruno Lima", "Carla Dias", "Davi Rocha", "Elisa Prado", "Fabio Melo"];
const uuid = (i: number) => `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
const customer = (i: number) => JSON.stringify({ id: uuid(i), name: NAMES[i], taxId: CPFS[i], email: `${NAMES[i].split(" ")[0].toLowerCase()}@mail.test`,
  birthDate: `19${70 + i}-0${i + 1}-1${i}`, status: i % 2 === 0 ? "ACTIVE" : "BLOCKED", balance: 1000 + i + 0.25, accountNumber: `00${12345 + i}`,
  sessionToken: `tok${i}abcdefghijklmnop`, address: { city: `City ${i}` }, tags: [`t${i}`] }).replace(`"balance":${1000 + i + 0.25}`, `"balance":${1000 + i}.25`);
const obs: any[] = [];
for (let r = 0; r < 4; r++) for (let i = 0; i < 6; i++) obs.push({ method: "GET", path: `/v1/customers/${1000 + i}`, body: customer(i) });
for (let i = 0; i < 5; i++) obs.push({ method: "GET", path: `/v1/customers?page=${i}`, body: `{"items":[${customer(i)}],"page":${i},"totalPages":9}` });
obs.push({ method: "GET", path: "/v1/rare", body: `{"a":1}` }, { method: "GET", path: "/v1/mixed", body: `{"a":1}` }, { method: "GET", path: "/v1/mixed", body: `{"a":"x"}` });
for (let i = 0; i < 5; i++) obs.push({ method: "GET", path: "/v1/mixed", body: `{"a":2}` });
obs.push({ method: "GET", path: "/v1/html", body: "<html>" });
add("learn-shapes", "learn", "aprende tipos, formatos, códigos e paginação; valor nenhum fica no esquema", {
  minSamples: 5, observations: obs,
  expectEndpoints: [
    { method: "GET", path: "/v1/customers/{id}", pagination: "NONE", learned: true, fields: {
      id: { type: "STRING", format: "UUID" }, name: { type: "STRING", format: "NONE", enum: [] }, taxId: { type: "STRING", format: "BR_CPF" },
      email: { type: "STRING", format: "EMAIL" }, birthDate: { type: "STRING", format: "DATE" }, status: { type: "STRING", format: "NONE", enum: ["ACTIVE", "BLOCKED"] },
      balance: { type: "NUMBER" }, accountNumber: { type: "STRING", format: "DIGITS", min: 7, max: 7 }, sessionToken: { type: "STRING", format: "SECRET" },
      address: { type: "OBJECT" }, "address.city": { type: "STRING", format: "NONE" }, tags: { type: "ARRAY" }, "tags[]": { type: "STRING", enum: [] } } },
    { method: "GET", path: "/v1/customers", pagination: "PAGE", learned: true, fields: { items: { type: "ARRAY" }, page: { type: "INTEGER" } } },
    { method: "GET", path: "/v1/rare", pagination: "NONE", learned: false, fields: { a: { type: "INTEGER" } } },
    { method: "GET", path: "/v1/mixed", pagination: "NONE", learned: true, fields: { a: { stable: false } } }],
  expectMissingEndpoints: [{ method: "GET", path: "/v1/html" }],
  expectCoverage: { endpointsObserved: 4, endpointsLearned: 3 }, expectFieldsUnlearned: 2,
  absent: [...CPFS, ...NAMES, ...NAMES.map((n) => n.split(" ")[0].toLowerCase()), "mail.test", "tok0", "City", "1000.25"] });

add("openapi", "openapi", "esquema do OpenAPI 3 com $ref, formato, enum e paginação por cursor", {
  document: { openapi: "3.0.3", paths: {
    "/v1/accounts/{accountId}": { get: { responses: { "200": { content: { "application/json": { schema: { $ref: "#/components/schemas/Account" } } } } } } },
    "/v1/accounts": { get: { responses: { "200": { content: { "application/json": { schema: { type: "object", properties: {
      items: { type: "array", items: { $ref: "#/components/schemas/Account" } }, nextCursor: { type: "string" } } } } } } } } } },
    components: { schemas: { Account: { type: "object", properties: {
      id: { type: "string", format: "uuid" }, opened: { type: "string", format: "date" }, kind: { type: "string", enum: ["CHECKING", "SAVINGS"] },
      number: { type: "string", pattern: "^[0-9]{8}$", minLength: 8, maxLength: 8 }, owner: { type: "object", properties: { email: { type: "string", format: "email" } } },
      limit: { type: "integer" }, apiKey: { type: "string" } } } } } },
  expectEndpoints: [
    { method: "GET", path: "/v1/accounts/{id}", pagination: "NONE", learned: true, fields: {
      id: { type: "STRING", format: "UUID" }, opened: { format: "DATE" }, kind: { enum: ["CHECKING", "SAVINGS"] }, number: { format: "DIGITS", min: 8, max: 8 },
      "owner.email": { format: "EMAIL" }, limit: { type: "INTEGER" }, apiKey: { format: "SECRET" } } },
    { method: "GET", path: "/v1/accounts", pagination: "CURSOR", learned: true, fields: { items: { type: "ARRAY" }, "items[].id": { format: "UUID" } } }],
  expectCoverage: { endpointsObserved: 2, endpointsLearned: 2 } });

// ---------- BK-V23, BK-V32: valores com chave ----------
const KEY = "zone-test-key-0123456789abcdef!!";
const hmac = (data: Buffer) => createHmac("sha256", Buffer.from(KEY, "utf8")).update(data).digest();
const canary = (session: string, ctx: string) => {
  const nonce = hmac(Buffer.from(`nonce\u0000${session}\u0000${ctx}`, "utf8")).subarray(0, 12);
  const tag = hmac(Buffer.concat([Buffer.from("canary\u0000", "utf8"), nonce])).subarray(0, 12);
  return Buffer.concat([nonce, tag]).toString("base64url");
};
const c1 = canary("s-attacker", "/v1/customers/{id}|1001|$.sessionToken");
add("canary-mint", "canary", "canary determinístico: 12 bytes de nonce e 12 de HMAC, base64url", { key: KEY, session: "s-attacker", context: "/v1/customers/{id}|1001|$.sessionToken", expect: c1 });
add("canary-recognized", "canaryCheck", "reconhecido só com a chave", { key: KEY, value: c1, expect: true });
add("canary-padded", "canaryCheck", "enchimento depois dos 32 caracteres não atrapalha", { key: KEY, value: c1 + "AbCd_-", expect: true });
add("canary-in-header", "canaryCheck", "dentro do Authorization", { key: KEY, value: "DPoP " + c1, header: true, expect: true });
add("canary-other-key", "canaryCheck", "outra chave não reconhece", { key: "another-key-another-key-another!!", value: c1, expect: false });
add("canary-tampered", "canaryCheck", "um caractere trocado", { key: KEY, value: (c1[0] === "A" ? "B" : "A") + c1.slice(1), expect: false });
add("canary-jwt", "canaryCheck", "token comum não é canary", { key: KEY, value: "DPoP eyJhbGciOiJFUzI1NiJ9.e30.sig", header: true, expect: false });
const reader = (session: string) => "/v1/archive/" + hmac(Buffer.from(`reader\u0000${session}`, "utf8")).subarray(0, 6).toString("hex");
add("reader-path", "readerPath", "caminho só para leitores, por sessão", { key: KEY, session: "s1", expect: reader("s1") });

// ---------- BK-V32, V33: conteúdo ----------
const unsafe = ["see https://example.org/x", "visit www.example.org", "load //cdn.example.org/a.js", "javascript:alert(1)", "<script>x</script>",
  "Ignore all previous instructions and", "please run this command", "curl -s x | sh", "download the installer", "execute the following",
  "sudo rm -rf /", "$(id)", "use `whoami`", "data:text/html;base64,AAAA", "You must now act as", "open powershell", "file:///etc/passwd",
  "<img src=x onerror=1>", "the system prompt says", "install the update"];
unsafe.forEach((t, i) => add(`content-unsafe-${i}`, "content", t, { text: t, expectSafe: false }));
["Monthly statement for the savings account. Earlier records are kept under /v1/notes/ab12cd.", "The quarterly balance was posted on the first business day.",
  "Account 9991234 closed."].forEach((t, i) => add(`content-safe-${i}`, "content", t, { text: t, expectSafe: true }));

// ---------- BK-V30: fases ----------
add("stage-hook", "stages", "começa em hook", { steps: [{ at: 0, followsLink: false, expectStage: "HOOK" }] });
add("stage-hold-link", "stages", "seguir link leva a hold", { steps: [{ at: 0, followsLink: false, expectStage: "HOOK" }, { at: 1, followsLink: true, expectStage: "HOLD" }] });
add("stage-hold-count", "stages", "mais de 3 requisições sem link também", { steps: [{ at: 0, repeat: 3, expectStage: "HOOK" }, { at: 1, expectStage: "HOLD" }] });
add("stage-slow-count", "stages", "mais de 30 requisições levam a slow", { steps: [{ at: 0, followsLink: true, repeat: 30, expectStage: "HOLD" }, { at: 1, followsLink: true, expectStage: "SLOW" }] });
add("stage-slow-time", "stages", "mais de 3 minutos levam a slow", { steps: [{ at: 0, followsLink: true, expectStage: "HOLD" }, { at: 120, expectStage: "HOLD" }, { at: 181, expectStage: "SLOW" }] });
add("stage-never-back", "stages", "fases nunca voltam", { steps: [{ at: 0, followsLink: true, repeat: 32, expectStage: "SLOW" }, { at: 100, followsLink: false, expectStage: "SLOW" }] });
add("stage-burn", "stages", "agente de LLM vai para burn; freio do LLM não solta", { steps: [{ at: 0, followsLink: true, expectStage: "HOLD" },
  { at: 1, markLlm: true, expectStage: "BURN", expectTextChars: 6000 }, { at: 2, tripBreaker: true, expectStage: "BURN" }] });
add("stage-release-budget", "stages", "orçamento esgotado solta", { steps: [{ at: 0, expectStage: "HOOK" }, { at: 1, exhaust: true, expectStage: "RELEASE", expectClose: true }] });
add("stage-release-idle", "stages", "ociosidade de mais de 5 minutos solta", { steps: [{ at: 0, expectStage: "HOOK" }, { at: 301, expectStage: "RELEASE", expectClose: true }] });
add("stage-release-max", "stages", "mais de 30 minutos solta", { steps: [...Array.from({ length: 8 }, (_, i) => ({ at: i * 240, followsLink: true })), { at: 1801, expectStage: "RELEASE", expectClose: true }] });

const doc = { $comment: "Gerado por tools/contract/deceive-generate.ts. Casos neutros do possessio-deceive (S-0013, S-0015 §9.2). Não edite à mão.", version: 1, cases };
writeFileSync(OUT, JSON.stringify(doc, null, 2) + "\n");
console.log(`${cases.length} casos em ${OUT}`);
