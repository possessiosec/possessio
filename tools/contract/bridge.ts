#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/contract/bridge-cases.json: casos do protocolo da ponte nativa (BK-B13), que as camadas
// de React Native (TypeScript) e Flutter (Dart) rodam do mesmo jeito. Cada caso diz o que o app chama,
// a mensagem que deve chegar ao código nativo, o que o nativo responde e o que o app recebe.
// Uso: bun tools/contract/bridge.ts
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const OUT = join(import.meta.dir, "../../spec/contract/bridge-cases.json");
const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const URL = "https://api.example.com/v1/accounts";
const reply = (status: number, headers: [string, string][], body: string | null) => ({
  status,
  headers,
  bodyBase64: body === null ? null : b64(body),
});

const cases = [
  {
    id: "get-minimal",
    rule: "BK-B2",
    call: { op: "fetch", url: URL, init: {} },
    expectNative: { op: "fetch", args: { method: "GET", url: URL, headers: [], bodyBase64: null, accessToken: null } },
    nativeReply: { ok: reply(200, [["content-type", "application/json"]], '{"ok":true}') },
    expect: { ok: { status: 200, headers: { "content-type": "application/json" }, bodyText: '{"ok":true}' } },
  },
  {
    id: "method-upper-and-token-field",
    rule: "BK-B6",
    call: { op: "fetch", url: URL, init: { method: "post", headers: { Accept: "application/json" }, body: { text: '{"a":1}' }, accessToken: "token-a" } },
    expectNative: { op: "fetch", args: { method: "POST", url: URL, headers: [["accept", "application/json"]], bodyBase64: b64('{"a":1}'), accessToken: "token-a" } },
    nativeReply: { ok: reply(201, [], null) },
    expect: { ok: { status: 201, headers: {}, bodyText: "" } },
  },
  {
    id: "caller-dpop-and-authorization-dropped",
    rule: "BK-B6",
    call: { op: "fetch", url: URL, init: { headers: { DPoP: "forged", authorization: "Bearer stolen", "X-Trace": "1" } } },
    expectNative: { op: "fetch", args: { method: "GET", url: URL, headers: [["x-trace", "1"]], bodyBase64: null, accessToken: null } },
    nativeReply: { ok: reply(200, [], "") },
    expect: { ok: { status: 200, headers: {}, bodyText: "" } },
  },
  {
    id: "binary-body",
    rule: "BK-B7",
    call: { op: "fetch", url: URL, init: { method: "PUT", body: { bytesBase64: Buffer.from([0, 1, 2, 253, 254, 255]).toString("base64") } } },
    expectNative: { op: "fetch", args: { method: "PUT", url: URL, headers: [], bodyBase64: "AAEC/f7/", accessToken: null } },
    nativeReply: { ok: reply(204, [], null) },
    expect: { ok: { status: 204, headers: {}, bodyText: "" } },
  },
  {
    id: "body-too-large",
    rule: "BK-B7",
    call: { op: "fetch", url: URL, init: { method: "POST", body: { zeroBytes: 8 * 1024 * 1024 + 1 } } },
    expectNative: null,
    nativeReply: null,
    expect: { error: { code: "bodyTooLarge" } },
  },
  {
    id: "response-headers-lower-case",
    rule: "BK-B5",
    call: { op: "fetch", url: URL, init: {} },
    expectNative: { op: "fetch", args: { method: "GET", url: URL, headers: [], bodyBase64: null, accessToken: null } },
    nativeReply: { ok: reply(200, [["Content-Type", "text/plain"], ["DPoP-Nonce", "n-1"]], "olá") },
    expect: { ok: { status: 200, headers: { "content-type": "text/plain", "dpop-nonce": "n-1" }, bodyText: "olá" } },
  },
  {
    id: "native-pinning-error",
    rule: "BK-B10",
    call: { op: "fetch", url: URL, init: {} },
    expectNative: { op: "fetch", args: { method: "GET", url: URL, headers: [], bodyBase64: null, accessToken: null } },
    nativeReply: { error: { code: "pinning", host: "api.example.com" } },
    expect: { error: { code: "pinning", host: "api.example.com" } },
  },
  {
    id: "native-origin-not-allowed",
    rule: "BK-B3",
    call: { op: "fetch", url: "https://other.example.com/x", init: {} },
    expectNative: { op: "fetch", args: { method: "GET", url: "https://other.example.com/x", headers: [], bodyBase64: null, accessToken: null } },
    nativeReply: { error: { code: "originNotAllowed" } },
    expect: { error: { code: "originNotAllowed" } },
  },
  {
    id: "native-unknown-error-code",
    rule: "BK-B10",
    call: { op: "fetch", url: URL, init: {} },
    expectNative: { op: "fetch", args: { method: "GET", url: URL, headers: [], bodyBase64: null, accessToken: null } },
    nativeReply: { error: { code: "E_SOMETHING_ELSE" } },
    expect: { error: { code: "unsupported" } },
  },
  {
    id: "start-session",
    rule: "BK-B11",
    call: { op: "startSession" },
    expectNative: { op: "startSession", args: {} },
    nativeReply: { ok: { jkt: "G9ol8e9mtK3hkxTRXx85tzx5jag3GduPbyBk7I8g62c", protection: "secureEnclave" } },
    expect: { ok: { jkt: "G9ol8e9mtK3hkxTRXx85tzx5jag3GduPbyBk7I8g62c", protection: "secureEnclave" } },
  },
  {
    id: "start-session-reply-with-extra-fields-is-trimmed",
    rule: "BK-B5",
    call: { op: "startSession" },
    expectNative: { op: "startSession", args: {} },
    nativeReply: { ok: { jkt: "G9ol8e9mtK3hkxTRXx85tzx5jag3GduPbyBk7I8g62c", protection: "strongBox", d: "must-not-pass" } },
    expect: { ok: { jkt: "G9ol8e9mtK3hkxTRXx85tzx5jag3GduPbyBk7I8g62c", protection: "strongBox" } },
  },
  {
    id: "attest",
    rule: "BK-B8",
    call: { op: "attest", challenge: "cG9zc2Vzc2lvLWF0dGVzdC1jaGFsbGVuZ2UtMDAwMQ" },
    expectNative: { op: "attest", args: { challenge: "cG9zc2Vzc2lvLWF0dGVzdC1jaGFsbGVuZ2UtMDAwMQ" } },
    nativeReply: { ok: { format: "apple-appattest", clientDataHash: "L_XxO2UC4kwrDafLH3qtYPfHV_sy2RTOIppZzt2oAO0", evidence: ["AAEC"], keyId: "k1" } },
    expect: { ok: { format: "apple-appattest", clientDataHash: "L_XxO2UC4kwrDafLH3qtYPfHV_sy2RTOIppZzt2oAO0", evidence: ["AAEC"], keyId: "k1" } },
  },
  {
    id: "attest-unavailable",
    rule: "BK-B10",
    call: { op: "attest", challenge: "Y2g" },
    expectNative: { op: "attest", args: { challenge: "Y2g" } },
    nativeReply: { error: { code: "attestationUnavailable" } },
    expect: { error: { code: "attestationUnavailable" } },
  },
  {
    id: "passkey-cancelled",
    rule: "BK-B9",
    call: { op: "passkeyAuthenticate", optionsJson: '{"challenge":"Y2g","rpId":"example.com"}' },
    expectNative: { op: "passkeyAuthenticate", args: { optionsJson: '{"challenge":"Y2g","rpId":"example.com"}' } },
    nativeReply: { error: { code: "passkeyCancelled" } },
    expect: { error: { code: "passkeyCancelled" } },
  },
  {
    id: "module-missing",
    rule: "BK-B4",
    call: { op: "fetch", url: URL, init: {} },
    moduleMissing: true,
    expectNative: null,
    nativeReply: null,
    expect: { error: { code: "nativeModuleMissing" } },
  },
];

const out = {
  $comment: "Gerado por tools/contract/bridge.ts. Não edite à mão. Protocolo da ponte nativa (spec/bindings.md, BK-B13).",
  version: 1,
  errorCodes: [
    "nativeModuleMissing", "notConfigured", "originNotAllowed", "invalidUrl", "noSession", "keyLost", "pinning",
    "deviceClockSuspect", "network", "bodyTooLarge", "attestationUnavailable", "passkeyCancelled", "passkeyFailed", "unsupported",
  ],
  maxBodyBytes: 8 * 1024 * 1024,
  cases,
};
writeFileSync(OUT, JSON.stringify(out, null, 2) + "\n");
console.log(`ok: ${OUT} (${cases.length} casos)`);
