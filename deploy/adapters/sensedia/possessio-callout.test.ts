// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// bun test deploy/adapters/sensedia
import { expect, test } from "bun:test";
const c = require("./possessio-callout.js");

test("monta o /v1/check com cabeçalhos em listas e o certificado em tls", () => {
  const out = JSON.parse(c.possessioBuildCheck({
    requestId: "r1", method: "POST", path: "/v1/accounts?page=2", host: "api.example.com",
    headers: { Authorization: "DPoP t", DPoP: "p", "X-Forwarded-Client-Cert": "Hash=00", cookie: ["a=1", "b=2"] },
    clientCertSha256: "ab".repeat(32),
  }));
  expect(out.method).toBe("POST");
  expect(out.path).toBe("/v1/accounts?page=2");
  expect(out.authority).toBe("api.example.com");
  expect(out.headers.authorization).toEqual(["DPoP t"]);
  expect(out.headers.dpop).toEqual(["p"]);
  expect(out.headers.cookie).toEqual(["a=1", "b=2"]);
  // "tls" sempre presente: o XFCC do cliente em headers é descartado pelo adaptador
  expect(out.tls).toEqual({ clientCertSha256: "ab".repeat(32) });
});

test("sem certificado, tls vazio mesmo assim", () => {
  const out = JSON.parse(c.possessioBuildCheck({ method: "GET", path: "/", headers: {} }));
  expect(out.tls).toEqual({});
});

test("não decide: repassa cada veredito", () => {
  const allow = { decision: "allow", status: 200, mode: "enforce",
    upstream: { set: { "possessio-context": "eyJ" }, remove: ["possessio-context", "x-possessio-user"] }, response: { headers: {}, body: null } };
  expect(c.possessioApplyVerdict(200, JSON.stringify(allow))).toEqual({ action: "forward", set: allow.upstream.set, remove: allow.upstream.remove });
  for (const [status, headers, body] of [[401, { "www-authenticate": "DPoP" }, '{"error":"invalid_token"}'], [403, {}, '{"error":"forbidden"}'],
    [503, { "retry-after": "5" }, '{"error":"temporarily_unavailable"}'], [404, {}, null]] as const) {
    const r = c.possessioApplyVerdict(200, JSON.stringify({ decision: "deny", status, mode: "monitor", response: { headers, body } }));
    expect(r.action).toBe("respond");
    expect(r.status).toBe(status);
    expect(r.body).toBe(body);
    for (const [k, v] of Object.entries(headers)) expect(r.headers[k]).toBe(v);
  }
  const mon = c.possessioApplyVerdict(200, JSON.stringify({ decision: "monitor-allow", status: 200, reason: "unavailable.REPLAY",
    upstream: { set: { "possessio-context": "m" }, remove: [] } }));
  expect(mon.action).toBe("forward");
});

test("falha até o gate é 503", () => {
  for (const [s, b] of [[500, "{}"], [400, '{"error":"invalid_request"}'], [200, "lixo"], [200, '{"decision":"allow"}'], [0, undefined]] as const) {
    expect(c.possessioApplyVerdict(s, b as any)).toEqual(c.POSSESSIO_UNAVAILABLE);
  }
});

 test("gateway certificate fields remain separate from client headers", () => {
 const pem = "synthetic gateway certificate";
 const hash = "ab".repeat(32);
 const out = JSON.parse(c.possessioBuildCheck({method:"GET", path:"/", headers:{"Client-Cert":":synthetic-client:","X-Forwarded-Client-Cert":"Hash=synthetic-client"}, clientCertificate:pem, clientCertSha256:hash}));
 expect(out.tls).toEqual({clientCertificate:pem, clientCertSha256:hash});
 const without = JSON.parse(c.possessioBuildCheck({method:"GET", path:"/", headers:{"Client-Cert":pem}}));
 expect(without.tls).toEqual({});
 });
