// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Núcleo do callout HTTP do Possessio para gateways que só chamam serviços externos (Sensedia, 6C): monta o
// JSON de POST /v1/check e interpreta a resposta. Sem dependência de plataforma, em ES5, para caber no motor
// JavaScript do interceptor. Não decide: repassa o veredito do gate, e qualquer falha até o gate é 503.
//
// O gateway não lê DPoP: manda método, URI, todos os cabeçalhos do cliente (Authorization e DPoP incluídos) e,
// no campo "tls", o certificado do cliente que ele mesmo validou (PEM url-encoded ou SHA-256 hex). Com "tls"
// presente, o adaptador descarta XFCC e cabeçalho de certificado vindos do cliente. Só o PEM vira o Client-Cert da
// RFC 9440, a fonte padrão do gate (S-0062); com só o SHA-256, a fonte do gate tem de ser xfcc, ou o pedido chega
// sem certificado e o token preso a certificado é recusado.

var POSSESSIO_UNAVAILABLE = {
  action: "respond",
  status: 503,
  headers: { "content-type": "application/json", "retry-after": "5" },
  body: '{"error":"temporarily_unavailable","reason":"unavailable.GATE"}'
};

// req: { requestId, method, path (com query), host, headers: {nome: valor | [valores]},
//        clientCertificate (PEM, opcional), clientCertSha256 (hex, opcional) }
function possessioBuildCheck(req) {
  var headers = {};
  for (var k in req.headers) {
    if (!Object.prototype.hasOwnProperty.call(req.headers, k)) continue;
    var v = req.headers[k];
    var name = String(k).toLowerCase();
    var list = Object.prototype.toString.call(v) === "[object Array]" ? v : [v];
    headers[name] = (headers[name] || []).concat(list.map(String));
  }
  var tls = {};
  if (req.clientCertificate) tls.clientCertificate = String(req.clientCertificate);
  if (req.clientCertSha256) tls.clientCertSha256 = String(req.clientCertSha256);
  var out = { method: String(req.method), path: String(req.path), authority: req.host ? String(req.host) : null,
              headers: headers, tls: tls };
  if (req.requestId) out.requestId = String(req.requestId);
  return JSON.stringify(out);
}

// status: status HTTP da resposta do adaptador; body: texto. Devolve
//   { action: "forward", remove: [...], set: {...} }  ou  { action: "respond", status, headers, body }
function possessioApplyVerdict(status, body) {
  if (status !== 200 || typeof body !== "string") return POSSESSIO_UNAVAILABLE;
  var v;
  try { v = JSON.parse(body); } catch (e) { return POSSESSIO_UNAVAILABLE; }
  if (!v || typeof v.decision !== "string" || typeof v.status !== "number") return POSSESSIO_UNAVAILABLE;
  if (v.decision === "allow" || v.decision === "monitor-allow") {
    var up = v.upstream || {};
    return { action: "forward", remove: up.remove || [], set: up.set || {} };
  }
  var resp = v.response || {};
  var headers = {};
  for (var h in resp.headers || {}) headers[h] = resp.headers[h];
  var b = typeof resp.body === "string" && resp.body !== "" ? resp.body : null;
  if (b !== null) headers["content-type"] = "application/json";
  return { action: "respond", status: v.status, headers: headers, body: b };
}

if (typeof module !== "undefined") {
  module.exports = { possessioBuildCheck: possessioBuildCheck, possessioApplyVerdict: possessioApplyVerdict,
                     POSSESSIO_UNAVAILABLE: POSSESSIO_UNAVAILABLE };
}
