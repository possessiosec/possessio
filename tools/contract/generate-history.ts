#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/contract/device-history-cases.json: casos neutros de linguagem da história do aparelho
// (spec/suite/device-history.md, BK-DH01..DH20, BK-EV01..EV08). Tudo aqui é calculado com o node:crypto e
// com as regras do texto da spec, nunca com a implementação Go: pseudônimos, normalização de caminho, faixas de
// tamanho, validação de entrada, gatilhos, retenção, pacotes de evidência, envelope do cofre, concessões e máscara de cabeçalhos de credencial.
// Uso: bun tools/contract/generate-history.ts
import { createCipheriv, createHash, createHmac, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "../..");
const OUT = join(ROOT, "spec/contract/device-history-cases.json");

const b64u = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");
const fill = (n: number, c: number) => Buffer.alloc(n, c);

// ---------------------------------------------------------------- chaves só de teste (sementes públicas)
const PSEUDO = { kid: "test-1", key: b64u(fill(32, 0x48)) };
const PSEUDO_OLD = { kid: "test-0", key: b64u(fill(32, 0x47)) };
const SIGN_SEED = fill(32, 0x53);
const SIGN_KID = "hist-test";
const VAULT = { kid: "vault-test", key: b64u(fill(32, 0x56)) };

const edPriv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), SIGN_SEED]), format: "der", type: "pkcs8" });
const edPub = createPublicKey(edPriv).export({ format: "der", type: "spki" }).subarray(12);
const OTHER_SEED = fill(32, 0x4f);
const otherPriv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), OTHER_SEED]), format: "der", type: "pkcs8" });

// ---------------------------------------------------------------- pseudônimos (§3)
function pseudonym(key: string, kid: string, kind: string, value: string): string {
  const mac = createHmac("sha256", Buffer.from(key, "base64url")).update(Buffer.concat([Buffer.from("possessio-history/1\0" + kind + "\0"), Buffer.from(value)])).digest();
  return `h1.${kid}.${b64u(mac.subarray(0, 16))}`;
}
const pseudonyms = [
  ["device", "dev-0001"], ["device", "dev-0002"], ["cert", "q8F0yL3pQyE4m7ZkM2w9R1v5c6xA0bZ8n4s2t1u7k3E"], ["key", "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"],
  ["account", "c3ViLWhhc2gtZXhhbXBsZQ"], ["ip", "192.0.2.10"], ["ip", "2001:db8::1"], ["session", "h1.test-1.AAAAAAAAAAAAAAAAAAAAAA|17"],
  ["device", ""], ["device", "ação-ü"],
].flatMap(([kind, value]) => [PSEUDO, PSEUDO_OLD].map((k) => ({ kid: k.kid, key: k.key, kind, value, expect: pseudonym(k.key, k.kid, kind, value) })));

// ---------------------------------------------------------------- caminho (§1.1)
const SEG = /^[A-Za-z][A-Za-z0-9_.~-]{0,31}$/;
const NAME = /^[A-Za-z0-9_.\[\]-]{1,64}$/;
function keepSegment(s: string): boolean {
  if (!SEG.test(s)) return false;
  if (s.length >= 8 && /^[0-9A-Fa-f]+$/.test(s)) return false;
  if (/[0-9]/.test(s) && s.length >= 6) return false;
  return true;
}
function normalizePath(path: string, names: string[]): string {
  let out: string[] = ["#"];
  if (path.startsWith("/")) {
    const segs = path.slice(1).split("/");
    out = [];
    for (let i = 0; i < segs.length; i++) {
      if (i === 32) { out.push("#"); break; }
      const s = segs[i];
      out.push(s === "" ? "" : keepSegment(s) ? s : "#");
    }
  }
  const set = new Set<string>();
  for (const n of names) set.add(NAME.test(n) ? n : "#");
  let sorted = [...set].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).slice(0, 16);
  const compose = () => "/" + out.join("/") + (sorted.length ? ` ?${sorted.join(",")}` : "");
  // no máximo 512 bytes: saem nomes do fim, depois segmentos do fim, e o último que fica vira "#"
  while (compose().length > 512 && sorted.length > 0) sorted = sorted.slice(0, -1);
  while (compose().length > 512 && out.length > 1) { out = out.slice(0, -1); out[out.length - 1] = "#"; }
  return compose();
}
const pathInputs: [string, string[]][] = [
  ["/v1/accounts/12345/statement", ["from", "to"]], ["/v1/accounts/abc/statement", []], ["/v1/users/joao.silva@example.com/profile", []],
  ["/v1/orders/3fa85f64-5717-4562-b3fc-2c963f66afa6", ["expand"]], ["/v1/files/deadbeef", []], ["/v1/files/DEADBEEFCAFE", []],
  ["/static/app.js", []], ["/v2/x7", []], ["/v2/abc123", []], ["/v2/ab12", []], ["/", []], ["", []], ["relative/path", []],
  ["/a//b/", []], ["/conta/%2e%2e/admin", []], ["/conta/transferir", ["valor", "destino", "valor", "token=abc", "a b", "x".repeat(65)]],
  ["/" + Array.from({ length: 40 }, (_, i) => "s" + String.fromCharCode(97 + (i % 26))).join("/"), []],
  ["/q", Array.from({ length: 20 }, (_, i) => "p" + String(i).padStart(2, "0"))], ["/#/x", []], ["/Customer_Info/v1.2", []],
  ["/" + Array.from({ length: 31 }, (_, i) => "segment" + String.fromCharCode(97 + (i % 26)).repeat(20)).join("/"), Array.from({ length: 16 }, (_, i) => "name" + String.fromCharCode(97 + i).repeat(50))],
  ["/a", Array.from({ length: 16 }, (_, i) => "n" + String.fromCharCode(97 + i).repeat(60))],
];
const paths = pathInputs.map(([path, params]) => ({ path, params, expect: normalizePath(path, params) }));
// idempotência (BK-DH02): a saída normalizada de novo não muda
for (const c of [...paths]) {
  const [p, q] = c.expect.includes(" ?") ? c.expect.split(" ?") : [c.expect, ""];
  const names = q ? q.split(",") : [];
  if (normalizePath(p, names) !== c.expect) throw new Error("not idempotent: " + c.path);
}

// ---------------------------------------------------------------- faixas (§1.2)
const band = (n: number) => (n < 0 ? "" : n === 0 ? "0" : n < 1024 ? "<1K" : n < 10240 ? "<10K" : n < 102400 ? "<100K" : n < 1048576 ? "<1M" : ">=1M");
const bands = [-1, 0, 1, 1023, 1024, 10239, 10240, 102399, 102400, 1048575, 1048576, 1 << 30].map((bytes) => ({ bytes, expect: band(bytes) }));

// ---------------------------------------------------------------- validação de entrada (BK-DH01, BK-DH02)
const P = (kind: string, v: string) => pseudonym(PSEUDO.key, PSEUDO.kid, kind, v);
const HASH = b64u(createHash("sha256").update("x").digest());
const good: Record<string, unknown> = {
  at: "2026-12-01T10:00:00.123Z", method: "POST", route: "conta-transferir", path: "/conta/# ?destino,valor", status: 403, decision: "deny",
  reason: "binding.MISMATCH", mode: "enforce", flow_level: "high", flow_reason: "flow.missing_prerequisite", waf_rules: "942100,949110",
  waf_mode: "enforce", waf_block: true, divert: false, latency_ms: 12, req_size: "<1K", resp_size: "<10K", dev: P("device", "dev-0001"),
  cert: P("cert", "c"), dkey: P("key", "k"), acct: P("account", "a"), ip: P("ip", "192.0.2.10"), ses: P("session", "s"), dl_seq: 41,
  dl_hash: HASH, sprev: HASH,
};
const entries: { name: string; fields: Record<string, unknown>; expect: string }[] = [
  { name: "complete entry", fields: good, expect: "ok" },
  { name: "minimal entry (WAF interrupted before the gate)", fields: { at: good.at, method: "GET", status: 403, waf_rules: "949110", waf_mode: "enforce", waf_block: true, ip: good.ip, sprev: "" }, expect: "ok" },
];
const bad = (name: string, k: string, v: unknown, reason: string) => entries.push({ name, fields: { ...good, [k]: v }, expect: reason });
bad("a body field", "body", "{\"senha\":\"123\"}", "unknown_field:body");
bad("a header value", "authorization", "DPoP eyJ...", "unknown_field:authorization");
bad("a raw device id", "device_id", "dev-0001", "unknown_field:device_id");
bad("a token in the reason", "reason", "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.sig", "bad_value:reason");
bad("a query value in the path", "path", "/conta?valor=1000", "bad_value:path");
bad("an unnormalized path", "path", "/v1/accounts/12345", "bad_value:path");
bad("a raw address", "ip", "192.0.2.10", "bad_value:ip");
bad("a raw device id where the pseudonym goes", "dev", "dev-0001", "bad_value:dev");
bad("a method with spaces", "method", "GET /x", "bad_value:method");
bad("a status out of range", "status", 1000, "bad_value:status");
bad("a status as text", "status", "200", "bad_value:status");
bad("an exact size", "req_size", "1234", "bad_value:req_size");
bad("too many WAF rules", "waf_rules", Array.from({ length: 17 }, (_, i) => String(942100 + i)).join(","), "bad_value:waf_rules");
bad("a WAF rule with text", "waf_rules", "942100 (sqli: ' or 1=1)", "bad_value:waf_rules");
bad("a latency out of range", "latency_ms", 600001, "bad_value:latency_ms");
bad("a flow level outside the list", "flow_level", "critical", "bad_value:flow_level");
bad("a decision outside the list", "decision", "maybe", "bad_value:decision");
bad("a bad anchor", "dl_hash", "not-a-hash", "bad_value:dl_hash");
bad("a boolean as text", "divert", "true", "bad_value:divert");
bad("a long route", "route", "r".repeat(65), "bad_value:route");
entries.push({ name: "no time", fields: { method: "GET", status: 200, ip: good.ip, sprev: "" }, expect: "missing:at" });
entries.push({ name: "no subject", fields: { at: good.at, method: "GET", status: 200, sprev: "" }, expect: "missing:subject" });

// ---------------------------------------------------------------- gatilhos (BK-DH12)
const triggers = [
  { entry: { flow_level: "high" }, expect: ["flow_high"] },
  { entry: { flow_level: "medium" }, expect: [] },
  { entry: { waf_block: true, waf_mode: "enforce" }, expect: ["waf_block"] },
  { entry: { waf_block: true, waf_mode: "monitor" }, expect: [] },
  { entry: { waf_block: false, waf_mode: "enforce" }, expect: [] },
  { entry: { divert: true }, expect: ["divert"] },
  { entry: { flow_level: "high", waf_block: true, waf_mode: "enforce", divert: true }, expect: ["flow_high", "waf_block", "divert"] },
  { entry: {}, expect: [] },
];

// ---------------------------------------------------------------- retenção (BK-DH08, BK-DH15)
const NOW = "2026-12-01T12:00:00Z";
const ms = (s: string) => Date.parse(s);
const iso = (t: number) => new Date(t).toISOString().replace(".000Z", "Z");
const H = 3600_000;
const ages = [0, 1, 23, 23.99, 24, 24.01, 48].map((h) => iso(ms(NOW) - h * H));
const retention = [
  { name: "memory: entries older than 24 h leave", now: NOW, retention_hours: 24, entries: ages, expect_kept: ages.filter((a) => ms(NOW) - ms(a) < 24 * H) },
  { name: "memory: a shorter window", now: NOW, retention_hours: 1, entries: ages, expect_kept: ages.filter((a) => ms(NOW) - ms(a) < 1 * H) },
];
// segmentos fechados: removidos quando a última linha é mais velha que retention_hours - 31 min
const segs = [[25, 24.5], [23.6, 23.4], [23.5, 22.99], [23, 22.6], [1, 0.6]].map(([f, l]) => ({ first: iso(ms(NOW) - f * H), last: iso(ms(NOW) - l * H) }));
const cutoff = ms(NOW) - (24 * H - 31 * 60_000);
const segRet = { name: "disk: closed segments", now: NOW, retention_hours: 24, segments: segs, expect_removed: segs.map((s, i) => (ms(s.last) < cutoff ? i : -1)).filter((i) => i >= 0) };
// nenhum segmento fechado que fica tem linha com 24 h ou mais (segmentos de no máximo 30 min, expurgo a cada minuto)
const holds = [
  { name: "holds: the 24-hour purge never removes a package", now: NOW, holds: [iso(ms(NOW) - 48 * H), iso(ms(NOW) + H), iso(ms(NOW) + 90 * 24 * H)], purge: "rolling", expect_kept: [0, 1, 2] },
  { name: "holds: the hold purge removes only after hold_until", now: NOW, holds: [iso(ms(NOW) - 48 * H), iso(ms(NOW)), iso(ms(NOW) + H)], purge: "holds", expect_kept: [2] },
];

// ---------------------------------------------------------------- pacotes de evidência (§5, BK-DH13, BK-DH14)
const hashOf = (prev: string, body: string) => b64u(createHash("sha256").update(prev + "\n" + body).digest());
const q = (s: string) => JSON.stringify(s);
const DEV = P("device", "dev-0001");
const OTHER = P("device", "dev-0002");
function trail(n: number) {
  // trilha com linhas de dois sujeitos intercaladas, como a do processo
  let prev = "possessio-audit/1:history";
  const lastBy: Record<string, string> = {};
  const lines: { subj: string; line: string; hash: string; seq: number }[] = [];
  for (let seq = 1; seq <= n; seq++) {
    const subj = seq % 3 === 0 ? OTHER : DEV;
    const sprev = lastBy[subj] ?? "";
    const at = iso(ms(NOW) - (n - seq) * 60_000).replace("Z", ".000Z");
    const body = `{"v":1,"seq":${seq},"ts":${q(at)},"type":"history.request","at":${q(at)},"method":"GET","route":"conta","path":"/conta/#/extrato","status":200,"decision":"allow","mode":"enforce","dev":${q(subj)},"sprev":${q(sprev)},"prev":${q(prev)}`;
    const h = hashOf(prev, body);
    lines.push({ subj, line: body + `,"hash":${q(h)}}`, hash: h, seq });
    lastBy[subj] = h;
    prev = h;
  }
  return lines;
}
const T = trail(9);
const devLines = T.filter((l) => l.subj === DEV).map((l) => l.line);
type Pkg = Record<string, any>;
const MSG_FIELDS = (p: Pkg) => [p.format, p.id, p.created, p.trigger.kind, p.trigger.at, p.trigger.reason, p.trigger.by, p.subject, p.session, p.hold_until, p.key, ...p.lines].join("\n");
function pkg(lines: string[], over: Partial<Pkg> = {}, key = edPriv): Pkg {
  const p: Pkg = { format: "possessio-history-evidence/1", id: "ev-test-1", created: NOW, trigger: { kind: "flow_high", at: NOW, reason: "flow.missing_prerequisite", by: "system" },
    subject: DEV, session: P("session", DEV + "|1"), hold_until: iso(ms(NOW) + 90 * 24 * H), key: SIGN_KID, lines, ...over };
  p.sig = b64u(sign(null, Buffer.from(MSG_FIELDS(p)), key));
  return p;
}
const evidence: { name: string; package: Pkg; expect: string }[] = [];
evidence.push({ name: "valid package", package: pkg(devLines), expect: "ok" });
const valid = pkg(devLines);
evidence.push({ name: "wrong format", package: { ...pkg(devLines), format: "possessio-history-evidence/2" }, expect: "format" });
evidence.push({ name: "unknown key", package: pkg(devLines, { key: "other" }), expect: "unknown_key" });
evidence.push({ name: "signature by another key", package: pkg(devLines, {}, otherPriv), expect: "signature" });
evidence.push({ name: "line edited after signing", package: { ...valid, lines: [valid.lines[0].replace('"status":200', '"status":500'), ...valid.lines.slice(1)] }, expect: "signature" });
evidence.push({ name: "hold date moved after signing", package: { ...valid, hold_until: NOW }, expect: "signature" });
evidence.push({ name: "empty", package: pkg([]), expect: "empty" });
// os casos abaixo simulam quem tem a chave de assinatura (re-assinado): a verificação das linhas ainda pega
evidence.push({ name: "edited line re-signed (hash not recomputed)", package: pkg([devLines[0].replace('"status":200', '"status":500'), ...devLines.slice(1)]), expect: "line_hash" });
{
  const body = devLines[1].slice(0, devLines[1].lastIndexOf(',"hash":')).replace('"status":200', '"status":500');
  const prev = JSON.parse(devLines[1]).prev;
  const forged = body + `,"hash":${q(hashOf(prev, body))}}`;
  evidence.push({ name: "edited and rehashed line re-signed", package: pkg([devLines[0], forged, ...devLines.slice(2)]), expect: "subject_chain" });
}
evidence.push({ name: "line that is not JSON re-signed", package: pkg([(() => { const b = '{{"v":1,"seq":1,"prev":"x"'; return b + `,"hash":${q(hashOf("x", b))}}`; })()]), expect: "line_json" });
evidence.push({ name: "line without a hash re-signed", package: pkg(['{"v":1,"seq":1,"prev":"x"}']), expect: "line_hash" });
evidence.push({ name: "deleted middle line re-signed", package: pkg([devLines[0], ...devLines.slice(2)]), expect: "subject_chain" });
evidence.push({ name: "reordered lines re-signed", package: pkg([devLines[1], devLines[0], ...devLines.slice(2)]), expect: "order" });
evidence.push({ name: "line of another subject re-signed", package: pkg([...devLines.slice(0, 2), T[2].line, ...devLines.slice(2)]), expect: "subject" });
{
  const b = `{"v":1,"seq":99,"ts":"x","type":"history.freeze","dev":${q(DEV)},"sprev":"","prev":"p"`;
  evidence.push({ name: "line of another type re-signed", package: pkg([b + `,"hash":${q(hashOf("p", b))}}`]), expect: "line_type" });
}
evidence.push({ name: "a single line", package: pkg(devLines.slice(3, 4)), expect: "ok" });

// ---------------------------------------------------------------- cofre (§7, BK-EV02, BK-EV03)
const SESSION = "ZGVjZWl2ZS1zZXNzaW9uLTAx";
const DEK = fill(32, 0x44);
function gcm(key: Buffer, nonce: Buffer, pt: Buffer, aad: Buffer): string {
  const c = createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
  return b64u(Buffer.concat([nonce, ct]));
}
const wrapAAD = (kid: string, s: string) => Buffer.from(`possessio-vault/1\0${kid}\0${s}`);
const recAAD = (s: string, seq: number, prev: string) => Buffer.from(`possessio-vault-record/1\0${s}\0${seq}\0${prev}`);
const wrapped = gcm(Buffer.from(VAULT.key, "base64url"), fill(12, 0x01), DEK, wrapAAD(VAULT.kid, SESSION));
function records(pts: string[]) {
  let prev = "possessio-vault/1:" + SESSION;
  return pts.map((pt, i) => {
    const seq = i + 1;
    const ct = gcm(DEK, fill(12, 0x10 + i), Buffer.from(pt), recAAD(SESSION, seq, prev));
    const body = `{"seq":${seq},"ts":${q(NOW)},"ct":${q(ct)},"prev":${q(prev)}`;
    const h = hashOf(prev, body);
    const line = body + `,"hash":${q(h)}}`;
    prev = h;
    return line;
  });
}
const PTS = ['{"method":"POST","target":"/v1/login","body":"user=admin&pass=\' or 1=1--"}', '{"method":"GET","target":"/v1/customers?page=2"}', '{"method":"GET","target":"/.env"}'];
const header = `{"format":"possessio-vault/1","session":${q(SESSION)},"kid":${q(VAULT.kid)},"wrapped":${q(wrapped)}}`;
const R = records(PTS);
const vault = [
  { name: "valid session", header, records: R, expect: { ok: true, plaintexts: PTS } },
  { name: "header for another session", header: header.replace(SESSION, "b3RoZXItc2Vzc2lvbi0wMg"), records: R, expect: { ok: false, reason: "unwrap" } },
  { name: "unknown key id", header: header.replace(`"kid":"${VAULT.kid}"`, '"kid":"vault-other"'), records: R, expect: { ok: false, reason: "unknown_key" } },
  { name: "record ciphertext changed", header, records: [R[0], R[1].replace(/"ct":"(.)/, (_m, c) => `"ct":"${c === "A" ? "B" : "A"}`), R[2]], expect: { ok: false, reason: "chain" } },
  { name: "record deleted", header, records: [R[0], R[2]], expect: { ok: false, reason: "chain" } },
  { name: "records swapped", header, records: [R[1], R[0], R[2]], expect: { ok: false, reason: "chain" } },
  { name: "record from another position re-chained", header, records: (() => {
      // quem não tem a chave recalcula a cadeia, mas os dados adicionais prendem seq e prev: decifrar falha
      let prev = "possessio-vault/1:" + SESSION;
      return [R[1], R[0]].map((l, i) => { const ct = JSON.parse(l).ct; const body = `{"seq":${i + 1},"ts":${q(NOW)},"ct":${q(ct)},"prev":${q(prev)}`; const h = hashOf(prev, body); prev = h; return body + `,"hash":${q(h)}}`; });
    })(), expect: { ok: false, reason: "open" } },
];

// ---------------------------------------------------------------- concessões (BK-EV04)
const G = (o: Record<string, unknown>) => ({ id: "g-1", to: "ana", by: "bruno", session: SESSION, from: NOW, until: iso(ms(NOW) + 2 * H), ...o });
const grants = [
  { name: "current grant", grant: G({}), reader: "ana", session: SESSION, now: iso(ms(NOW) + H), expect: "ok" },
  { name: "all sessions", grant: G({ session: "*" }), reader: "ana", session: "b3RoZXItc2Vzc2lvbi0wMg", now: iso(ms(NOW) + H), expect: "ok" },
  { name: "expired", grant: G({}), reader: "ana", session: SESSION, now: iso(ms(NOW) + 2 * H), expect: "expired" },
  { name: "not yet", grant: G({}), reader: "ana", session: SESSION, now: iso(ms(NOW) - 1000), expect: "not_yet" },
  { name: "another reader", grant: G({}), reader: "carla", session: SESSION, now: iso(ms(NOW) + H), expect: "reader" },
  { name: "another session", grant: G({}), reader: "ana", session: "b3RoZXItc2Vzc2lvbi0wMg", now: iso(ms(NOW) + H), expect: "scope" },
  { name: "granted to oneself", grant: G({ by: "ana" }), reader: "ana", session: SESSION, now: iso(ms(NOW) + H), expect: "self_grant" },
  { name: "longer than 8 hours", grant: G({ until: iso(ms(NOW) + 8 * H + 1000) }), reader: "ana", session: SESSION, now: iso(ms(NOW) + H), expect: "too_long" },
  { name: "exactly 8 hours", grant: G({ until: iso(ms(NOW) + 8 * H) }), reader: "ana", session: SESSION, now: iso(ms(NOW) + H), expect: "ok" },
];

// ---------------------------------------------------------------- máscara do cofre (BK-EV09)
// Só a regra fechada do §7: valor de cabeçalho de credencial (lista do texto, qualquer caixa) vira "[redacted]" e o
// nome fica; os outros valores aqui não acusam na heurística, então ficam iguais. A heurística (BK-T21) não entra aqui.
const CREDENTIAL_HEADERS = ["authorization", "proxy-authorization", "dpop", "cookie", "set-cookie", "possessio-context",
  "x-possessio-user", "x-possessio-device", "possessio-pow", "possessio-challenge-response", "possessio-pass",
  "secure-session-response", "sec-secure-session-id", "sec-session-response", "sec-session-id", "x-forwarded-client-cert", "x-client-cert", "client-cert", "client-cert-chain",
  "x-api-key", "x-csrf-token", "x-xsrf-token"];
const redactHeaders = (hs: [string, string][]) => hs.map(([k, v]) => [k, CREDENTIAL_HEADERS.includes(k.toLowerCase()) ? "[redacted]" : v]);
const plain = (n: string) => `value-${n.length}`;
const redactionIn: { name: string; headers: [string, string][] }[] = [
  { name: "every credential header keeps only its name", headers: CREDENTIAL_HEADERS.map((n) => [n, plain(n)] as [string, string]) },
  { name: "credential header names in any case", headers: [["Authorization", "opaque-1"], ["DPoP", "opaque-2"], ["Possessio-Context", "opaque-3"], ["COOKIE", "a=b"]] },
  { name: "headers with no secret are unchanged", headers: [["content-type", "application/json"], ["user-agent", "curl/8.0"], ["x-request-id", "abc-123"], ["x-possessio-mode", "enforce"]] },
  { name: "repeated credential header", headers: [["cookie", "a=1"], ["cookie", "b=2"], ["accept", "*/*"]] },
];
const redaction = redactionIn.map((c) => ({ ...c, expect: redactHeaders(c.headers) }));

const out = {
  description: "Casos da história do aparelho (spec/suite/device-history.md): pseudônimos, normalização de caminho, faixas, validação de entrada, gatilhos, retenção, pacotes de evidência, envelope do cofre, concessões e máscara de cabeçalhos de credencial do cofre. Gerado por tools/contract/generate-history.ts com node:crypto, independente da implementação.",
  testOnly: "SOMENTE TESTE: as chaves abaixo são sementes públicas e nunca podem ser usadas numa configuração real.",
  keys: { pseudonym: PSEUDO, pseudonymOld: PSEUDO_OLD, signing: { kid: SIGN_KID, seed: b64u(SIGN_SEED), public: b64u(edPub) }, vault: VAULT },
  pseudonyms, paths, bands, entries, triggers, retention, segments: segRet, holds, evidence, vault, grants, redaction,
};
writeFileSync(OUT, JSON.stringify(out, null, 2) + "\n");
console.log(`${OUT}: ${pseudonyms.length} pseudônimos, ${paths.length} caminhos, ${bands.length} faixas, ${entries.length} entradas, ${triggers.length} gatilhos, ${retention.length + 1 + holds.length} retenções, ${evidence.length} pacotes, ${vault.length} cofres, ${grants.length} concessões, ${redaction.length} máscaras`);
