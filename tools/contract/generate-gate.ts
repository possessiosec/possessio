#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/contract/gate-cases.json: casos de contrato do gate e de toda integração que decide no
// lugar dele (BK-X30): modos, anti-downgrade, falha fechada, remoção de cabeçalhos de identidade,
// certificado vindo da borda, vínculo ao aparelho, configuração e o verificador do Possessio-Context.
// Proofs, tokens e asserções assinados aqui por WebCrypto, com o relógio fixo em NOW.
// Uso: bun tools/contract/generate-gate.ts
import { createECDH, createHash, createHmac } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "../..");
const OUT = join(ROOT, "spec/contract/gate-cases.json");
const vectors = JSON.parse(readFileSync(join(ROOT, "spec/vectors/vectors.json"), "utf8"));
const enc = new TextEncoder();
const b64u = (b: ArrayBuffer | Uint8Array) => Buffer.from(new Uint8Array(b)).toString("base64url");
const sha256 = async (s: string | Uint8Array) =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", typeof s === "string" ? enc.encode(s) : s));

type Jwk = { kty: string; crv: string; x: string; y: string; d: string };
// Chaves de exemplo só para o contrato (nunca usadas fora dele).
const DEVICE: Jwk = vectors.keys.primary;
const OTHER_DEVICE: Jwk = vectors.keys.leadingZeroX;
const IDP: Jwk = { kty: "EC", crv: "P-256", x: "8kqFcUbWzXKWxoAmWVe3F056lS-bAIYvmD-K_NFgzIs", y: "NSpNL9do2xrFc6zP_cZb7jT4ZxvYHRsrTnsVdyePmrs", d: "AcYCuSRgRd1TdOZpicp1zejsxhYYgLnFWDB6rZ29nrY" };
const GATE: Jwk = { kty: "EC", crv: "P-256", x: "uVfssYE0AM68avxtqcdEurMVeKJ11jqY9bnB6EmLb3o", y: "mk8GQ_tHOukaeOjqF7AO7IYBUzinRQS6xbjQnhbFn_M", d: "bwXN3tbhLS878SEU9rOBYn3Sn-n98XkyDJONbvkdS2A" };
const GATE_OTHER: Jwk = { kty: "EC", crv: "P-256", x: "UnaGmFewRRVVwpBAf2VbuU7rgoAeS9E8xzlGCnT0XBI", y: "1sFkdqGPdUr-iaBn-sJLcWiHWKNaFi6rYG5o1aRpb6s", d: "dj2VlDto6VN9q5snHn5K2ESHt5_S90CBj-dhfvsd0kk" };
// Aparelho com chave P-384 (S-0064): proof ES384.
const DEVICE_384: Jwk = {"kty":"EC","crv":"P-384","x":"ixJrg9Elhj8cVouG0-RAz-xmqqFmTS9fitCvrz90Okt30JT0kUwX2Wn6ArCjmabZ","y":"YfZU9PnXSV0w8MTZhjDLCAclx3JmCIHXhUTLFLMhlJvWNEyYyO6ITJMGAFTvdrkp","d":"W53MBXlihgs2k-XZUSkRchtK5RuMfB5HReNhDZYx32aM23MXsHz9yjDyVvID2TV9"};
const pub = (k: Jwk) => ({ kty: k.kty, crv: k.crv, x: k.x, y: k.y });
const jkt = async (k: Jwk) => b64u(await sha256(`{"crv":"${k.crv}","kty":"EC","x":"${k.x}","y":"${k.y}"}`));

// ECDSA determinístico (k do RFC 6979, HMAC-SHA-256 em P-256 e HMAC-SHA-384 em P-384): duas execuções do gerador
// dão o mesmo arquivo. O ponto k·G sai do ECDH do node:crypto (chave pública de k), então não há aritmética de
// curva escrita aqui.
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
const CURVES: Record<string, { n: bigint; size: number; hash: string; ecdh: string }> = {
  "P-256": { n: P256_N, size: 32, hash: "sha256", ecdh: "prime256v1" },
  "P-384": { n: P384_N, size: 48, hash: "sha384", ecdh: "secp384r1" },
};
const bigOf = (b: Uint8Array) => BigInt("0x" + (Buffer.from(b).toString("hex") || "0"));
const bytesOf = (v: bigint, len: number) => Buffer.from(v.toString(16).padStart(len * 2, "0"), "hex");
const modPow = (b: bigint, e: bigint, m: bigint) => {
  let r = 1n;
  for (b %= m; e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) r = (r * b) % m;
  return r;
};
const modInv = (a: bigint, m: bigint) => modPow(((a % m) + m) % m, m - 2n, m); // m primo
function ecdsaDet(crv: string, d: bigint, digest: Uint8Array): { r: bigint; s: bigint } {
  const { n: N, size, hash, ecdh: curveName } = CURVES[crv];
  const bits2int = (h: Uint8Array) => { const v = bigOf(h); return h.length * 8 > size * 8 ? v >> BigInt(h.length * 8 - size * 8) : v; };
  const hmac = (key: Buffer, ...parts: Uint8Array[]) => { const m = createHmac(hash, key); for (const p of parts) m.update(p); return m.digest(); };
  const x = bytesOf(d, size), h = bytesOf(bits2int(digest) % N, size);
  const hlen = hash === "sha384" ? 48 : 32;
  let V = Buffer.alloc(hlen, 1), K = Buffer.alloc(hlen, 0);
  K = hmac(K, V, Buffer.of(0), x, h); V = hmac(K, V);
  K = hmac(K, V, Buffer.of(1), x, h); V = hmac(K, V);
  const z = bits2int(digest);
  for (;;) {
    V = hmac(K, V);
    const k = bigOf(V);
    if (k >= 1n && k < N) {
      const ecdh = createECDH(curveName);
      ecdh.setPrivateKey(bytesOf(k, size));
      const r = bigOf(ecdh.getPublicKey().subarray(1, 1 + size)) % N;
      const s = (modInv(k, N) * (z + r * d)) % N;
      if (r !== 0n && s !== 0n) return { r, s };
    }
    K = hmac(K, V, Buffer.of(0)); V = hmac(K, V);
  }
}
const ecdsaP256 = (d: bigint, digest: Uint8Array) => ecdsaDet("P-256", d, digest);
const jwkD = (k: Jwk) => bigOf(Buffer.from(k.d, "base64url"));
async function sign(k: Jwk, data: string) {
  const { size, hash } = CURVES[k.crv];
  const { r, s } = ecdsaDet(k.crv, jwkD(k), createHash(hash).update(data).digest());
  return b64u(Buffer.concat([bytesOf(r, size), bytesOf(s, size)]));
}
async function jws(k: Jwk, header: Record<string, unknown>, payload: Record<string, unknown>) {
  const h = b64u(enc.encode(JSON.stringify(header)));
  const p = b64u(enc.encode(JSON.stringify(payload)));
  return `${h}.${p}.${await sign(k, `${h}.${p}`)}`;
}

const NOW = 1_800_000_000;
const DAY = 86_400;
const iso = (t: number) => new Date(t * 1000).toISOString().replace(".000Z", "Z");
const ORIGIN = "https://api.example.com";
const ISS = "https://idp.example.com/realms/apps";
const AUD = "api";
const GATE_ISS = "https://gate.internal.example.com";
const DJKT = await jkt(DEVICE);
const OJKT = await jkt(OTHER_DEVICE);
const X5T = vectors.certificate.x5tS256;
const CERT_PEM_URL = encodeURIComponent(vectors.certificate.pem);
const CERT_HEX = vectors.certificate.sha256Hex;
let counter = 0;
const nextJti = () => `gate-jti-${String(++counter).padStart(4, "0")}`;

// Access token do IdP (ES256, kid idp-1).
async function token(claims: Record<string, unknown> = {}, drop: string[] = []) {
  const c: Record<string, unknown> = { iss: ISS, aud: AUD, sub: "user-1", iat: NOW - 10, exp: NOW + 300, acr: "1", amr: ["pwd"], ...claims };
  for (const d of drop) delete c[d];
  return jws(IDP, { alg: "ES256", typ: "at+jwt", kid: "idp-1" }, c);
}
// Proof DPoP do aparelho.
async function proof(o: { key?: Jwk; alg?: string; htm?: string; htu?: string; tok?: string; payload?: Record<string, unknown> } = {}) {
  const key = o.key ?? DEVICE;
  const alg = o.alg ?? (key.crv === "P-384" ? "ES384" : "ES256");
  const p: Record<string, unknown> = { jti: o.payload?.jti ?? nextJti(), htm: o.htm ?? "GET", htu: o.htu ?? `${ORIGIN}/v1/accounts`, iat: NOW };
  if (o.tok) p.ath = b64u(await sha256(o.tok));
  return jws(key, { typ: "dpop+jwt", alg, jwk: pub(key) }, { ...p, ...(o.payload ?? {}) });
}

const JWKS = { keys: [{ ...pub(IDP), kid: "idp-1", use: "sig", alg: "ES256" }] };
const ASSERTION_KEY = { ...GATE, kid: "gate-1" };
const relaxed = (mode: string, extra: Record<string, unknown> = {}) =>
  ({ mode, owner: "team-accounts", setAt: iso(NOW - DAY), expiresAt: iso(NOW + 13 * DAY), changedBy: "maintainer@example.com", ...extra });
const route = (extra: Record<string, unknown> = {}) =>
  ({ id: "accounts", match: "/v1/accounts/**", origin: ORIGIN, backend: "accounts-api", require: "dpop", ...extra });
// Fonte do certificado: sem edge.certificateSource, o padrão é a RFC 9440; o XFCC só com a fonte xfcc (S-0062).
const XFCC_EDGE = { edge: { certificateSource: "xfcc", xfccBy: null, certificateHeader: null } };
const gateConfig = (routes: unknown[] = [route()], extra: Record<string, unknown> = {}) => ({
  gate: { issuer: GATE_ISS, assertionLifetimeSeconds: 30 },
  token: { issuer: ISS, audience: AUD, jwks: JWKS },
  dpop: { maxAgeSeconds: 300, skewSeconds: 60 },
  callers: [{ id: "edge-envoy", edge: true }, { id: "internal-gw", edge: false }],
  edge: { xfccBy: null, certificateHeader: null },
  defaultOrigin: ORIGIN,
  routes,
  ...extra,
});
const device = (o: Record<string, unknown> = {}) =>
  ({ deviceId: "device-1", subject: "user-1", registeredJkts: [DJKT], certificateX5t: null, active: true, ...o });
const fixture = (o: Record<string, unknown> = {}) => ({ now: NOW, assertionKey: ASSERTION_KEY, devices: [] as unknown[], down: [] as string[], ...o });

type Req = { caller?: string | null; method?: string; path?: string; authority?: string; headers?: Record<string, string[]> };
const req = (r: Req = {}) => ({ caller: "edge-envoy", method: "GET", path: "/v1/accounts", authority: "api.example.com", headers: {}, ...r });
const dpopHeaders = (tok: string, prf: string | null, extra: Record<string, string[]> = {}) =>
  ({ authorization: [`DPoP ${tok}`], ...(prf ? { dpop: [prf] } : {}), ...extra });
const bearer = (tok: string, extra: Record<string, string[]> = {}) => ({ authorization: [`Bearer ${tok}`], ...extra });

const allow = (mode: string, context: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) =>
  ({ decision: "allow", status: 200, mode, context: { checks: "passed", ...context }, ...extra });
const monitorAllow = (reason: string, context: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) =>
  ({ decision: "monitor-allow", status: 200, reason, mode: "monitor", context: { mode: "monitor", checks: "failed", ...context }, ...extra });
const deny = (status: number, reason: string, mode = "enforce", extra: Record<string, unknown> = {}) =>
  ({ decision: "deny", status, reason, mode, ...extra });

// Material compartilhado pelos casos.
const BOUND = await token({ cnf: { jkt: DJKT } });
const PLAIN = await token();
const DJKT_384 = await jkt(DEVICE_384);
const BOUND_384 = await token({ cnf: { jkt: DJKT_384 } });
const XFCC_OK = `Hash=${CERT_HEX};Cert="${CERT_PEM_URL}";URI=${vectors.certificate.sanUri}`;
const XFCC_BAD_HASH = `Hash=${"00".repeat(32)};Cert="${CERT_PEM_URL}"`;

// Certificado do aparelho pelo XFCC (BK-EX10..EX16). Certificados X.509
// montados aqui em DER, assinados com chaves fixas só de teste: ECDSA P-256 (RFC 6979, acima) e RSA PKCS#1 v1.5
// (determinístico por construção). Nenhum vem das bibliotecas testadas.
const asn1 = {
  len(n: number) {
    if (n < 0x80) return Buffer.of(n);
    const b: number[] = [];
    for (let v = n; v > 0; v >>= 8) b.unshift(v & 0xff);
    return Buffer.from([0x80 | b.length, ...b]);
  },
  tlv(tag: number, ...body: Uint8Array[]) { const b = Buffer.concat(body); return Buffer.concat([Buffer.of(tag), asn1.len(b.length), b]); },
  seq: (...b: Uint8Array[]) => asn1.tlv(0x30, ...b),
  set: (...b: Uint8Array[]) => asn1.tlv(0x31, ...b),
  int(v: bigint) { let b = bytesOf(v, Math.max(1, Math.ceil(v.toString(16).length / 2))); if (b[0] & 0x80) b = Buffer.concat([Buffer.of(0), b]); return asn1.tlv(0x02, b); },
  oid(s: string) {
    const p = s.split(".").map(Number);
    const out = [40 * p[0] + p[1]];
    for (const n of p.slice(2)) { const g: number[] = []; for (let v = n; ; v = Math.floor(v / 128)) { g.unshift((v % 128) | (g.length ? 0x80 : 0)); if (v < 128) break; } out.push(...g); }
    return asn1.tlv(0x06, Buffer.from(out));
  },
  bits: (b: Uint8Array, unused = 0) => asn1.tlv(0x03, Buffer.of(unused), b),
  octets: (b: Uint8Array) => asn1.tlv(0x04, b),
  utf8: (s: string) => asn1.tlv(0x0c, enc.encode(s)),
  utc(t: number) { const d = new Date(t * 1000).toISOString(); return asn1.tlv(0x17, enc.encode(d.slice(2, 4) + d.slice(5, 7) + d.slice(8, 10) + d.slice(11, 13) + d.slice(14, 16) + d.slice(17, 19) + "Z")); },
  bool: () => Buffer.of(0x01, 0x01, 0xff),
  null: () => Buffer.of(0x05, 0x00),
};
const OID = {
  ecPublicKey: "1.2.840.10045.2.1", p256: "1.2.840.10045.3.1.7", p384: "1.3.132.0.34", rsa: "1.2.840.113549.1.1.1",
  ecdsaSha256: "1.2.840.10045.4.3.2", ecdsaSha1: "1.2.840.10045.4.1", rsaSha256: "1.2.840.113549.1.1.11",
  cn: "2.5.4.3", basicConstraints: "2.5.29.19", keyUsage: "2.5.29.15", eku: "2.5.29.37", san: "2.5.29.17",
  clientAuth: "1.3.6.1.5.5.7.3.2", serverAuth: "1.3.6.1.5.5.7.3.1", privateExt: "1.3.6.1.4.1.32473.1", // 32473: PEN de exemplo (RFC 5612)
};

// Chaves fixas só de teste. EC: escalar derivado de um rótulo; RSA: geradas uma vez pelo OpenSSL e coladas aqui.
type EcKey = { kind: "ec"; d: bigint; spki: Buffer };
type RsaKey = { kind: "rsa"; n: bigint; d: bigint; spki: Buffer };
const ecKey = (label: string, curve: "p256" | "p384" = "p256"): EcKey => {
  const size = curve === "p256" ? 32 : 48;
  const d = bigOf(createHash(curve === "p256" ? "sha256" : "sha384").update(`possessio contrato gate: ${label}`).digest());
  const ecdh = createECDH(curve === "p256" ? "prime256v1" : "secp384r1");
  ecdh.setPrivateKey(bytesOf(d, size));
  const spki = asn1.seq(asn1.seq(asn1.oid(OID.ecPublicKey), asn1.oid(OID[curve])), asn1.bits(ecdh.getPublicKey()));
  return { kind: "ec", d, spki };
};
const rsaKey = (nHex: string, dHex: string): RsaKey => {
  const n = BigInt("0x" + nHex), d = BigInt("0x" + dHex);
  return { kind: "rsa", n, d, spki: asn1.seq(asn1.seq(asn1.oid(OID.rsa), asn1.null()), asn1.bits(asn1.seq(asn1.int(n), asn1.int(65537n)))) };
};
const RSA1024 = rsaKey("be39365ed037c7539699733a3153782804f0c7cc48386b0baa5f65dde636915535f6652095cfde5c2662a2e0c44ba35232adc0e70f435131f66605291cbbeb892f4ad7a9c29a96af04161cded427e8b16e3cc3fda2c4b73bd543f2b7981833f55b394ad57b5a4307aa26dc32e0e38e2f140ff064fbbdcef7fb3b101557773801", "25b43560a9a8c4ab7ec83f9ca3364634b875f94436746853519bc3172e9056522b7601296a485f6ca877188db09ac56e7f790d293f4f3a82cab20207da182d6115c5df6d3e223f643909d4601e57f79ccbd692376219876895044ce112f3d14e7444ee2db61d4d45290f0bece9043579ed3075b0ceae197295ea76699249da79");
const RSA2048 = rsaKey("c2d246be40eafcfdcb4b50fe042462c8424a0b326a5d7f0d35754be2b5716a9f5a33caf02a30cb323f7a00d8b7554a09f5071eed72b32ddf69abd1ef3e45902f7939460f926fe7e055448b82b74f8df784c2d34292c63086e337c67b5e38b43116f3c676a361804b9c330378b608e719e0b0dcf3f295b0de7ed84683c3cebc9ddafe254d0670f134286a6fab27bf3be298ba47a76f66cd8aaab8ed124e9e0aa423f076300d436f1fc388f9540710731ec96c1e23f3af85b2d02f73a224fe032d2f03577f1ba15d8474893119f2d0b28c4ccb46d6cea54734af7b525d272f8e04d0c5b64c7d6558a7f14dba7d4973b757639ec26d2fa8713d721b73f8e001fb4b", "5e545a147c724b14c77e2c3511e45c400278bf7b25ad277b49cb05773bcb3288fdafde2ef2feb5241b400370eb33cca98d8e69172756427bce3a7767938b3309097505cb3c681aa9b01f843d426cae9c8e17971ac0de5d58b263ab22c8b843e710e9efca39c957c944541ef62f8d97f81ba70714c6fc5bab1f57b0acd3fe21aca4bc57d6cb5da5349e89a1a14948757d84139c835b2e47f72434fb34815120e80794def23cc60400b07fffff564ecd11c98aebf5cebaf2233155b30727153407cae4e28605459a46fb33ba2bcf8537f347f9a38632fc7592ab786364ca8d3e23d2255ce69435a75b7917343ce7c5083191513c3c804f087f2781529426642521");

type Issued = { cn: string; key: EcKey | RsaKey; der: Buffer };
type CertSpec = {
  cn: string; key: EcKey | RsaKey; issuer?: Issued; ca?: boolean; serial: number; sig?: "ecdsa-sha256" | "ecdsa-sha1" | "rsa-sha256";
  notBefore?: number; notAfter?: number; eku?: string[]; dns?: string[]; extra?: { oid: string; critical: boolean; value: Uint8Array }[];
};
const name = (cn: string) => asn1.seq(asn1.set(asn1.seq(asn1.oid(OID.cn), asn1.utf8(cn))));
const ext = (oid: string, critical: boolean, value: Uint8Array) => asn1.seq(asn1.oid(oid), ...(critical ? [asn1.bool()] : []), asn1.octets(value));
const SHA256_DIGEST_INFO = Buffer.from("3031300d060960864801650304020105000420", "hex");
function issueCert(s: CertSpec): Issued {
  const signer = s.issuer?.key ?? s.key;
  const sig = s.sig ?? (signer.kind === "ec" ? "ecdsa-sha256" : "rsa-sha256");
  const sigAlg = sig === "rsa-sha256" ? asn1.seq(asn1.oid(OID.rsaSha256), asn1.null()) : asn1.seq(asn1.oid(sig === "ecdsa-sha1" ? OID.ecdsaSha1 : OID.ecdsaSha256));
  const exts = [
    ext(OID.basicConstraints, true, s.ca ? asn1.seq(asn1.bool()) : asn1.seq()),
    ext(OID.keyUsage, true, s.ca ? asn1.bits(Buffer.of(0x06), 1) : asn1.bits(Buffer.of(0x80), 7)), // keyCertSign+cRLSign | digitalSignature
  ];
  if (!s.ca) {
    exts.push(ext(OID.eku, false, asn1.seq(...(s.eku ?? [OID.clientAuth]).map(asn1.oid))));
    const uri = asn1.tlv(0x86, enc.encode(`urn:example:device:${s.cn}`));
    exts.push(ext(OID.san, false, asn1.seq(uri, ...(s.dns ?? []).map((d) => asn1.tlv(0x82, enc.encode(d))))));
  }
  for (const x of s.extra ?? []) exts.push(ext(x.oid, x.critical, x.value));
  const tbs = asn1.seq(
    asn1.tlv(0xa0, asn1.int(2n)), asn1.int(BigInt(s.serial)), sigAlg, name(s.issuer?.cn ?? s.cn),
    asn1.seq(asn1.utc(s.notBefore ?? NOW - DAY), asn1.utc(s.notAfter ?? NOW + 365 * DAY)), name(s.cn), s.key.spki,
    asn1.tlv(0xa3, asn1.seq(...exts)));
  let signature: Buffer;
  if (signer.kind === "ec") {
    const { r, s: ss } = ecdsaP256(signer.d, createHash(sig === "ecdsa-sha1" ? "sha1" : "sha256").update(tbs).digest());
    signature = asn1.seq(asn1.int(r), asn1.int(ss));
  } else {
    const k = Math.ceil(signer.n.toString(16).length / 2);
    const t = Buffer.concat([SHA256_DIGEST_INFO, createHash("sha256").update(tbs).digest()]);
    const em = Buffer.concat([Buffer.of(0, 1), Buffer.alloc(k - t.length - 3, 0xff), Buffer.of(0), t]);
    signature = bytesOf(modPow(bigOf(em), signer.d, signer.n), k);
  }
  return { cn: s.cn, key: s.key, der: asn1.seq(tbs, sigAlg, asn1.bits(signature)) };
}
const pemOf = (...ders: Uint8Array[]) =>
  ders.map((d) => `-----BEGIN CERTIFICATE-----\n${Buffer.from(d).toString("base64").replace(/.{64}/g, "$&\n").replace(/\n$/, "")}\n-----END CERTIFICATE-----\n`).join("");
const hexOf = (d: Uint8Array) => createHash("sha256").update(d).digest("hex");
const x5tOf = (d: Uint8Array) => createHash("sha256").update(d).digest("base64url");
// XFCC como o Envoy manda (forward_client_cert_details SANITIZE_SET, cert e chain): Hash, Cert e Chain url-encoded.
const xfccOf = (leaf: Uint8Array, chain?: Uint8Array[]) =>
  `By=spiffe://example.com/edge;Hash=${hexOf(leaf)};Cert="${encodeURIComponent(pemOf(leaf))}"` +
  (chain ? `;Chain="${encodeURIComponent(pemOf(...chain))}"` : "");

let certSerial = 0x1000;
const dev = (cn: string, issuer: Issued, o: Partial<CertSpec> = {}) => issueCert({ cn, key: ecKey(cn), issuer, serial: ++certSerial, ...o });
const DEVICE_ROOT = issueCert({ cn: "Possessio test device root CA", key: ecKey("device-root"), ca: true, serial: 0x100, notBefore: NOW - 30 * DAY, notAfter: NOW + 3650 * DAY });
const DEVICE_INTER = issueCert({ cn: "Possessio test device intermediate CA", key: ecKey("device-intermediate"), issuer: DEVICE_ROOT, ca: true, serial: 0x101 });
const OTHER_ROOT = issueCert({ cn: "Possessio test other root CA", key: ecKey("other-root"), ca: true, serial: 0x102 });
const RSA2048_INTER = issueCert({ cn: "Possessio test RSA 2048 intermediate CA", key: RSA2048, issuer: DEVICE_ROOT, ca: true, serial: 0x103 });
const RSA1024_INTER = issueCert({ cn: "Possessio test RSA 1024 intermediate CA", key: RSA1024, issuer: DEVICE_ROOT, ca: true, serial: 0x104 });
const DEVICE_CA = pemOf(DEVICE_ROOT.der);
const LEAF = dev("device-ok", DEVICE_ROOT);
const LEAF_384 = issueCert({ cn: "device-p384", key: ecKey("device-p384", "p384"), issuer: DEVICE_ROOT, serial: ++certSerial });
const LEAF_UNDER_INTER = dev("device-under-intermediate", DEVICE_INTER);
const LEAF_UNDER_RSA2048 = dev("device-under-rsa2048", RSA2048_INTER);
const big = (n: number) => [{ oid: `${OID.privateExt}.1`, critical: false, value: asn1.octets(Buffer.alloc(n, 0x5a)) }];
const many = (n: number) => Array.from({ length: n }, (_, i) => ({ oid: `${OID.privateExt}.${10 + i}`, critical: false, value: asn1.null() }));
const LEAF_TOO_LARGE = dev("device-too-large", DEVICE_ROOT, { extra: big(3900) });
if (LEAF_TOO_LARGE.der.length <= 4096 || pemOf(LEAF_TOO_LARGE.der).length > 6 * 1024) throw new Error("folha grande fora da faixa 4 KiB < DER, PEM <= 6 KiB");

// Rota com o certificado do aparelho, aparelho registrado com o x5t do certificado esperado.
type CertOpts = { ca?: string | null; x5t?: string; edge?: Record<string, unknown> /* extra de gateConfig, { edge: {...} } */; caller?: string | null; remove?: string[] };
const certCaseHeaders = async (id: string, description: string, headers: Record<string, string[]>, expect: unknown, o: CertOpts = {}) =>
  [`device-cert-${id}`, description, gateConfig([route({ require: "dpop+device+mtls" })], o.edge ?? {}),
    fixture({ devices: [device({ certificateX5t: o.x5t ?? x5tOf(LEAF.der) })], ...(o.ca === null ? {} : { deviceCa: o.ca ?? DEVICE_CA }) }),
    [[req({ ...(o.caller !== undefined ? { caller: o.caller } : {}), headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN }), headers) }), expect]]];
// Casos do XFCC (fonte xfcc, adaptador opcional para Envoy e F5 XC, S-0062): os mesmos ids de antes.
const certCase = (id: string, description: string, xfcc: string, expect: unknown, o: CertOpts = {}) =>
  certCaseHeaders(id, description, { "x-forwarded-client-cert": [xfcc] }, expect, { edge: XFCC_EDGE, ...o });
// RFC 9440 (fonte padrão): Client-Cert com a folha e Client-Cert-Chain sem a folha, Byte Sequences da RFC 8941.
const sfOf = (d: Uint8Array) => `:${Buffer.from(d).toString("base64")}:`;
const rfcOf = (leaf: Uint8Array, chain?: Uint8Array[]) =>
  ({ "client-cert": [sfOf(leaf)], ...(chain ? { "client-cert-chain": [chain.map(sfOf).join(", ")] } : {}) });
const rfcCase = (id: string, description: string, headers: Record<string, string[]>, expect: unknown, o: CertOpts = {}) =>
  certCaseHeaders(`rfc9440-${id}`, description, headers, expect, o);
const certOk = (leaf: Issued) => allow("enforce", { device_id: "device-1", "x5t#S256": x5tOf(leaf.der) });
const certNo = (reason: string) => deny(403, reason);
const LAB_OTHER = dev("device-lab-other", OTHER_ROOT);
const trailing = Buffer.concat([LEAF.der, Buffer.of(0x00, 0x00)]);
const deviceCertCases: unknown[] = [
  await certCase("ok", "Folha P-256 emitida pela CA de aparelhos configurada: passa com o x5t (BK-EX12)", xfccOf(LEAF.der), certOk(LEAF)),
  await certCase("ok-p384", "Folha P-384 da CA de aparelhos: passa", xfccOf(LEAF_384.der), certOk(LEAF_384), { x5t: x5tOf(LEAF_384.der) }),
  await certCase("chain-ok", "Intermediária apresentada no Chain do XFCC, só a raiz configurada: passa",
    xfccOf(LEAF_UNDER_INTER.der, [LEAF_UNDER_INTER.der, DEVICE_INTER.der]), certOk(LEAF_UNDER_INTER), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await certCase("intermediate-anchor-ok", "Intermediária configurada como âncora junto da raiz: passa sem Chain",
    xfccOf(LEAF_UNDER_INTER.der), certOk(LEAF_UNDER_INTER), { ca: pemOf(DEVICE_ROOT.der, DEVICE_INTER.der), x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await certCase("rsa2048-intermediate-ok", "Intermediária RSA 2048 (CA pode ser RSA) assinando folha EC: passa",
    xfccOf(LEAF_UNDER_RSA2048.der, [LEAF_UNDER_RSA2048.der, RSA2048_INTER.der]), certOk(LEAF_UNDER_RSA2048), { x5t: x5tOf(LEAF_UNDER_RSA2048.der) }),
  await certCase("missing-intermediate", "Folha de intermediária sem o Chain e só a raiz configurada: cert.UNTRUSTED",
    xfccOf(LEAF_UNDER_INTER.der), certNo("cert.UNTRUSTED"), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await certCase("other-ca", "Folha de outra CA, nunca o cacerts do JDK nem o pool do sistema: cert.UNTRUSTED",
    xfccOf(dev("device-other-ca", OTHER_ROOT).der), certNo("cert.UNTRUSTED")),
  await certCase("self-signed", "Folha autoassinada: cert.UNTRUSTED", xfccOf(issueCert({ cn: "device-self", key: ecKey("device-self"), serial: ++certSerial }).der), certNo("cert.UNTRUSTED")),
  await certCase("expired", "Folha vencida no relógio do gate: cert.UNTRUSTED",
    xfccOf(dev("device-expired", DEVICE_ROOT, { notBefore: NOW - 2 * DAY, notAfter: NOW - 3600 }).der), certNo("cert.UNTRUSTED")),
  await certCase("not-yet-valid", "Folha ainda não válida no relógio do gate: cert.UNTRUSTED",
    xfccOf(dev("device-future", DEVICE_ROOT, { notBefore: NOW + 3600, notAfter: NOW + 2 * DAY }).der), certNo("cert.UNTRUSTED")),
  await certCase("no-client-auth", "Folha só com serverAuth no EKU: cert.UNTRUSTED",
    xfccOf(dev("device-server-auth", DEVICE_ROOT, { eku: [OID.serverAuth] }).der), certNo("cert.UNTRUSTED")),
  await certCase("rsa1024-leaf", "Folha RSA 1024 (aparelho só usa EC P-256/P-384): cert.ALGORITHM",
    xfccOf(issueCert({ cn: "device-rsa1024", key: RSA1024, issuer: DEVICE_ROOT, serial: ++certSerial }).der), certNo("cert.ALGORITHM")),
  await certCase("rsa2048-leaf", "Folha RSA 2048: cert.ALGORITHM",
    xfccOf(issueCert({ cn: "device-rsa2048", key: RSA2048, issuer: DEVICE_ROOT, serial: ++certSerial }).der), certNo("cert.ALGORITHM")),
  await certCase("rsa1024-intermediate", "Intermediária RSA 1024 no Chain: cert.ALGORITHM",
    (() => { const l = dev("device-under-rsa1024", RSA1024_INTER); return xfccOf(l.der, [l.der, RSA1024_INTER.der]); })(), certNo("cert.ALGORITHM")),
  await certCase("sha1", "Folha assinada com ECDSA-SHA1: cert.ALGORITHM",
    xfccOf(dev("device-sha1", DEVICE_ROOT, { sig: "ecdsa-sha1" }).der), certNo("cert.ALGORITHM")),
  await certCase("unknown-critical-extension", "Extensão crítica desconhecida: cert.UNKNOWN_CRITICAL_EXTENSION",
    xfccOf(dev("device-critical", DEVICE_ROOT, { extra: [{ oid: `${OID.privateExt}.2`, critical: true, value: asn1.null() }] }).der), certNo("cert.UNKNOWN_CRITICAL_EXTENSION")),
  await certCase("too-many-sans", "Mais de 8 SANs (URI e 9 DNS): cert.TOO_MANY_SANS",
    xfccOf(dev("device-sans", DEVICE_ROOT, { dns: Array.from({ length: 9 }, (_, i) => `d${i}.example.com`) }).der), certNo("cert.TOO_MANY_SANS")),
  await certCase("too-many-extensions", "17 extensões (4 de praxe e 13 privadas): cert.TOO_MANY_EXTENSIONS",
    xfccOf(dev("device-extensions", DEVICE_ROOT, { extra: many(13) }).der), certNo("cert.TOO_MANY_EXTENSIONS")),
  await certCase("too-large", "Folha acima de 4 KiB DER (PEM ainda abaixo de 6 KiB): cert.TOO_LARGE antes do parser",
    xfccOf(LEAF_TOO_LARGE.der), certNo("cert.TOO_LARGE")),
  await certCase("cert-field-too-large", "Campo Cert acima de 6 KiB antes do base64: cert.TOO_LARGE",
    `Hash=${hexOf(LEAF.der)};Cert="${"A".repeat(6 * 1024 + 1)}"`, certNo("cert.TOO_LARGE")),
  await certCase("xfcc-too-large", "XFCC acima de 32 KiB: cert.TOO_LARGE antes de dividir",
    `${xfccOf(LEAF.der)};Subject="${"a".repeat(32 * 1024)}"`, certNo("cert.TOO_LARGE")),
  await certCase("chain-too-deep", "Chain com folha e duas intermediárias (3 abaixo da raiz): cert.CHAIN_TOO_DEEP",
    xfccOf(LEAF_UNDER_INTER.der, [LEAF_UNDER_INTER.der, DEVICE_INTER.der, OTHER_ROOT.der]), certNo("cert.CHAIN_TOO_DEEP"), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await certCase("chain-too-many", "Chain com quatro certificados: cert.TOO_LARGE",
    xfccOf(LEAF_UNDER_INTER.der, [LEAF_UNDER_INTER.der, DEVICE_INTER.der, OTHER_ROOT.der, DEVICE_ROOT.der]), certNo("cert.TOO_LARGE"), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await certCase("chain-not-leaf-first", "Chain que não começa pela folha do Cert: cert.MALFORMED",
    xfccOf(LEAF_UNDER_INTER.der, [DEVICE_INTER.der, LEAF_UNDER_INTER.der]), certNo("cert.MALFORMED"), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await certCase("garbage-der", "Cert que não é DER: cert.MALFORMED", xfccOf(Buffer.of(0x30, 0x82, 0x01)), certNo("cert.MALFORMED")),
  await certCase("trailing-data", "DER com bytes depois do certificado (o CertificateFactory ignoraria): cert.MALFORMED",
    xfccOf(trailing), certNo("cert.MALFORMED"), { x5t: x5tOf(trailing) }),
  await certCase("hash-only", "Com CA configurada, XFCC só com Hash não basta: cert.UNVERIFIED", `Hash=${hexOf(LEAF.der)}`, certNo("cert.UNVERIFIED")),
  await certCase("lab-ok", "Sem CA de aparelhos (laboratório): folha boa passa só pela forma (BK-EX13)", xfccOf(LEAF.der), certOk(LEAF), { ca: null }),
  await certCase("lab-other-ca", "Sem CA de aparelhos: a cadeia não é conferida, folha de outra CA passa pela forma",
    xfccOf(LAB_OTHER.der), certOk(LAB_OTHER), { ca: null, x5t: x5tOf(LAB_OTHER.der) }),
  await certCase("lab-rsa1024", "Sem CA de aparelhos: folha RSA 1024 continua recusada pela forma: cert.ALGORITHM",
    xfccOf(issueCert({ cn: "device-lab-rsa1024", key: RSA1024, issuer: DEVICE_ROOT, serial: ++certSerial }).der), certNo("cert.ALGORITHM"), { ca: null }),
  await certCase("lab-too-large", "Sem CA de aparelhos: acima de 4 KiB continua recusado: cert.TOO_LARGE", xfccOf(LEAF_TOO_LARGE.der), certNo("cert.TOO_LARGE"), { ca: null }),
  await certCase("lab-hash-only", "Sem CA de aparelhos: XFCC só com Hash vale como antes", `Hash=${hexOf(LEAF.der)}`, certOk(LEAF), { ca: null }),
];

// RFC 9440 (S-0062, BK-OS01..OS06): a mesma política de certificado (BK-EX10..EX16), lida do cabeçalho padrão.
const rfcLeafOnly = (cn: string, issuer: Issued, o: Partial<CertSpec> = {}) => rfcOf(dev(cn, issuer, o).der);
const deviceCertRfcCases: unknown[] = [
  await rfcCase("ok", "Client-Cert com folha P-256 da CA de aparelhos: passa com o x5t (fonte padrão)", rfcOf(LEAF.der), certOk(LEAF)),
  await rfcCase("ok-p384", "Client-Cert com folha P-384: passa", rfcOf(LEAF_384.der), certOk(LEAF_384), { x5t: x5tOf(LEAF_384.der) }),
  await rfcCase("chain-ok", "Client-Cert-Chain com a intermediária (sem a folha): passa",
    rfcOf(LEAF_UNDER_INTER.der, [DEVICE_INTER.der]), certOk(LEAF_UNDER_INTER), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await rfcCase("chain-two-lines", "Client-Cert-Chain em duas linhas vira uma lista só (RFC 9110 seção 5.3): passa",
    { "client-cert": [sfOf(LEAF_UNDER_INTER.der)], "client-cert-chain": [sfOf(DEVICE_INTER.der)] }, certOk(LEAF_UNDER_INTER), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await rfcCase("intermediate-anchor-ok", "Intermediária configurada como âncora: passa sem Client-Cert-Chain",
    rfcOf(LEAF_UNDER_INTER.der), certOk(LEAF_UNDER_INTER), { ca: pemOf(DEVICE_ROOT.der, DEVICE_INTER.der), x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await rfcCase("rsa2048-intermediate-ok", "Intermediária RSA 2048 na cadeia: passa",
    rfcOf(LEAF_UNDER_RSA2048.der, [RSA2048_INTER.der]), certOk(LEAF_UNDER_RSA2048), { x5t: x5tOf(LEAF_UNDER_RSA2048.der) }),
  await rfcCase("missing-intermediate", "Folha de intermediária sem Client-Cert-Chain: cert.UNTRUSTED",
    rfcOf(LEAF_UNDER_INTER.der), certNo("cert.UNTRUSTED"), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await rfcCase("other-ca", "Folha de outra CA: cert.UNTRUSTED", rfcLeafOnly("device-rfc-other-ca", OTHER_ROOT), certNo("cert.UNTRUSTED")),
  await rfcCase("expired", "Folha vencida: cert.UNTRUSTED",
    rfcLeafOnly("device-rfc-expired", DEVICE_ROOT, { notBefore: NOW - 2 * DAY, notAfter: NOW - 3600 }), certNo("cert.UNTRUSTED")),
  await rfcCase("no-client-auth", "Folha só com serverAuth: cert.UNTRUSTED",
    rfcLeafOnly("device-rfc-server-auth", DEVICE_ROOT, { eku: [OID.serverAuth] }), certNo("cert.UNTRUSTED")),
  await rfcCase("rsa2048-leaf", "Folha RSA 2048: cert.ALGORITHM",
    rfcOf(issueCert({ cn: "device-rfc-rsa2048", key: RSA2048, issuer: DEVICE_ROOT, serial: ++certSerial }).der), certNo("cert.ALGORITHM")),
  await rfcCase("sha1", "Folha com ECDSA-SHA1: cert.ALGORITHM", rfcLeafOnly("device-rfc-sha1", DEVICE_ROOT, { sig: "ecdsa-sha1" }), certNo("cert.ALGORITHM")),
  await rfcCase("unknown-critical-extension", "Extensão crítica desconhecida: cert.UNKNOWN_CRITICAL_EXTENSION",
    rfcLeafOnly("device-rfc-critical", DEVICE_ROOT, { extra: [{ oid: `${OID.privateExt}.2`, critical: true, value: asn1.null() }] }), certNo("cert.UNKNOWN_CRITICAL_EXTENSION")),
  await rfcCase("too-large", "Folha acima de 4 KiB DER: cert.TOO_LARGE antes do parser", rfcOf(LEAF_TOO_LARGE.der), certNo("cert.TOO_LARGE")),
  await rfcCase("field-too-large", "Client-Cert acima de 6 KiB de texto: cert.TOO_LARGE antes do base64",
    { "client-cert": [`:${"A".repeat(6 * 1024 + 4)}:`] }, certNo("cert.TOO_LARGE")),
  await rfcCase("chain-too-deep", "Cadeia com duas intermediárias (3 abaixo da raiz): cert.CHAIN_TOO_DEEP",
    rfcOf(LEAF_UNDER_INTER.der, [DEVICE_INTER.der, OTHER_ROOT.der]), certNo("cert.CHAIN_TOO_DEEP"), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await rfcCase("chain-too-many", "Cadeia com três certificados: cert.TOO_LARGE antes de decodificar o terceiro",
    rfcOf(LEAF_UNDER_INTER.der, [DEVICE_INTER.der, OTHER_ROOT.der, DEVICE_ROOT.der]), certNo("cert.TOO_LARGE"), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await rfcCase("chain-without-leaf", "Client-Cert-Chain sem Client-Cert (proibido pela RFC 9440 seção 2.3): cert.MALFORMED",
    { "client-cert-chain": [sfOf(DEVICE_INTER.der)] }, certNo("cert.MALFORMED")),
  await rfcCase("two-lines", "Duas linhas de Client-Cert: recusado", { "client-cert": [sfOf(LEAF.der), sfOf(LEAF.der)] }, certNo("cert.XFCC_MULTIPLE")),
  await rfcCase("two-items", "Dois certificados numa linha de Client-Cert: cert.MALFORMED", { "client-cert": [`${sfOf(LEAF.der)}, ${sfOf(LEAF.der)}`] }, certNo("cert.MALFORMED")),
  await rfcCase("not-byte-sequence", "Base64 sem os dois-pontos da RFC 8941: cert.MALFORMED",
    { "client-cert": [Buffer.from(LEAF.der).toString("base64")] }, certNo("cert.MALFORMED")),
  await rfcCase("base64url", "Alfabeto base64url (fora da RFC 8941): cert.MALFORMED",
    { "client-cert": [`:${Buffer.from(LEAF.der).toString("base64url")}:`] }, certNo("cert.MALFORMED")),
  await rfcCase("parameters", "Byte Sequence com parâmetro (a RFC 9440 não define nenhum): cert.MALFORMED",
    { "client-cert": [`${sfOf(LEAF.der)};by=edge`] }, certNo("cert.MALFORMED")),
  await rfcCase("empty-chain-member", "Membro vazio em Client-Cert-Chain: cert.MALFORMED",
    { "client-cert": [sfOf(LEAF_UNDER_INTER.der)], "client-cert-chain": [`${sfOf(DEVICE_INTER.der)},,`] }, certNo("cert.MALFORMED"), { x5t: x5tOf(LEAF_UNDER_INTER.der) }),
  await rfcCase("garbage-der", "Client-Cert que não é DER: cert.MALFORMED", rfcOf(Buffer.of(0x30, 0x82, 0x01)), certNo("cert.MALFORMED")),
  await rfcCase("trailing-data", "DER com bytes depois do certificado: cert.MALFORMED", rfcOf(trailing), certNo("cert.MALFORMED"), { x5t: x5tOf(trailing) }),
  await rfcCase("lab-ok", "Sem CA de aparelhos: folha boa passa só pela forma (BK-EX13)", rfcOf(LEAF.der), certOk(LEAF), { ca: null }),
  await rfcCase("lab-rsa2048", "Sem CA de aparelhos: folha RSA continua recusada: cert.ALGORITHM",
    rfcOf(issueCert({ cn: "device-rfc-lab-rsa2048", key: RSA2048, issuer: DEVICE_ROOT, serial: ++certSerial }).der), certNo("cert.ALGORITHM"), { ca: null }),
  // Só a fonte configurada vale, e só da borda (BK-E11, BK-OS03): as outras são descartadas, nunca lidas.
  await rfcCase("non-edge-ignored", "Client-Cert de chamador que não é borda: removido e ignorado (cert.MISSING)",
    rfcOf(LEAF.der), deny(403, "cert.MISSING", "enforce", { remove: ["client-cert", "client-cert-chain", "x-forwarded-client-cert"] }), { caller: "internal-gw" }),
  await rfcCase("unauthenticated-ignored", "Client-Cert de chamador não autenticado: ignorado", rfcOf(LEAF.der), certNo("cert.MISSING"), { caller: null }),
  await rfcCase("xfcc-ignored", "Fonte padrão (RFC 9440): XFCC da borda é removido e não vale (cert.MISSING)",
    { "x-forwarded-client-cert": [xfccOf(LEAF.der)] }, deny(403, "cert.MISSING", "enforce", { remove: ["x-forwarded-client-cert"] })),
  await rfcCase("ignored-under-xfcc", "Fonte xfcc: Client-Cert da borda é removido e não vale (cert.MISSING)",
    rfcOf(LEAF.der), deny(403, "cert.MISSING", "enforce", { remove: ["client-cert", "client-cert-chain"] }), { edge: XFCC_EDGE }),
  await rfcCase("ignored-under-header", "Fonte header: Client-Cert e XFCC da borda são removidos e não valem (cert.MISSING)",
    { ...rfcOf(LEAF.der), "x-forwarded-client-cert": [xfccOf(LEAF.der)] },
    deny(403, "cert.MISSING", "enforce", { remove: ["client-cert", "client-cert-chain", "x-forwarded-client-cert"] }),
    { edge: { edge: { certificateSource: "header", xfccBy: null, certificateHeader: "x-client-cert" } } }),
  await rfcCase("underscore-spelling", "client_cert com sublinhado é ambíguo e recusado (BK-X13)",
    { "client_cert": [sfOf(LEAF.der)] }, deny(400, "header.IDENTITY_SPELLING")),
];

const replayProof = await proof({ tok: BOUND });
const burnProof = await proof({ tok: PLAIN });

const gate: unknown[] = [
  ["default-enforce-plain-bearer", "Sem rota configurada, Bearer sem DPoP é recusado (BK-X1)",
    gateConfig([]), fixture(), [[req({ headers: bearer(PLAIN) }), deny(401, "proof.MISSING", "enforce", { route: "default" })]]],
  ["enforce-dpop-ok", "Token com cnf.jkt e proof da mesma chave: passa com Possessio-Context (BK-X10)",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(BOUND, await proof({ tok: BOUND })) }),
      allow("enforce", { iss: GATE_ISS, aud: "accounts-api", sub: "user-1", jkt: DJKT, mode: "enforce", htm: "GET", htu: `${ORIGIN}/v1/accounts`, acr: "1", amr: ["pwd"] }, { route: "accounts" })]]],
  // S-0064: ES384 é o algoritmo preferido; ES256 segue aceito na transição; a curva é a que o alg fixa.
  ["enforce-dpop-es384-ok", "Chave P-384 e proof ES384, token ligado ao jkt dela: passa (S-0064, BK-CA01)",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(BOUND_384, await proof({ key: DEVICE_384, tok: BOUND_384, payload: { jti: "gate-s0064-0001" } })) }),
      allow("enforce", { iss: GATE_ISS, aud: "accounts-api", sub: "user-1", jkt: DJKT_384, mode: "enforce", htm: "GET", htu: `${ORIGIN}/v1/accounts`, acr: "1", amr: ["pwd"] }, { route: "accounts" })]]],
  ["dpop-es384-alg-with-p256-key", "alg ES384 com chave P-256: proof.JWK, a curva vem do alg (ST-900)",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(BOUND, await proof({ alg: "ES384", tok: BOUND, payload: { jti: "gate-s0064-0002" } })) }), deny(401, "proof.JWK")]]],
  ["dpop-es256-alg-with-p384-key", "alg ES256 com chave P-384: proof.JWK (ST-900)",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(BOUND_384, await proof({ key: DEVICE_384, alg: "ES256", tok: BOUND_384, payload: { jti: "gate-s0064-0003" } })) }), deny(401, "proof.JWK")]]],
  ["dpop-p256-proof-for-p384-token", "Token ligado à chave P-384 com proof de chave P-256: JKT_MISMATCH, sem rebaixamento (ST-904)",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(BOUND_384, await proof({ tok: BOUND_384, payload: { jti: "gate-s0064-0004" } })) }), deny(401, "binding.JKT_MISMATCH")]]],
  ["dpop-algs-es384-only", "dpop.algs só com ES384: proof ES256 é proof.ALG e o desafio anuncia só ES384 (ST-901, BK-CA03)",
    gateConfig([route()], { dpop: { maxAgeSeconds: 300, skewSeconds: 60, algs: ["ES384"] } }), fixture(),
    [[req({ headers: dpopHeaders(BOUND, await proof({ tok: BOUND, payload: { jti: "gate-s0064-0005" } })) }),
      deny(401, "proof.ALG", "enforce", { responseHeaders: { "www-authenticate": 'DPoP error="invalid_dpop_proof", algs="ES384"' } })]]],
  ["enforce-unbound-token-with-proof", "Rota dpop: token sem cnf não está vinculado a chave nenhuma, mesmo com proof",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(401, "binding.UNBOUND_TOKEN")]]],
  ["unmatched-path-default-route", "Caminho sem rota usa a rota padrão em enforce com dpop",
    gateConfig(), fixture(), [[req({ path: "/v2/other", headers: dpopHeaders(BOUND, await proof({ tok: BOUND, htu: `${ORIGIN}/v2/other` })) }),
      allow("enforce", { aud: "default", htu: `${ORIGIN}/v2/other` }, { route: "default" })]]],
  ["monitor-plain-bearer", "monitor deixa passar Bearer sem vínculo, registra MISSING e marca a asserção (BK-X2)",
    gateConfig([route(relaxed("monitor"))]), fixture(), [[req({ headers: bearer(PLAIN) }), monitorAllow("proof.MISSING", { sub: "user-1" })]]],
  ["monitor-bound-token-as-bearer", "monitor recusa token com cnf.jkt apresentado como Bearer (BK-X3)",
    gateConfig([route(relaxed("monitor"))]), fixture(), [[req({ headers: bearer(BOUND) }), deny(401, "proof.MISSING", "monitor")]]],
  ["monitor-bound-token-wrong-key", "monitor recusa proof de outra chave para token vinculado (BK-X3)",
    gateConfig([route(relaxed("monitor"))]), fixture(), [[req({ headers: dpopHeaders(BOUND, await proof({ key: OTHER_DEVICE, tok: BOUND })) }), deny(401, "binding.JKT_MISMATCH", "monitor")]]],
  ["off-plain-bearer", "off deixa passar Bearer sem vínculo",
    gateConfig([route(relaxed("off"))]), fixture(), [[req({ headers: bearer(PLAIN) }), { decision: "allow", status: 200, mode: "off", context: { mode: "off" } }]]],
  ["off-bound-without-proof", "off ainda recusa token vinculado sem proof (BK-X3)",
    gateConfig([route(relaxed("off"))]), fixture(), [[req({ headers: bearer(BOUND) }), deny(401, "proof.MISSING", "off")]]],
  ["monitor-expired-is-enforce", "monitor vencido vira enforce (BK-X4)",
    gateConfig([route(relaxed("monitor", { setAt: iso(NOW - 20 * DAY), expiresAt: iso(NOW - 1) }))]), fixture(),
    [[req({ headers: bearer(PLAIN) }), deny(401, "proof.MISSING", "enforce")]]],
  ["client-cannot-choose-mode", "Cabeçalho, cookie ou query do cliente não muda o modo (BK-X6)",
    gateConfig(), fixture(), [[req({ path: "/v1/accounts?possessio-mode=off", headers: bearer(PLAIN, { "x-possessio-mode": ["off"], cookie: ["possessio-mode=monitor"] }) }), deny(401, "proof.MISSING")]]],
  ["replay-cache-down-enforce", "Cache de jti fora do ar: enforce responde 503 e nada passa (BK-X5)",
    gateConfig(), fixture({ down: ["replay"] }), [[req({ headers: dpopHeaders(BOUND, await proof({ tok: BOUND })) }), deny(503, "unavailable.REPLAY_CACHE")]]],
  ["jwks-down-enforce", "JWKS fora do ar: enforce responde 503 (BK-X5)",
    gateConfig(), fixture({ down: ["jwks"] }), [[req({ headers: dpopHeaders(BOUND, await proof({ tok: BOUND })) }), deny(503, "unavailable.JWKS")]]],
  ["jwks-down-monitor-unbound", "JWKS fora do ar em monitor: requisição sem vínculo passa e a falha fica registrada (BK-X5)",
    gateConfig([route(relaxed("monitor"))]), fixture({ down: ["jwks"] }), [[req({ headers: bearer(PLAIN) }), monitorAllow("proof.MISSING", { sub: null })]]],
  ["jwks-down-monitor-bound", "JWKS fora do ar em monitor: token com cnf não passa (BK-X5)",
    gateConfig([route(relaxed("monitor"))]), fixture({ down: ["jwks"] }), [[req({ headers: dpopHeaders(BOUND, await proof({ tok: BOUND })) }), deny(503, "unavailable.JWKS", "monitor")]]],
  ["registry-down-enforce", "Cadastro fora do ar numa rota com aparelho: 503 (BK-X5, BK-E22)",
    gateConfig([route({ require: "dpop+device" })]), fixture({ down: ["registry"] }), [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(503, "unavailable.REGISTRY")]]],
  ["registry-down-monitor-unknown-binding", "Cadastro fora do ar em monitor: sem saber se o usuário tem aparelho, não passa (BK-X3, BK-X5)",
    gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture({ down: ["registry"] }), [[req({ headers: bearer(PLAIN) }), deny(503, "unavailable.REGISTRY", "monitor")]]],
  ["strip-identity-headers", "Possessio-Context e X-Possessio-* vindos do cliente nunca chegam ao backend (BK-X13)",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(BOUND, await proof({ tok: BOUND }), { "possessio-context": ["eyJ.forged.x"], "x-possessio-user": ["admin"], "x-possessio-device": ["d"] }) }),
      allow("enforce", { sub: "user-1" }, { remove: ["possessio-context", "x-possessio-user", "x-possessio-device", "x-possessio-mode"] })]]],
  ["strip-on-deny", "Os cabeçalhos de identidade saem da lista de remoção também na recusa",
    gateConfig(), fixture(), [[req({ headers: bearer(PLAIN, { "x-possessio-user": ["admin"] }) }), deny(401, "proof.MISSING", "enforce", { remove: ["possessio-context", "x-possessio-user"] })]]],
  ["device-ok", "Rota dpop+device: token sem cnf, jkt registrado para aparelho ativo do mesmo usuário (BK-S5)",
    gateConfig([route({ require: "dpop+device" })]), fixture({ devices: [device()] }), [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }),
      allow("enforce", { sub: "user-1", device_id: "device-1", jkt: DJKT })]]],
  ["device-unknown", "Chave sem aparelho no cadastro: 403",
    gateConfig([route({ require: "dpop+device" })]), fixture(), [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(403, "device.UNKNOWN_DEVICE")]]],
  ["device-revoked", "Aparelho revogado: 403",
    gateConfig([route({ require: "dpop+device" })]), fixture({ devices: [device({ active: false })] }), [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(403, "device.REVOKED")]]],
  ["device-other-user", "Aparelho de outro usuário: 403",
    gateConfig([route({ require: "dpop+device" })]), fixture({ devices: [device({ subject: "user-2" })] }), [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(403, "device.USER_MISMATCH")]]],
  ["monitor-device-unknown", "monitor registra o motivo do aparelho e deixa passar",
    gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture(), [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), monitorAllow("device.UNKNOWN_DEVICE", { jkt: DJKT, device_id: null })]]],
  ["off-device-unknown", "off repassa o pedido com a checagem do aparelho recusada, e a asserção diz que a checagem falhou (BK-X10)",
    gateConfig([route({ require: "dpop+device", ...relaxed("off") })]), fixture(), [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), allow("off", { checks: "failed", jkt: DJKT, device_id: null })]]],
  ["monitor-user-with-device-as-bearer", "monitor: usuário com aparelho vinculado não passa sem proof (BK-X3)",
    gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture({ devices: [device()] }), [[req({ headers: bearer(PLAIN) }), deny(401, "proof.MISSING", "monitor")]]],
  // O proof de uma chave qualquer não é o proof do aparelho: quem tem aparelho não passa com outra chave (BK-X3).
  ["monitor-user-with-device-other-key", "monitor: usuário com aparelho vinculado não passa com proof de outra chave (BK-X3)",
    gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture({ devices: [device({ registeredJkts: [OJKT] })] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(403, "device.UNKNOWN_DEVICE", "monitor")]]],
  ["off-user-with-device-other-key", "off: usuário com aparelho vinculado não passa com proof de outra chave (BK-X3)",
    gateConfig([route({ require: "dpop+device", ...relaxed("off") })]), fixture({ devices: [device({ registeredJkts: [OJKT] })] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(403, "device.UNKNOWN_DEVICE", "off")]]],
  ["monitor-registry-down-with-proof", "Cadastro fora do ar em monitor com proof: sem saber se o usuário tem aparelho, não passa (BK-X3, BK-X5)",
    gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture({ down: ["registry"] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(503, "unavailable.REGISTRY", "monitor")]]],
  // Authorization que o gate não lê como um token só: se algum dos tokens tem cnf, o pedido é vinculado (BK-X3).
  ["monitor-bound-token-repeated-authorization", "monitor: token com cnf num Authorization repetido não passa sem proof (BK-X3)",
    gateConfig([route(relaxed("monitor"))]), fixture(), [[req({ headers: { authorization: [`DPoP ${BOUND}`, `DPoP ${BOUND}`] } }), deny(401, "token.MULTIPLE", "monitor")]]],
  ["monitor-bound-token-tab-authorization", "monitor: token com cnf separado do esquema por tab não passa sem proof (BK-X3)",
    gateConfig([route(relaxed("monitor"))]), fixture(), [[req({ headers: { authorization: [`DPoP\t${BOUND}`] } }), deny(401, "token.SCHEME", "monitor")]]],
  ["monitor-bound-token-after-eight-decoys", "monitor: token com cnf depois de oito candidatos de enfeite ainda conta como vinculado (BK-X3)",
    gateConfig([route(relaxed("monitor"))]), fixture(), [[req({ headers: { authorization: [...Array.from({ length: 8 }, (_, i) => `Bearer a${i}.b.c`), `DPoP ${BOUND}`] } }), deny(401, "token.MULTIPLE", "monitor")]]],
  ["monitor-user-with-device-after-eight-decoys", "monitor: usuário com aparelho não passa escondendo o token depois de oito candidatos de enfeite (BK-X3)",
    gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture({ devices: [device()] }),
    [[req({ headers: { authorization: [...Array.from({ length: 8 }, (_, i) => `Bearer a${i}.b.c`), `Bearer ${PLAIN}`] } }), deny(401, "token.MULTIPLE", "monitor")]]],
  ["monitor-plain-token-repeated-authorization", "monitor: Authorization repetido é recusado mesmo sem vínculo conhecido (BK-X3)",
    gateConfig([route(relaxed("monitor"))]), fixture(), [[req({ headers: { authorization: [`Bearer ${PLAIN}`, `Bearer ${PLAIN}`] } }), deny(401, "token.MULTIPLE", "monitor")]]],
  // Token que o gate não verificou ainda diz de quem é: o cadastro é consultado pelo sub não verificado (BK-X3).
  ["monitor-user-with-device-jwks-down", "monitor: usuário com aparelho não passa com outra chave quando o JWKS está fora do ar (BK-X3)",
    gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture({ devices: [device({ registeredJkts: [OJKT] })], down: ["jwks"] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(503, "unavailable.JWKS", "monitor")]]],
  ["monitor-user-with-device-repeated-authorization", "monitor: usuário com aparelho não passa escondendo o token num Authorization repetido (BK-X3)",
    gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture({ devices: [device()] }),
    [[req({ headers: { authorization: [`Bearer ${PLAIN}`, `Bearer ${PLAIN}`] } }), deny(401, "token.MULTIPLE", "monitor")]]],
  ["underscore-identity-header-refused", "Cabeçalho de identidade escrito com sublinhado é ambíguo e recusado em todo modo (BK-X13)",
    gateConfig(), fixture(), [[req({ headers: bearer(PLAIN, { "x_possessio_user": ["admin"], "possessio_context": ["x"] }) }), deny(400, "header.IDENTITY_SPELLING", "enforce", { remove: ["possessio-context", "x_possessio_user", "possessio_context"] })]]],
  ["monitor-underscore-identity-header-refused", "monitor: cabeçalho de identidade com sublinhado também é recusado (BK-X13)",
    gateConfig([route({ require: "dpop", ...relaxed("monitor") })]), fixture(), [[req({ headers: { "x_possessio_user": ["admin"] } }), deny(400, "header.IDENTITY_SPELLING", "monitor", { remove: ["x_possessio_user"] })]]],
  ["mtls-device-ok", "Rota dpop+device+mtls, fonte xfcc (adaptador opcional): certificado da borda igual ao registrado",
    gateConfig([route({ require: "dpop+device+mtls" })], XFCC_EDGE), fixture({ devices: [device({ certificateX5t: X5T })] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN }), { "x-forwarded-client-cert": [XFCC_OK] }) }), allow("enforce", { device_id: "device-1", "x5t#S256": X5T })]]],
  ["mtls-missing-certificate", "Rota com mtls sem certificado da borda: 403",
    gateConfig([route({ require: "dpop+device+mtls" })]), fixture({ devices: [device({ certificateX5t: X5T })] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN })) }), deny(403, "cert.MISSING")]]],
  ["xfcc-from-non-edge-ignored", "XFCC de chamador que não é borda é removido e ignorado (BK-E11, BK-X20)",
    gateConfig([route({ require: "dpop+device+mtls" })], XFCC_EDGE), fixture({ devices: [device({ certificateX5t: X5T })] }),
    [[req({ caller: "internal-gw", headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN }), { "x-forwarded-client-cert": [XFCC_OK] }) }), deny(403, "cert.MISSING", "enforce", { remove: ["x-forwarded-client-cert"] })]]],
  ["xfcc-from-unauthenticated-ignored", "XFCC de chamador não autenticado é ignorado",
    gateConfig([route({ require: "dpop+device+mtls" })], XFCC_EDGE), fixture({ devices: [device({ certificateX5t: X5T })] }),
    [[req({ caller: null, headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN }), { "x-forwarded-client-cert": [XFCC_OK] }) }), deny(403, "cert.MISSING")]]],
  ["xfcc-multiple-elements", "XFCC com mais de um elemento é recusado (BK-E13)",
    gateConfig([route({ require: "dpop+device+mtls" })], XFCC_EDGE), fixture({ devices: [device({ certificateX5t: X5T })] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN }), { "x-forwarded-client-cert": [`${XFCC_OK},${XFCC_OK}`] }) }), deny(403, "cert.XFCC_MULTIPLE")]]],
  ["xfcc-by-mismatch", "XFCC com By diferente da identidade de borda configurada (BK-E13)",
    gateConfig([route({ require: "dpop+device+mtls" })], { edge: { xfccBy: "spiffe://example.com/edge", certificateHeader: null } }), fixture({ devices: [device({ certificateX5t: X5T })] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN }), { "x-forwarded-client-cert": [`By=spiffe://example.com/other;${XFCC_OK}`] }) }), deny(403, "cert.XFCC_BY")]]],
  ["xfcc-hash-mismatch", "Hash do XFCC diferente do SHA-256 do certificado (BK-E12)",
    gateConfig([route({ require: "dpop+device+mtls" })], XFCC_EDGE), fixture({ devices: [device({ certificateX5t: X5T })] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN }), { "x-forwarded-client-cert": [XFCC_BAD_HASH] }) }), deny(403, "cert.HASH_MISMATCH")]]],
  ["mtls-other-certificate", "Certificado diferente do registrado: 403",
    gateConfig([route({ require: "dpop+device+mtls" })], XFCC_EDGE), fixture({ devices: [device({ certificateX5t: "outro-x5t" })] }),
    [[req({ headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN }), { "x-forwarded-client-cert": [XFCC_OK] }) }), deny(403, "device.CERTIFICATE_MISMATCH")]]],
  ["token-cnf-x5t-without-certificate", "Token com cnf.x5t#S256 sem certificado: anti-downgrade (BK-S1)", await (async () => { const t = await token({ cnf: { jkt: DJKT, "x5t#S256": X5T } }); return [gateConfig(), fixture(), [[req({ headers: dpopHeaders(t, await proof({ tok: t })) }), deny(401, "binding.MISSING_CERTIFICATE")]]]; })()].flat(),
  ["replay", "O mesmo proof duas vezes: o segundo cai por jti (BK-E44)",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(BOUND, replayProof) }), allow("enforce")], [req({ headers: dpopHeaders(BOUND, replayProof) }), deny(401, "proof.JTI")]]],
  ["jti-recorded-only-after-every-check", "Proof recusado numa etapa posterior não grava o jti (BK-E21, ST-09)",
    gateConfig([route({ require: "dpop+device" })]), fixture(),
    [[req({ headers: dpopHeaders(PLAIN, burnProof) }), deny(403, "device.UNKNOWN_DEVICE")],
      [{ ...req({ headers: dpopHeaders(PLAIN, burnProof) }), devices: [device()] }, allow("enforce", { device_id: "device-1" })]]],
  ["path-ambiguous-encoded-slash", "Caminho com %2F é recusado antes da rota (ST-08)",
    gateConfig(), fixture(), [[req({ path: "/v1/accounts%2F..%2Fadmin", headers: bearer(PLAIN) }), deny(403, "route.PATH_AMBIGUOUS")]]],
  ["path-ambiguous-dot-segment", "Caminho com .. é recusado antes da rota (ST-08)",
    gateConfig(), fixture(), [[req({ path: "/v1/accounts/../admin", headers: bearer(PLAIN) }), deny(403, "route.PATH_AMBIGUOUS")]]],
  ["path-ambiguous-double-slash", "Caminho com // é recusado antes da rota (ST-08)",
    gateConfig(), fixture(), [[req({ path: "/v1//accounts", headers: bearer(PLAIN) }), deny(403, "route.PATH_AMBIGUOUS")]]],
  // A3: caminho equivalente não pode cair numa rota mais fraca (ST-08, ST-115)
  ["path-ambiguous-encoded-letter", "Letra codificada (%61) é recusada: o backend leria /v1/accounts (ST-115)",
    gateConfig(), fixture(), [[req({ path: "/v1/%61ccounts", headers: bearer(PLAIN) }), deny(403, "route.PATH_AMBIGUOUS")]]],
  ["path-ambiguous-bad-escape", "Escape inválido é recusado antes da rota (ST-115)",
    gateConfig(), fixture(), [[req({ path: "/v1/accounts/%zz", headers: bearer(PLAIN) }), deny(403, "route.PATH_AMBIGUOUS")]]],
  ["path-case-takes-stronger-route", "Caixa diferente casa a rota sensível, nunca a padrão (ST-115)",
    gateConfig([route({ id: "pix", match: "/v1/pix/**", backend: "pix-api", require: "dpop+device" })]), fixture(),
    [[req({ path: "/V1/PIX/transfer", headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN, htu: `${ORIGIN}/V1/PIX/transfer` })) }),
      deny(403, "device.UNKNOWN_DEVICE", "enforce", { route: "pix" })]]],
  ["path-trailing-slash-exact-route", "Barra final casa a rota exata (ST-115)",
    gateConfig([route({ id: "pix-transfer", match: "/v1/pix/transfer", backend: "pix-api", require: "dpop+device" })]), fixture(),
    [[req({ path: "/v1/pix/transfer/", headers: dpopHeaders(PLAIN, await proof({ tok: PLAIN, htu: `${ORIGIN}/v1/pix/transfer/` })) }),
      deny(403, "device.UNKNOWN_DEVICE", "enforce", { route: "pix-transfer" })]]],
  ["path-encoded-reserved-allowed", "Escape de caractere que não é ambíguo (%20) passa e fica no htu",
    gateConfig(), fixture(), [[req({ path: "/v1/accounts/a%20b", headers: dpopHeaders(BOUND, await proof({ tok: BOUND, htu: `${ORIGIN}/v1/accounts/a%20b` })) }),
      allow("enforce", { htu: `${ORIGIN}/v1/accounts/a%20b` }, { route: "accounts" })]]],
  // A2: rota de aparelho sem sub não pula o vínculo (BK-S5, ST-116)
  ["device-no-subject", "Rota dpop+device com token sem sub: 403, mesmo com aparelho ativo para a chave (ST-116)",
    await (async () => { const t = await token({}, ["sub"]); return [gateConfig([route({ require: "dpop+device" })]), fixture({ devices: [device()] }),
      [[req({ headers: dpopHeaders(t, await proof({ tok: t })) }), deny(403, "device.NO_SUBJECT")]]]; })()].flat(),
  ["monitor-device-no-subject-bound-key", "monitor: token sem sub com chave de aparelho ativo não passa (BK-X3, ST-116)",
    await (async () => { const t = await token({}, ["sub"]); return [gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture({ devices: [device()] }),
      [[req({ headers: dpopHeaders(t, await proof({ tok: t })) }), deny(403, "device.NO_SUBJECT", "monitor")]]]; })()].flat(),
  ["monitor-device-no-subject-unknown-key", "monitor: token sem sub com chave sem aparelho passa e registra o motivo",
    await (async () => { const t = await token({}, ["sub"]); return [gateConfig([route({ require: "dpop+device", ...relaxed("monitor") })]), fixture(),
      [[req({ headers: dpopHeaders(t, await proof({ tok: t })) }), monitorAllow("device.NO_SUBJECT", { sub: null, device_id: null })]]]; })()].flat(),
  ["htu-from-configured-origin", "htu vem da origem configurada, não do host interno que o proxy recebeu (BK-E14)",
    gateConfig(), fixture(), [[req({ authority: "accounts.internal:8080", headers: dpopHeaders(BOUND, await proof({ tok: BOUND })) }), allow("enforce", { htu: `${ORIGIN}/v1/accounts` })]]],
  ["htu-query-ignored", "Query fica fora do htu",
    gateConfig(), fixture(), [[req({ path: "/v1/accounts?page=2", headers: dpopHeaders(BOUND, await proof({ tok: BOUND })) }), allow("enforce", { htu: `${ORIGIN}/v1/accounts` })]]],
  ["token-expired", "Token vencido: 401",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(await token({ cnf: { jkt: DJKT }, exp: NOW - 120 }), null) }), deny(401, "proof.MISSING")]]],
  ["token-expired-with-proof", "Token vencido com proof válido: 401 token.EXPIRED",
    await (async () => { const t = await token({ cnf: { jkt: DJKT }, exp: NOW - 120 }); return [gateConfig(), fixture(), [[req({ headers: dpopHeaders(t, await proof({ tok: t })) }), deny(401, "token.EXPIRED")]]]; })()].flat(),
  ["token-wrong-audience", "Token para outra audiência: 401",
    await (async () => { const t = await token({ cnf: { jkt: DJKT }, aud: "other" }); return [gateConfig(), fixture(), [[req({ headers: dpopHeaders(t, await proof({ tok: t })) }), deny(401, "token.AUDIENCE")]]]; })()].flat(),
  ["token-missing", "Sem Authorization: 401",
    gateConfig(), fixture(), [[req({ headers: { dpop: [await proof()] } }), deny(401, "token.MISSING")]]],
  ["token-multiple", "Dois Authorization: 401",
    gateConfig(), fixture(), [[req({ headers: { authorization: [`DPoP ${BOUND}`, `DPoP ${BOUND}`], dpop: [await proof({ tok: BOUND })] } }), deny(401, "token.MULTIPLE")]]],
  ["proof-wrong-htm", "Proof para outro método: 401",
    gateConfig(), fixture(), [[req({ method: "POST", headers: dpopHeaders(BOUND, await proof({ tok: BOUND })) }), deny(401, "proof.HTM")]]],
  ["www-authenticate-on-proof-error", "Recusa de proof devolve WWW-Authenticate do BK-S2",
    gateConfig(), fixture(), [[req({ headers: dpopHeaders(BOUND, await proof({ tok: "outro" })) }),
      deny(401, "proof.ATH", "enforce", { responseHeaders: { "www-authenticate": 'DPoP error="invalid_dpop_proof", algs="ES384 ES256"' } })]]],
  ["plain-headers-exception", "Backend com exceção de cabeçalhos simples recebe X-Possessio-* derivados da asserção (BK-X14)",
    gateConfig([route()], { plainHeaders: [{ backend: "accounts-api", trust: "hop-mtls", probeShowsNoVerify: true, operatorConfirmed: true, owner: "team-accounts", setAt: iso(NOW - DAY), expiresAt: iso(NOW + 60 * DAY) }] }),
    fixture(), [[req({ headers: dpopHeaders(BOUND, await proof({ tok: BOUND })) }), allow("enforce", { sub: "user-1" }, { set: { "x-possessio-user": "user-1", "x-possessio-mode": "enforce", "x-possessio-checks": "passed" } })]]],
  ["plain-headers-monitor-failed-checks", "Cabeçalhos simples dizem quando o pedido foi repassado com checagem recusada (BK-X10, BK-X14)",
    gateConfig([route(relaxed("monitor"))], { plainHeaders: [{ backend: "accounts-api", trust: "hop-mtls", probeShowsNoVerify: true, operatorConfirmed: true, owner: "team-accounts", setAt: iso(NOW - DAY), expiresAt: iso(NOW + 60 * DAY) }] }),
    fixture(), [[req({ headers: bearer(PLAIN) }), monitorAllow("proof.MISSING", {}, { set: { "x-possessio-mode": "monitor", "x-possessio-checks": "failed" } })]]],
  ...deviceCertCases,
  ...deviceCertRfcCases,
].map(([id, description, config, fx, steps]: any) => ({
  id, kind: "gate", description, config, fixture: fx,
  steps: (steps as [unknown, unknown][]).map(([request, expect]) => ({ request, expect })),
}));

const exp = (ok: boolean, reason?: string) => (ok ? { ok: true } : { ok: false, reason });
const gateConfigCases = [
  ["config-enforce-ok", "Rota em enforce sem dono nem prazo carrega", gateConfig(), exp(true)],
  ["config-monitor-ok", "monitor com dono e prazo de 13 dias carrega", gateConfig([route(relaxed("monitor"))]), exp(true)],
  ["config-monitor-without-owner", "monitor sem dono não carrega (BK-X4)", gateConfig([route(relaxed("monitor", { owner: null }))]), exp(false, "config.MODE_OWNER")],
  ["config-monitor-over-30-days", "monitor com prazo acima de 30 dias não carrega (BK-X4)", gateConfig([route(relaxed("monitor", { expiresAt: iso(NOW + 30 * DAY) }))]), exp(false, "config.MODE_EXPIRY")],
  ["config-off-without-expiry", "off sem prazo não carrega (BK-X4)", gateConfig([route(relaxed("off", { expiresAt: null }))]), exp(false, "config.MODE_EXPIRY")],
  ["config-unknown-mode", "Modo desconhecido não carrega (nunca vira modo mais fraco)", gateConfig([route({ mode: "audit" })]), exp(false, "config.MODE_UNKNOWN")],
  ["config-unknown-require", "Requisito desconhecido não carrega", gateConfig([route({ require: "dpop-or-bearer" })]), exp(false, "config.REQUIRE_UNKNOWN")],
  ["config-require-without-module", "Rota dbsc sem módulo registrado não carrega", gateConfig([route({ require: "dbsc" })]), exp(false, "config.MODULE_MISSING")],
  ["config-duplicate-route", "Duas rotas com o mesmo id não carregam", gateConfig([route(), route()]), exp(false, "config.ROUTE_DUPLICATE")],
  ["config-plain-headers-without-hop-mtls", "Cabeçalhos simples sem trust hop-mtls não carregam (BK-X14)",
    gateConfig([route()], { plainHeaders: [{ backend: "accounts-api", trust: "network", probeShowsNoVerify: true, operatorConfirmed: true, owner: "o", setAt: iso(NOW), expiresAt: iso(NOW + DAY) }] }), exp(false, "config.PLAIN_HEADERS")],
  ["config-plain-headers-without-confirmation", "Cabeçalhos simples sem confirmação do operador não carregam (BK-X14)",
    gateConfig([route()], { plainHeaders: [{ backend: "accounts-api", trust: "hop-mtls", probeShowsNoVerify: true, operatorConfirmed: false, owner: "o", setAt: iso(NOW), expiresAt: iso(NOW + DAY) }] }), exp(false, "config.PLAIN_HEADERS")],
  ["config-plain-headers-over-90-days", "Exceção de cabeçalhos simples acima de 90 dias não carrega (BK-X14)",
    gateConfig([route()], { plainHeaders: [{ backend: "accounts-api", trust: "hop-mtls", probeShowsNoVerify: true, operatorConfirmed: true, owner: "o", setAt: iso(NOW), expiresAt: iso(NOW + 91 * DAY) }] }), exp(false, "config.PLAIN_HEADERS")],
  ["config-route-case-collision", "Duas rotas que só diferem na caixa não carregam (ST-115)",
    gateConfig([route({ id: "a", match: "/v1/Accounts/**" }), route({ id: "b", match: "/v1/accounts/**", require: "dpop+device" })]), exp(false, "config.ROUTE_AMBIGUOUS")],
  ["config-route-match-encoded", "Padrão de rota com escape não carrega (ST-115)", gateConfig([route({ match: "/v1/%61ccounts/**" })]), exp(false, "config.ROUTE_MATCH")],
  ["config-mode-set-in-future", "monitor com setAt no futuro não carrega: o teto de 30 dias conta do relógio (BK-X4)",
    gateConfig([route(relaxed("monitor", { setAt: iso(NOW + 40 * DAY), expiresAt: iso(NOW + 60 * DAY) }))]), exp(false, "config.MODE_SET_AT")],
  ["config-token-without-audience", "Token sem audience configurada não carrega (nunca vira \"não confere\")",
    { ...gateConfig(), token: { issuer: ISS, jwks: JWKS } }, exp(false, "config.MALFORMED")],
  ["config-token-without-issuer", "Token sem issuer configurado não carrega",
    { ...gateConfig(), token: { audience: AUD, jwks: JWKS } }, exp(false, "config.MALFORMED")],
  ["config-route-match-invalid", "Padrão de rota fora do formato (exato ou /**) não carrega", gateConfig([route({ match: "/v1/*/accounts" })]), exp(false, "config.ROUTE_MATCH")],
  // Fonte do certificado da borda (S-0062, BK-OS03): uma só, nunca duas valendo juntas.
  ["config-cert-source-rfc9440-ok", "certificateSource rfc9440 explícito carrega", gateConfig([route()], { edge: { certificateSource: "rfc9440" } }), exp(true)],
  ["config-cert-source-xfcc-ok", "certificateSource xfcc com xfccBy carrega (adaptador opcional)",
    gateConfig([route()], { edge: { certificateSource: "xfcc", xfccBy: "spiffe://example.com/edge" } }), exp(true)],
  ["config-cert-source-unknown", "certificateSource desconhecido não carrega", gateConfig([route()], { edge: { certificateSource: "cf-client-cert" } }), exp(false, "config.EDGE")],
  ["config-cert-source-xfccby-without-xfcc", "xfccBy com a fonte rfc9440 não carrega (duas fontes)",
    gateConfig([route()], { edge: { certificateSource: "rfc9440", xfccBy: "spiffe://example.com/edge" } }), exp(false, "config.EDGE")],
  ["config-cert-source-both-legacy", "xfccBy e certificateHeader juntos, sem certificateSource, não carregam",
    gateConfig([route()], { edge: { xfccBy: "spiffe://example.com/edge", certificateHeader: "x-client-cert" } }), exp(false, "config.EDGE")],
  ["config-cert-source-header-without-name", "certificateSource header sem certificateHeader não carrega",
    gateConfig([route()], { edge: { certificateSource: "header" } }), exp(false, "config.EDGE")],
  ["config-cert-source-header-other-source", "certificateHeader igual a um cabeçalho de outra fonte não carrega",
    gateConfig([route()], { edge: { certificateSource: "header", certificateHeader: "Client-Cert" } }), exp(false, "config.EDGE")],
].map(([id, description, config, expect]) => ({ id, kind: "gate-config", description, config, fixture: { now: NOW }, expect }));

// Verificador do Possessio-Context no backend (BK-X11).
const CTX_HTU = `${ORIGIN}/v1/accounts`;
async function ctx(o: { key?: Jwk; kid?: string; header?: Record<string, unknown>; claims?: Record<string, unknown>; drop?: string[] } = {}) {
  const c: Record<string, unknown> = { iss: GATE_ISS, aud: "accounts-api", iat: NOW, exp: NOW + 30, jti: `ctx-${++counter}`, sub: "user-1", jkt: DJKT,
    mode: "enforce", htm: "GET", htu: CTX_HTU, rid: "req-1", ...(o.claims ?? {}) };
  for (const d of o.drop ?? []) delete c[d];
  return jws(o.key ?? GATE, { alg: "ES256", typ: "possessio-context+jwt", kid: o.kid ?? "gate-1", ...(o.header ?? {}) }, c);
}
const CTX_JWKS = { keys: [{ ...pub(GATE), kid: "gate-1", use: "sig", alg: "ES256" }] };
const cconf = (extra: Record<string, unknown> = {}) => ({ now: NOW, skew: 5, issuer: GATE_ISS, audience: "accounts-api", jwks: CTX_JWKS, ...extra });
const creq = (headers: string[], extra: Record<string, unknown> = {}) => ({ headers, method: "GET", htu: CTX_HTU, ...extra });
const cok = { ok: true, sub: "user-1" };
const cno = (reason: string) => ({ ok: false, reason });
const ctxReplay = await ctx();
const tampered = (await ctx()).replace(/\.([^.]+)\./, (_m, p) => `.${b64u(enc.encode(JSON.stringify({ ...JSON.parse(Buffer.from(p, "base64url").toString()), sub: "admin" })))}.`);

const context = [
  ["context-ok", "Asserção válida", cconf(), [[creq([await ctx()]), cok]]],
  ["context-missing", "Sem cabeçalho", cconf(), [[creq([]), cno("MISSING")]]],
  ["context-multiple", "Dois cabeçalhos", cconf(), [[creq([await ctx(), await ctx()]), cno("MULTIPLE")]]],
  ["context-malformed", "Duas partes", cconf(), [[creq(["abc.def"]), cno("MALFORMED")]]],
  ["context-typ", "typ diferente", cconf(), [[creq([await ctx({ header: { typ: "JWT" } })]), cno("TYP")]]],
  ["context-alg-none", "alg none", cconf(), [[creq([await ctx({ header: { alg: "none" } })]), cno("ALG")]]],
  ["context-unknown-kid", "kid fora do JWKS", cconf(), [[creq([await ctx({ kid: "gate-x" })]), cno("UNKNOWN_KEY")]]],
  ["context-other-key", "Assinada por outra chave com o mesmo kid", cconf(), [[creq([await ctx({ key: GATE_OTHER })]), cno("SIGNATURE")]]],
  ["context-tampered", "sub trocado depois da assinatura", cconf(), [[creq([tampered]), cno("SIGNATURE")]]],
  ["context-issuer", "Outro emissor", cconf(), [[creq([await ctx({ claims: { iss: "https://other.example.com" } })]), cno("ISSUER")]]],
  ["context-audience", "Para outro backend", cconf(), [[creq([await ctx({ claims: { aud: "other-api" } })]), cno("AUDIENCE")]]],
  ["context-lifetime", "Vida acima de 30 s", cconf(), [[creq([await ctx({ claims: { exp: NOW + 31 } })]), cno("LIFETIME")]]],
  ["context-expired", "Vencida além da tolerância", cconf(), [[creq([await ctx({ claims: { iat: NOW - 40, exp: NOW - 10 } })]), cno("EXPIRED")]]],
  ["context-expired-within-skew", "Vencida dentro da tolerância", cconf(), [[creq([await ctx({ claims: { iat: NOW - 33, exp: NOW - 3 } })]), cok]]],
  ["context-future", "iat no futuro além da tolerância", cconf(), [[creq([await ctx({ claims: { iat: NOW + 10, exp: NOW + 30 } })]), cno("NOT_YET_VALID")]]],
  ["context-htm", "Outro método", cconf(), [[creq([await ctx()], { method: "POST" }), cno("HTM")]]],
  ["context-htu", "Outro caminho", cconf(), [[creq([await ctx()], { htu: `${ORIGIN}/v1/admin` }), cno("HTU")]]],
  ["context-htu-normalized", "Mesma URL com maiúsculas, porta padrão e query", cconf(), [[creq([await ctx()], { htu: "HTTPS://API.example.com:443/v1/accounts?x=1" }), cok]]],
  ["context-replay", "Mesma asserção duas vezes", cconf(), [[creq([ctxReplay]), cok], [creq([ctxReplay]), cno("JTI")]]],
  ["context-missing-jti", "Sem jti", cconf(), [[creq([await ctx({ drop: ["jti"] })]), cno("MALFORMED")]]],
  ["context-missing-exp", "Sem exp", cconf(), [[creq([await ctx({ drop: ["exp"] })]), cno("MALFORMED")]]],
].map(([id, description, config, steps]: any) => ({
  id, kind: "context", description, config,
  steps: (steps as [unknown, unknown][]).map(([request, expect]) => ({ request, expect })),
}));

writeFileSync(OUT, JSON.stringify({
  $comment: "Gerado por tools/contract/generate-gate.ts. Contrato do gate e do Possessio-Context: veja spec/contract/README.md. Não edite à mão.",
  version: 1,
  cases: [...gate, ...gateConfigCases, ...context],
}, null, 2) + "\n");
console.log(`ok: ${gate.length} gate, ${gateConfigCases.length} gate-config, ${context.length} context em ${OUT}`);

// ---------------------------------------------------------------------------------------------------------
// Matriz de vínculo ao aparelho (spec/contract/gate-device-matrix-cases.json).
//
// Enumera os fatos que decidem `bound` numa rota `dpop+device` (modo, cadastro no ar, token com ou sem `sub`
// e `cnf`, usuário com ou sem aparelho, proof ausente ou de chave desconhecida, inativa, de outro usuário ou
// do próprio) e monta um pedido de verdade para cada combinação. O ESPERADO não é escrito aqui: sai do modelo
// formal (`lake exe oracle device`, `verdict` sobre `deviceRequest` em formal/PossessioFormal/Suite/Gate.lean).
// O gate tem de dar a classe de veredito do modelo (allow, deny, unavailable) em todos os casos.
const MATRIX_OUT = join(ROOT, "spec/contract/gate-device-matrix-cases.json");
const MATRIX_FACTS = join(ROOT, "spec/contract/gate-device-matrix-facts.json");
type KeyState = "none" | "unknown" | "inactive" | "activeOther" | "activeSame";
const matrix: { id: string; description: string; config: unknown; fixture: unknown; request: unknown; facts: Record<string, unknown> }[] = [];
for (const mode of ["off", "monitor", "enforce"]) for (const registryUp of [true, false]) for (const subKnown of [true, false])
  for (const userDevice of (subKnown ? ["none", "active", "revoked"] : ["none"]) as ("none" | "active" | "revoked")[]) for (const key of ["none", "unknown", "inactive", "activeOther", "activeSame"] as KeyState[]) {
    const userHasDevice = userDevice !== "none"; // BK-X3: já foi vinculado, ativo ou revogado
    if (key === "activeSame" && !(subKnown && userDevice === "active")) continue;
    for (const cnf of key === "none" ? ["none", "same"] : ["none", "same", "other"]) {
      const devices: unknown[] = [];
      if (userHasDevice && key !== "activeSame") devices.push(device({ deviceId: "device-own", registeredJkts: [OJKT], active: userDevice === "active" }));
      if (key === "inactive") devices.push(device({ deviceId: "device-k", subject: "user-2", active: false }));
      if (key === "activeOther") devices.push(device({ deviceId: "device-k", subject: "user-2" }));
      if (key === "activeSame") devices.push(device());
      const claims = cnf === "none" ? {} : { cnf: { jkt: cnf === "same" ? DJKT : OJKT } };
      const tok = await token(claims, subKnown ? [] : ["sub"]);
      const headers = dpopHeaders(tok, key === "none" ? null : await proof({ tok }));
      const r = route({ require: "dpop+device", ...(mode === "enforce" ? {} : relaxed(mode)) });
      const id = `matrix-${mode}-${registryUp ? "up" : "down"}-${subKnown ? "sub" : "nosub"}-${userDevice === "active" ? "dev" : userDevice === "revoked" ? "revdev" : "nodev"}-key_${key}-cnf_${cnf}`;
      matrix.push({
        id, description: `modo ${mode}; cadastro ${registryUp ? "no ar" : "fora do ar"}; ${subKnown ? "token com sub" : "token sem sub"}; usuário ${userDevice === "active" ? "com aparelho" : userDevice === "revoked" ? "com aparelho revogado" : "sem aparelho"}; chave do proof: ${key}; cnf: ${cnf}`,
        config: gateConfig([r]), fixture: fixture({ devices, down: registryUp ? [] : ["registry"] }), request: req({ headers }),
        facts: { id, mode, tokenCnf: cnf !== "none", hasProof: key !== "none", key: key === "none" ? "unknown" : key === "activeSame" || subKnown || key !== "activeOther" ? key : "activeOther",
          subjectKnown: subKnown, subjectHasDevice: userHasDevice, registryUp, otherChecksOk: key !== "none" && cnf !== "other" },
      });
    }
  }
writeFileSync(MATRIX_FACTS, JSON.stringify({ $comment: "Gerado por tools/contract/generate-gate.ts. Fatos de cada caso da matriz; entrada de `lake exe oracle device`.", cases: matrix.map((m) => m.facts) }, null, 1) + "\n");
const oracle = Bun.spawnSync(["lake", "exe", "oracle", "device", MATRIX_FACTS], { cwd: join(ROOT, "formal"), stdout: "pipe", stderr: "pipe" });
if (oracle.exitCode !== 0) { console.error(`oráculo falhou:\n${oracle.stderr.toString()}`); process.exit(1); }
const verdicts = new Map<string, string>();
for (const line of oracle.stdout.toString().split("\n")) if (line.trim().startsWith("{")) { const o = JSON.parse(line); verdicts.set(o.id, o.verdict); }
writeFileSync(MATRIX_OUT, JSON.stringify({
  $comment: "Gerado por tools/contract/generate-gate.ts; o veredito esperado de cada caso vem do modelo formal (formal/Oracle.lean). Não editar à mão.",
  version: 1,
  cases: matrix.map((m) => {
    const v = verdicts.get(m.id);
    if (!v) throw new Error(`oráculo sem resposta para ${m.id}`);
    return { id: m.id, kind: "gate-matrix", description: m.description, config: m.config, fixture: m.fixture, request: m.request, expect: { verdict: v } };
  }),
}, null, 1) + "\n");
const tally: Record<string, number> = {};
for (const v of verdicts.values()) tally[v] = (tally[v] ?? 0) + 1;
console.log(`ok: ${matrix.length} casos da matriz de aparelho em ${MATRIX_OUT} (${Object.entries(tally).map(([k, v]) => `${k}=${v}`).join(" ")})`);

// ---------------------------------------------------------------------------------------------------------
// Matriz das rotas que não exigem aparelho (spec/contract/gate-token-route-matrix-cases.json).
//
// Enumera, para as exigências `dpop`, `dbsc` e `dbsc-or-dpop`: modo, cadastro no ar, o que o pedido apresenta
// (nada, token ao portador, token DPoP sem cnf com prova, token vinculado com a própria prova), sessão do
// navegador presente ou não, e o usuário do token (sem sub, sem aparelho, com aparelho, com aparelho revogado).
// O ESPERADO sai do modelo formal (`lake exe oracle token-route`, `tokenRouteVerdict`).
// `fixture.session` diz ao teste o que o módulo de sessão responde: "none" (sem sessão) ou "passed".
const TR_OUT = join(ROOT, "spec/contract/gate-token-route-matrix-cases.json");
const TR_FACTS = join(ROOT, "spec/contract/gate-token-route-matrix-facts.json");
type Cred = "none" | "bearer" | "dpop-nocnf" | "conforming";
const trMatrix: { id: string; description: string; config: unknown; fixture: unknown; request: unknown; facts: Record<string, unknown> }[] = [];
for (const require of ["dpop", "dbsc", "dbsc-or-dpop"]) for (const mode of ["off", "monitor", "enforce"]) for (const registryUp of [true, false]) {
  const creds: Cred[] = require === "dpop" ? ["bearer", "dpop-nocnf", "conforming"] : require === "dbsc" ? ["none", "bearer"] : ["none", "bearer", "dpop-nocnf", "conforming"];
  for (const cred of creds) {
    const tokenPath = require === "dpop" || (require === "dbsc-or-dpop" && (cred === "dpop-nocnf" || cred === "conforming"));
    for (const session of tokenPath ? ["none"] : ["none", "passed"]) for (const user of cred === "none" ? ["nosub"] : ["nosub", "nodev", "dev", "revdev"]) {
      const devices: unknown[] = user === "dev" || user === "revdev" ? [device({ deviceId: "device-own", registeredJkts: [OJKT], active: user === "dev" })] : [];
      const drop = user === "nosub" ? ["sub"] : [];
      let headers: Record<string, string[]> = {};
      if (cred === "bearer") headers = bearer(await token({}, drop));
      if (cred === "dpop-nocnf") { const tok = await token({}, drop); headers = dpopHeaders(tok, await proof({ tok })); }
      if (cred === "conforming") { const tok = await token({ cnf: { jkt: DJKT } }, drop); headers = dpopHeaders(tok, await proof({ tok })); }
      const r = route({ require, ...(mode === "enforce" ? {} : relaxed(mode)) });
      const id = `tr-${require}-${mode}-${registryUp ? "up" : "down"}-${cred}-session_${session}-${user}`;
      trMatrix.push({
        id, description: `rota ${require}; modo ${mode}; cadastro ${registryUp ? "no ar" : "fora do ar"}; pedido: ${cred}; sessão: ${session}; usuário: ${user}`,
        config: gateConfig([r]), fixture: fixture({ devices, down: registryUp ? [] : ["registry"], session }), request: req({ headers }),
        facts: { id, mode, tokenCnf: cred === "conforming", subjectKnown: cred !== "none" && user !== "nosub", subjectHasDevice: user === "dev" || user === "revdev",
          registryUp, hasProof: cred === "dpop-nocnf" || cred === "conforming", checksOk: tokenPath ? cred === "conforming" : session === "passed" },
      });
    }
  }
}
writeFileSync(TR_FACTS, JSON.stringify({ $comment: "Gerado por tools/contract/generate-gate.ts. Fatos de cada caso da matriz das rotas sem aparelho; entrada de `lake exe oracle token-route`.", cases: trMatrix.map((m) => m.facts) }, null, 1) + "\n");
const trOracle = Bun.spawnSync(["lake", "exe", "oracle", "token-route", TR_FACTS], { cwd: join(ROOT, "formal"), stdout: "pipe", stderr: "pipe" });
if (trOracle.exitCode !== 0) { console.error(`oráculo falhou:\n${trOracle.stderr.toString()}`); process.exit(1); }
const trVerdicts = new Map<string, string>();
for (const line of trOracle.stdout.toString().split("\n")) if (line.trim().startsWith("{")) { const o = JSON.parse(line); trVerdicts.set(o.id, o.verdict); }
writeFileSync(TR_OUT, JSON.stringify({
  $comment: "Gerado por tools/contract/generate-gate.ts; o veredito esperado de cada caso vem do modelo formal (formal/Oracle.lean). Não editar à mão.",
  version: 1,
  cases: trMatrix.map((m) => {
    const v = trVerdicts.get(m.id);
    if (!v) throw new Error(`oráculo sem resposta para ${m.id}`);
    return { id: m.id, kind: "gate-token-route-matrix", description: m.description, config: m.config, fixture: m.fixture, request: m.request, expect: { verdict: v } };
  }),
}, null, 1) + "\n");
const trTally: Record<string, number> = {};
for (const v of trVerdicts.values()) trTally[v] = (trTally[v] ?? 0) + 1;
console.log(`ok: ${trMatrix.length} casos da matriz das rotas sem aparelho em ${TR_OUT} (${Object.entries(trTally).map(([k, v]) => `${k}=${v}`).join(" ")})`);
