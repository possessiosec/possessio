#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/vectors/vectors.json com uma implementação independente (WebCrypto do
// Bun + OpenSSL), para que Swift, Kotlin, o servidor e a integração JVM sejam testados contra o mesmo
// resultado sem que nenhuma delas seja a referência de si mesma.
//
// Uso: bun tools/vectors/generate.ts            (mantém as chaves existentes)
//      bun tools/vectors/generate.ts --rotate   (gera chaves novas)
//
// As chaves aqui são de teste, públicas por definição. Nunca use em produção.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPublicKey, verify as nodeVerify } from "node:crypto";

const OUT = join(import.meta.dir, "../../spec/vectors/vectors.json");
const enc = new TextEncoder();
const b64u = (b: ArrayBuffer | Uint8Array) => Buffer.from(new Uint8Array(b)).toString("base64url");
const fromB64u = (s: string) => new Uint8Array(Buffer.from(s, "base64url"));
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

type PrivJwk = { kty: "EC"; crv: "P-256"; x: string; y: string; d: string };

async function newKey(predicate: (j: PrivJwk) => boolean = () => true): Promise<PrivJwk> {
  for (let i = 0; i < 100_000; i++) {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    const j = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as PrivJwk;
    if (predicate(j)) return { kty: "EC", crv: "P-256", x: j.x, y: j.y, d: j.d };
  }
  throw new Error("nenhuma chave satisfez o predicado");
}

async function thumbprint(j: PrivJwk) {
  return b64u(await sha256(enc.encode(`{"crv":"${j.crv}","kty":"${j.kty}","x":"${j.x}","y":"${j.y}"}`)));
}

async function signRaw(j: PrivJwk, data: Uint8Array) {
  const key = await crypto.subtle.importKey("jwk", { ...j, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data));
}

/** DER mínimo de SEQUENCE{INTEGER r, INTEGER s}; conferido abaixo pelo OpenSSL do Node. */
function rawToDer(raw: Uint8Array): Uint8Array {
  const int = (v: Uint8Array) => {
    let i = 0;
    while (i < v.length - 1 && v[i] === 0) i++;
    let b = v.slice(i);
    if (b[0] & 0x80) b = new Uint8Array([0, ...b]);
    return new Uint8Array([0x02, b.length, ...b]);
  };
  const body = new Uint8Array([...int(raw.slice(0, 32)), ...int(raw.slice(32))]);
  return new Uint8Array([0x30, body.length, ...body]);
}

async function derCase(j: PrivJwk, want: (raw: Uint8Array) => boolean, label: string) {
  const pub = createPublicKey({ key: { kty: "EC", crv: "P-256", x: j.x, y: j.y }, format: "jwk" });
  for (let i = 0; i < 1_000_000; i++) {
    const msg = enc.encode(`possessio-der-${label}-${i}`);
    const raw = await signRaw(j, msg);
    if (!want(raw)) continue;
    const der = rawToDer(raw);
    if (!nodeVerify("sha256", msg, { key: pub, dsaEncoding: "der" }, der)) throw new Error("DER inválido");
    if (!nodeVerify("sha256", msg, { key: pub, dsaEncoding: "ieee-p1363" }, raw)) throw new Error("raw inválido");
    return { label, message: b64u(msg), der: b64u(der), raw: b64u(raw) };
  }
  throw new Error(`caso DER ${label} não encontrado`);
}

function run(cmd: string[]) {
  const p = Bun.spawnSync(cmd, { stderr: "pipe" });
  if (p.exitCode !== 0) throw new Error(`${cmd.join(" ")}: ${p.stderr.toString()}`);
  return p.stdout;
}

// Lê o arquivo gerado antes (chaves e cadeias estáveis entre rodadas), sem checar a existência antes: só a
// ausência (ENOENT) conta como "não há anterior"; qualquer outro erro de leitura ou JSON quebrado para a geração.
function readPrevious(path: string): any {
  if (process.argv.includes("--rotate")) return undefined;
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw e;
  }
  return JSON.parse(text);
}
const previous = readPrevious(OUT);

const keys: Record<string, PrivJwk> = previous?.keys ?? {
  primary: await newKey(),
  // x com zero à esquerda: pega implementações que cortam para 31 bytes (~1 em 256 chaves)
  leadingZeroX: await newKey((j) => fromB64u(j.x)[0] === 0),
  leadingZeroY: await newKey((j) => fromB64u(j.y)[0] === 0),
};

const thumbprints = await Promise.all(Object.entries(keys).map(async ([name, k]) => ({
  key: name, jwk: { kty: k.kty, crv: k.crv, x: k.x, y: k.y }, jkt: await thumbprint(k),
})));

// RFC 7638 §3.1 (RSA) — garante que a canonização segue a RFC, não só a nós mesmos.
const rfc7638 = {
  jwk: {
    kty: "RSA",
    n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
    e: "AQAB",
  },
  jkt: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
};

const tokens = ["Kz~8mXK1EBQgv-5BUyAmhRM6aOBy", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2ln", "a"];
const ath = await Promise.all(tokens.map(async (t) => ({ accessToken: t, ath: b64u(await sha256(enc.encode(t))) })));

// Regra de htu da biblioteca: esquema e host em minúsculas, porta padrão omitida,
// caminho como veio (sem decodificar), caminho vazio vira "/", sem query e fragmento.
const htu = [
  { url: "https://API.Example.com/v1/accounts?x=1#frag", htu: "https://api.example.com/v1/accounts" },
  { url: "https://api.example.com:443/v1/a", htu: "https://api.example.com/v1/a" },
  { url: "https://api.example.com:8443/v1/a", htu: "https://api.example.com:8443/v1/a" },
  { url: "http://api.example.com:80/v1/a", htu: "http://api.example.com/v1/a" },
  { url: "HTTPS://api.example.com", htu: "https://api.example.com/" },
  { url: "https://api.example.com/a%2Fb/c%20d", htu: "https://api.example.com/a%2Fb/c%20d" },
  { url: "https://api.example.com//double//slash/", htu: "https://api.example.com//double//slash/" },
];

// Formas não canônicas que toda implementação recusa (em vez de normalizar): porta com zero à
// esquerda, porta fora de 1..65535 e host terminado em ponto.
const htuInvalid = [
  "https://api.example.com:0443/v1/a",
  "https://api.example.com:08443/v1/a",
  "http://api.example.com:080/v1/a",
  "https://api.example.com:0/v1/a",
  "https://api.example.com:65536/v1/a",
  "https://api.example.com./v1/a",
];

const der = [
  await derCase(keys.primary, () => true, "typical"),
  await derCase(keys.primary, (r) => r[0] === 0, "r-leading-zero"),
  await derCase(keys.primary, (r) => r[32] === 0, "s-leading-zero"),
  await derCase(keys.primary, (r) => r[0] >= 0x80 && r[32] >= 0x80, "both-high-bit"),
];

// Certificado autoassinado novo, para x5t#S256 (RFC 8705 §3.1). O hash vem do OpenSSL.
let certificate = previous?.certificate;
if (!certificate) {
  const dir = mkdtempSync(join(tmpdir(), "possessio-vec-"));
  run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"), "-days", "3650",
    "-subj", "/CN=possessio test device", "-addext", "subjectAltName=URI:urn:example:device:test-device-1"]);
  run(["openssl", "x509", "-in", join(dir, "c.pem"), "-outform", "DER", "-out", join(dir, "c.der")]);
  const hex = run(["openssl", "dgst", "-sha256", "-r", join(dir, "c.der")]).toString().split(" ")[0].trim();
  const derBytes = readFileSync(join(dir, "c.der"));
  certificate = {
    pem: readFileSync(join(dir, "c.pem"), "utf8"),
    der: b64u(derBytes),
    sha256Hex: hex,
    x5tS256: b64u(Buffer.from(hex, "hex")),
    sanUri: "urn:example:device:test-device-1",
  };
}

// Pin SPKI (RFC 7469): base64(SHA-256(SubjectPublicKeyInfo DER)), calculado pelo OpenSSL.
{
  const dir = mkdtempSync(join(tmpdir(), "possessio-spki-"));
  writeFileSync(join(dir, "c.pem"), certificate.pem);
  run(["openssl", "x509", "-in", join(dir, "c.pem"), "-pubkey", "-noout", "-out", join(dir, "pub.pem")]);
  run(["openssl", "pkey", "-pubin", "-in", join(dir, "pub.pem"), "-outform", "DER", "-out", join(dir, "spki.der")]);
  const spki = readFileSync(join(dir, "spki.der"));
  certificate = { ...certificate, spkiDer: b64u(spki), spkiSha256: Buffer.from(await sha256(new Uint8Array(spki))).toString("base64") };
  const dates = run(["openssl", "x509", "-in", join(dir, "c.pem"), "-noout", "-startdate", "-enddate"]).toString();
  const date = (k: string) => Math.floor(Date.parse(dates.match(new RegExp(`${k}=(.*)`))![1].trim()) / 1000);
  certificate = { ...certificate, notBefore: date("notBefore"), notAfter: date("notAfter") };
}

// Proof DPoP assinado aqui, validado pelos testes do validador com relógio fixo.
const proofIat = 1_800_000_000;
const accessToken = tokens[1];
const proofHeader = { typ: "dpop+jwt", alg: "ES256", jwk: { kty: "EC", crv: "P-256", x: keys.primary.x, y: keys.primary.y } };
const proofPayload = {
  jti: "6c1f3a3e-5f0b-4f43-8c57-1d1c1b8f3a11",
  htm: "POST",
  htu: "https://api.example.com/v1/transfers",
  iat: proofIat,
  ath: ath[1].ath,
  nonce: "test-nonce-1",
};
const signingInput = `${b64u(enc.encode(JSON.stringify(proofHeader)))}.${b64u(enc.encode(JSON.stringify(proofPayload)))}`;
const proof = `${signingInput}.${b64u(await signRaw(keys.primary, enc.encode(signingInput)))}`;

// S-0064: chave P-384 e proof ES384 de exemplo, à parte de thumbprints (que são P-256 em todos os SDKs). A chave
// fica a mesma entre execuções; o proof é assinado de novo, como o ES256 acima.
type PrivJwk384 = { kty: "EC"; crv: "P-384"; x: string; y: string; d: string };
const p384Key: PrivJwk384 = previous?.p384?.key ?? await (async () => {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);
  const j = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as PrivJwk384;
  return { kty: "EC", crv: "P-384", x: j.x, y: j.y, d: j.d };
})();
const p384Jkt = b64u(await sha256(enc.encode(`{"crv":"P-384","kty":"EC","x":"${p384Key.x}","y":"${p384Key.y}"}`)));
const p384Header = { typ: "dpop+jwt", alg: "ES384", jwk: { kty: "EC", crv: "P-384", x: p384Key.x, y: p384Key.y } };
const p384Input = `${b64u(enc.encode(JSON.stringify(p384Header)))}.${b64u(enc.encode(JSON.stringify(proofPayload)))}`;
const p384Signer = await crypto.subtle.importKey("jwk", { ...p384Key, ext: true }, { name: "ECDSA", namedCurve: "P-384" }, false, ["sign"]);
const p384Proof = `${p384Input}.${b64u(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, p384Signer, enc.encode(p384Input))))}`;

// Vínculo da atestação com a sessão (BK-B8): clientDataHash = SHA-256 de
// "possessio-attest-v1.<challenge>.<jkt>.<spki>", spki = base64url(SHA-256(SPKI)) do mTLS ou "-".
const attestPrefix = "possessio-attest-v1";
const spkiB64u = Buffer.from(certificate.spkiSha256, "base64").toString("base64url");
const attestBinding = await Promise.all([
  { challenge: b64u(enc.encode("possessio-attest-challenge-0001")), jkt: thumbprints[0].jkt, spki: spkiB64u },
  { challenge: b64u(enc.encode("possessio-attest-challenge-0002")), jkt: thumbprints[1].jkt, spki: "-" },
].map(async (c) => {
  const input = `${attestPrefix}.${c.challenge}.${c.jkt}.${c.spki}`;
  return { ...c, input, clientDataHash: b64u(await sha256(enc.encode(input))) };
}));

const out = {
  $comment: "Gerado por tools/vectors/generate.ts (WebCrypto + OpenSSL). Chaves de TESTE, públicas. Não edite à mão.",
  keys,
  rfc7638,
  thumbprints,
  ath,
  htu,
  htuInvalid,
  der,
  certificate,
  attestBinding,
  proof: {
    jwt: proof,
    accessToken,
    method: "POST",
    url: "https://api.example.com/v1/transfers",
    nonce: proofPayload.nonce,
    iat: proofIat,
    jkt: thumbprints[0].jkt,
  },
  p384: {
    key: p384Key,
    jkt: p384Jkt,
    proof: { jwt: p384Proof, accessToken, method: "POST", url: "https://api.example.com/v1/transfers", nonce: proofPayload.nonce, iat: proofIat },
  },
};
writeFileSync(OUT, JSON.stringify(out, null, 2) + "\n");
console.log(`ok: ${OUT}`);

// ---------------------------------------------------------------------------------------------
// Atestação no servidor (BK-B14..B19): spec/vectors/attestation.json.
// Cadeias sintéticas sob raízes de TESTE feitas pelo OpenSSL; CBOR e DER montados aqui, sem
// usar as bibliotecas testadas. As raízes reais (Apple, Google) nunca assinam nada aqui.
const ATT_OUT = join(import.meta.dir, "../../spec/vectors/attestation.json");
const previousAtt = readPrevious(ATT_OUT);

const cat = (...a: Uint8Array[]) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

// CBOR (RFC 8949) mínimo: inteiros, bytes, texto, array e mapa, sempre com tamanho definido e curto.
function cborHead(major: number, n: number): Uint8Array {
  if (n < 24) return new Uint8Array([(major << 5) | n]);
  if (n < 0x100) return new Uint8Array([(major << 5) | 24, n]);
  if (n < 0x10000) return new Uint8Array([(major << 5) | 25, n >> 8, n & 0xff]);
  return new Uint8Array([(major << 5) | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}
type Cbor = number | string | Uint8Array | Cbor[] | Map<Cbor, Cbor>;
function cbor(v: Cbor): Uint8Array {
  if (typeof v === "number") return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
  if (typeof v === "string") { const b = enc.encode(v); return cat(cborHead(3, b.length), b); }
  if (v instanceof Uint8Array) return cat(cborHead(2, v.length), v);
  if (Array.isArray(v)) return cat(cborHead(4, v.length), ...v.map(cbor));
  return cat(cborHead(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)]));
}

// DER mínimo para a extensão da Key Attestation.
function derLen(n: number) { return n < 0x80 ? new Uint8Array([n]) : n < 0x100 ? new Uint8Array([0x81, n]) : new Uint8Array([0x82, n >> 8, n & 0xff]); }
const tlv = (tag: number[] | number, body: Uint8Array) => cat(new Uint8Array(Array.isArray(tag) ? tag : [tag]), derLen(body.length), body);
const derInt = (n: number) => { const b: number[] = []; let x = n; do { b.unshift(x & 0xff); x = Math.floor(x / 256); } while (x > 0); if (b[0] & 0x80) b.unshift(0); return tlv(0x02, new Uint8Array(b)); };
const derEnum = (n: number) => tlv(0x0a, new Uint8Array([n]));
const derOctets = (b: Uint8Array) => tlv(0x04, b);
const derSeq = (...a: Uint8Array[]) => tlv(0x30, cat(...a));
const derBool = (v: boolean) => tlv(0x01, new Uint8Array([v ? 0xff : 0]));

function ossl(dir: string, ...args: string[]) { return run(["openssl", ...args.map((a) => a.replaceAll("@", dir + "/"))]); }

/** Cria uma CA de teste: raiz autoassinada e intermediária. */
function testCa(dir: string, name: string, curve: string) {
  ossl(dir, "req", "-x509", "-newkey", "ec", "-pkeyopt", `ec_paramgen_curve:${curve}`, "-nodes", "-keyout", `@${name}-root.key`,
    "-out", `@${name}-root.pem`, "-days", "7300", "-subj", `/CN=Possessio TEST ${name} Root`,
    "-addext", "basicConstraints=critical,CA:true", "-addext", "keyUsage=critical,keyCertSign,cRLSign");
  ossl(dir, "req", "-new", "-newkey", "ec", "-pkeyopt", `ec_paramgen_curve:${curve}`, "-nodes", "-keyout", `@${name}-int.key`,
    "-out", `@${name}-int.csr`, "-subj", `/CN=Possessio TEST ${name} Intermediate`);
  writeFileSync(join(dir, `${name}-int.ext`), "basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n");
  ossl(dir, "x509", "-req", "-in", `@${name}-int.csr`, "-CA", `@${name}-root.pem`, "-CAkey", `@${name}-root.key`, "-days", "3650",
    "-set_serial", "2", "-extfile", `@${name}-int.ext`, "-out", `@${name}-int.pem`);
  return name;
}

const pemToDer = (dir: string, pem: string) => { ossl(dir, "x509", "-in", `@${pem}`, "-outform", "DER", "-out", `@${pem}.der`); return new Uint8Array(readFileSync(join(dir, `${pem}.der`))); };

let serial = 100;
/** Folha P-256 assinada pela intermediária de `ca`, com uma extensão extra em DER. Devolve DER e o ponto público. */
function leaf(dir: string, ca: string, label: string, extOid: string | null, extDer: Uint8Array | null) {
  const k = `${ca}-${label}`;
  ossl(dir, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", `@${k}.key`, "-out", `@${k}.csr`,
    "-subj", `/CN=Possessio TEST ${label}`);
  const ext = ["basicConstraints=critical,CA:false", "keyUsage=critical,digitalSignature"];
  if (extOid && extDer) ext.push(`${extOid}=DER:${hex(extDer)}`);
  writeFileSync(join(dir, `${k}.ext`), ext.join("\n") + "\n");
  ossl(dir, "x509", "-req", "-in", `@${k}.csr`, "-CA", `@${ca}-int.pem`, "-CAkey", `@${ca}-int.key`, "-days", "3650",
    "-set_serial", String(serial++), "-extfile", `@${k}.ext`, "-out", `@${k}.pem`);
  ossl(dir, "pkey", "-in", `@${k}.key`, "-pubout", "-outform", "DER", "-out", `@${k}.spki`);
  const spki = new Uint8Array(readFileSync(join(dir, `${k}.spki`)));
  return { der: pemToDer(dir, `${k}.pem`), point: spki.slice(spki.length - 65), spki };
}

/** Mesmo par de chaves, extensão diferente: a folha é refeita só quando o nonce muda. */
function leafWithKey(dir: string, ca: string, label: string, keyOf: string, extOid: string, extDer: Uint8Array) {
  const k = `${ca}-${label}`;
  ossl(dir, "req", "-new", "-key", `@${ca}-${keyOf}.key`, "-out", `@${k}.csr`, "-subj", `/CN=Possessio TEST ${label}`);
  writeFileSync(join(dir, `${k}.ext`), `basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n${extOid}=DER:${hex(extDer)}\n`);
  ossl(dir, "x509", "-req", "-in", `@${k}.csr`, "-CA", `@${ca}-int.pem`, "-CAkey", `@${ca}-int.key`, "-days", "3650",
    "-set_serial", String(serial++), "-extfile", `@${k}.ext`, "-out", `@${k}.pem`);
  return pemToDer(dir, `${k}.pem`);
}

const APPLE_NONCE_OID = "1.2.840.113635.100.8.2";
const ANDROID_KEY_OID = "1.3.6.1.4.1.11129.2.1.17";
const attBind = attestBinding[0];
const attClientDataHash = fromB64u(attBind.clientDataHash);

async function buildAttestation() {
  const dir = mkdtempSync(join(tmpdir(), "possessio-att-"));
  const teamId = "ABCDE12345", bundleId = "com.example.possessio";
  const appId = `${teamId}.${bundleId}`;
  testCa(dir, "appattest", "P-384");
  testCa(dir, "other", "P-384");
  const rootDer = (ca: string) => pemToDer(dir, `${ca}-root.pem`);
  const intDer = (ca: string) => pemToDer(dir, `${ca}-int.pem`);
  const AAGUID_PROD = cat(enc.encode("appattest"), new Uint8Array(7));
  const AAGUID_DEV = enc.encode("appattestdevelop");
  const appleNonceExt = (nonce: Uint8Array) => derSeq(tlv(0xa1, derOctets(nonce)));

  // Chave atestada única, reaproveitada em todos os casos (o keyId muda só onde o caso pede).
  const base = leaf(dir, "appattest", "key", null, null);
  const keyId = await sha256(base.point);
  const cose = (p: Uint8Array) => new Map<Cbor, Cbor>([[1, 2], [3, -7], [-1, 1], [-2, p.slice(1, 33)], [-3, p.slice(33)]]);

  type AppCase = { name: string; aaguid?: Uint8Array; counter?: number; rpId?: string; credId?: Uint8Array; nonceHash?: Uint8Array;
    ca?: string; extraRoot?: boolean; fmt?: string; mutate?: (b: Uint8Array) => Uint8Array; expect: string; allowDevelopment?: boolean;
    flags?: number; extensions?: Uint8Array };
  // Extensões do authData como as do iOS atual (flag ED): mapa CBOR com chaves de texto depois da chave COSE.
  const appleExtensions = cbor(new Map<Cbor, Cbor>([["apple_bundle_version_01", "1"], ["apple_validation_category_01", new Uint8Array([3, 0, 0, 0])]]));
  const cases: AppCase[] = [
    { name: "valid", expect: "ok" },
    { name: "development-allowed", aaguid: AAGUID_DEV, allowDevelopment: true, expect: "ok" },
    { name: "development-refused", aaguid: AAGUID_DEV, expect: "environment" },
    { name: "nonce-other-client-data", nonceHash: await sha256(enc.encode("other client data")), expect: "nonce" },
    { name: "counter-not-zero", counter: 1, expect: "counter" },
    { name: "credential-id-not-key-hash", credId: await sha256(enc.encode("not the key")), expect: "keyId" },
    { name: "other-app", rpId: "ZZZZZ99999.com.example.other", expect: "rpId" },
    { name: "untrusted-root", ca: "other", expect: "chain" },
    { name: "untrusted-root-in-x5c", ca: "other", extraRoot: true, expect: "chain" },
    { name: "format-packed", fmt: "packed", expect: "format" },
    { name: "extensions-ed", flags: 0xc0, extensions: appleExtensions, expect: "ok" },
    { name: "extensions-ed-development", flags: 0xc0, extensions: appleExtensions, aaguid: AAGUID_DEV, allowDevelopment: true, expect: "ok" },
    { name: "extensions-without-ed", flags: 0x40, extensions: appleExtensions, expect: "malformed" },
    { name: "ed-without-extensions", flags: 0xc0, expect: "malformed" },
    { name: "extensions-not-a-map", flags: 0xc0, extensions: cbor("apple_bundle_version_01"), expect: "malformed" },
    { name: "extensions-integer-key", flags: 0xc0, extensions: cbor(new Map<Cbor, Cbor>([[1, "1"]])), expect: "malformed" },
    { name: "extensions-trailing-byte", flags: 0xc0, extensions: cat(appleExtensions, new Uint8Array([0])), expect: "malformed" },
    { name: "at-flag-missing", flags: 0x00, expect: "malformed" },
    { name: "trailing-byte", mutate: (b) => cat(b, new Uint8Array([0])), expect: "malformed" },
    // Mapa de quatro entradas com "fmt" repetido no fim: chave duplicada.
    { name: "duplicate-key", mutate: (b) => cat(new Uint8Array([0xa4]), b.slice(1), cbor("fmt"), cbor("apple-appattest")), expect: "malformed" },
    // Mapa externo com tamanho indefinido (0xbf), proibido.
    { name: "indefinite-length", mutate: (b) => cat(new Uint8Array([0xbf]), b.slice(1), new Uint8Array([0xff])), expect: "malformed" },
  ];

  const appAttest = [];
  for (const c of cases) {
    const ca = c.ca ?? "appattest";
    const credId = c.credId ?? keyId;
    const authData = cat(await sha256(enc.encode(c.rpId ?? appId)), new Uint8Array([c.flags ?? 0x40]),
      new Uint8Array([0, 0, 0, c.counter ?? 0]), c.aaguid ?? AAGUID_PROD, new Uint8Array([0, credId.length]), credId, cbor(cose(base.point)),
      c.extensions ?? new Uint8Array(0));
    const nonce = await sha256(cat(authData, c.nonceHash ?? attClientDataHash));
    let leafDer: Uint8Array;
    if (ca === "appattest") leafDer = leafWithKey(dir, ca, `leaf-${c.name}`, "key", APPLE_NONCE_OID, appleNonceExt(nonce));
    else {
      // mesma chave, assinada pela outra CA
      ossl(dir, "req", "-new", "-key", "@appattest-key.key", "-out", `@other-${c.name}.csr`, "-subj", `/CN=Possessio TEST ${c.name}`);
      writeFileSync(join(dir, `other-${c.name}.ext`), `basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n${APPLE_NONCE_OID}=DER:${hex(appleNonceExt(nonce))}\n`);
      ossl(dir, "x509", "-req", "-in", `@other-${c.name}.csr`, "-CA", "@other-int.pem", "-CAkey", "@other-int.key", "-days", "3650",
        "-set_serial", String(serial++), "-extfile", `@other-${c.name}.ext`, "-out", `@other-${c.name}.pem`);
      leafDer = pemToDer(dir, `other-${c.name}.pem`);
    }
    const x5c: Cbor[] = [leafDer, intDer(ca)];
    if (c.extraRoot) x5c.push(rootDer(ca));
    let obj = cbor(new Map<Cbor, Cbor>([["fmt", c.fmt ?? "apple-appattest"],
      ["attStmt", new Map<Cbor, Cbor>([["x5c", x5c], ["receipt", enc.encode("possessio test receipt")]])], ["authData", authData]]));
    if (c.mutate) obj = c.mutate(obj);
    appAttest.push({ name: c.name, attestationObject: b64u(obj), keyId: Buffer.from(keyId).toString("base64"),
      allowDevelopment: c.allowDevelopment ?? false, expect: c.expect });
  }

  // Android Key Attestation: KeyDescription (versão 200, KeyMint) na folha.
  testCa(dir, "android", "P-256");
  const keyDescription = (level: number, challenge: Uint8Array) => derSeq(
    derInt(200), derEnum(level), derInt(200), derEnum(level), derOctets(challenge), derOctets(new Uint8Array()),
    derSeq(),
    // hardwareEnforced: [704] rootOfTrust { verifiedBootKey, deviceLocked, verifiedBootState, verifiedBootHash }
    derSeq(tlv([0xbf, 0x85, 0x40], derSeq(derOctets(new Uint8Array(32).fill(7)), derBool(true), derEnum(0), derOctets(new Uint8Array(32).fill(9))))),
  );
  const androidKey = leaf(dir, "android", "key", null, null);
  type AndCase = { name: string; level?: number; challenge?: Uint8Array; ca?: string; noExt?: boolean; allowSoftware?: boolean; expect: string; securityLevel?: string };
  const andCases: AndCase[] = [
    { name: "tee", level: 1, expect: "ok", securityLevel: "TRUSTED_ENVIRONMENT" },
    { name: "strongbox", level: 2, expect: "ok", securityLevel: "STRONG_BOX" },
    { name: "software-refused", level: 0, expect: "securityLevel" },
    { name: "software-allowed", level: 0, allowSoftware: true, expect: "ok", securityLevel: "SOFTWARE" },
    { name: "challenge-other", level: 1, challenge: await sha256(enc.encode("other challenge")), expect: "nonce" },
    { name: "untrusted-root", level: 1, ca: "other", expect: "chain" },
    { name: "no-extension", level: 1, noExt: true, expect: "malformed" },
  ];
  const keyAttestation = [];
  for (const c of andCases) {
    const ca = c.ca ?? "android";
    const ext = keyDescription(c.level ?? 1, c.challenge ?? attClientDataHash);
    let leafDer: Uint8Array;
    const k = `${ca}-and-${c.name}`;
    ossl(dir, "req", "-new", "-key", "@android-key.key", "-out", `@${k}.csr`, "-subj", `/CN=Possessio TEST android ${c.name}`);
    writeFileSync(join(dir, `${k}.ext`), `basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n${c.noExt ? "" : `${ANDROID_KEY_OID}=DER:${hex(ext)}\n`}`);
    ossl(dir, "x509", "-req", "-in", `@${k}.csr`, "-CA", `@${ca}-int.pem`, "-CAkey", `@${ca}-int.key`, "-days", "3650",
      "-set_serial", String(serial++), "-extfile", `@${k}.ext`, "-out", `@${k}.pem`);
    leafDer = pemToDer(dir, `${k}.pem`);
    keyAttestation.push({ name: c.name, chain: [leafDer, intDer(ca), rootDer(ca)].map(b64u), allowSoftware: c.allowSoftware ?? false,
      expect: c.expect, ...(c.securityLevel ? { securityLevel: c.securityLevel } : {}),
      ...(c.expect === "ok" ? { publicKeySpki: b64u(androidKey.spki), verifiedBootState: "VERIFIED", deviceLocked: true } : {}) });
  }

  // Momento de verificação: dentro da validade de todas as cadeias (OpenSSL usa "agora" como notBefore).
  const verifyAt = Math.floor(Date.now() / 1000) + 3600;
  return {
    $comment: "Gerado por tools/vectors/generate.ts (OpenSSL + CBOR/DER próprios). Raízes de TESTE, nunca a da Apple ou do Google. Não edite à mão.",
    binding: { challenge: attBind.challenge, jkt: attBind.jkt, spki: attBind.spki, clientDataHash: attBind.clientDataHash },
    verifyAt,
    appAttest: { teamId, bundleId, root: b64u(rootDer("appattest")), otherRoot: b64u(rootDer("other")), keyIdHex: hex(keyId), cases: appAttest },
    keyAttestation: { root: b64u(rootDer("android")), cases: keyAttestation },
  };
}

const attestation = previousAtt ?? await buildAttestation();
writeFileSync(ATT_OUT, JSON.stringify(attestation, null, 2) + "\n");
console.log(`ok: ${ATT_OUT}`);
