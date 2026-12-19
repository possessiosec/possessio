// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import { base64url, jsonString, sha256 } from "./encoding.ts";
import { PossessioError } from "./errors.ts";

/** Curves of the DPoP key (S-0064). P-384 is the default; P-256 stays for gates that still list only ES256. */
export type Curve = "P-256" | "P-384";
export type EcPublicJwk = { kty: "EC"; crv: Curve; x: string; y: string };

/** The curve fixes alg, hash and coordinate size (BK-CA02): a P-384 key only signs ES384. */
export const CURVES: Record<Curve, { alg: "ES256" | "ES384"; hash: "SHA-256" | "SHA-384"; size: number }> = {
  "P-256": { alg: "ES256", hash: "SHA-256", size: 32 },
  "P-384": { alg: "ES384", hash: "SHA-384", size: 48 },
};

function curveOf(crv: unknown): Curve {
  if (crv !== "P-256" && crv !== "P-384") throw new PossessioError("unsupported", "not a P-256 or P-384 key");
  return crv;
}
type AnyJwk = { kty: string; [k: string]: unknown };

/** RFC 7638 members per key type, in lexicographic order. */
const REQUIRED: Record<string, string[]> = { EC: ["crv", "kty", "x", "y"], RSA: ["e", "kty", "n"], OKP: ["crv", "kty", "x"] };

/** BK-J3: base64url(SHA-256(canonical JWK)). */
export async function thumbprint(jwk: AnyJwk): Promise<string> {
  const members = REQUIRED[jwk.kty];
  if (!members) throw new PossessioError("unsupported", "unsupported key type");
  const json = "{" + members.map((m) => {
    const v = jwk[m];
    if (typeof v !== "string") throw new PossessioError("unsupported", "missing JWK member");
    return `${jsonString(m)}:${jsonString(v)}`;
  }).join(",") + "}";
  return base64url.encode(await sha256(json));
}

/** BK-J1, BK-J2: only kty, crv, x, y; coordinates of exactly 32 bytes (P-256) or 48 (P-384). */
export function publicJwk(j: JsonWebKey): EcPublicJwk {
  if (j.kty !== "EC" || !j.x || !j.y) throw new PossessioError("unsupported", "not an EC key");
  const crv = curveOf(j.crv);
  const size = CURVES[crv].size;
  if (base64url.decode(j.x).length !== size || base64url.decode(j.y).length !== size) throw new PossessioError("unsupported", "bad coordinates");
  return { kty: "EC", crv, x: j.x, y: j.y };
}

/** BK-P4: base64url(SHA-256(token in ASCII)); a byte outside ASCII is refused. */
export async function ath(accessToken: string): Promise<string> {
  for (let i = 0; i < accessToken.length; i++) {
    if (accessToken.charCodeAt(i) >= 0x80) throw new PossessioError("invalidUrl", "access token outside ASCII");
  }
  return base64url.encode(await sha256(accessToken));
}

const SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*$/;
const LINE_TERMINATOR = /[\n\r\u2028\u2029]/;

/**
 * Splits `scheme://authority[path][?query][#fragment]` by scanning, in linear time, with the same answer the
 * old single regex gave: scheme by the RFC 3986 grammar, authority up to the first `/`, `?` or `#`, and a
 * fragment without line terminators. Anything else is null.
 */
function splitRaw(url: string): { scheme: string; authority: string } | null {
  const colon = url.indexOf(":");
  if (colon < 0 || !url.startsWith("//", colon + 1)) return null;
  const scheme = url.slice(0, colon);
  if (!SCHEME.test(scheme)) return null;
  const rest = url.slice(colon + 3);
  let end = rest.length;
  for (const c of "/?#") {
    const i = rest.indexOf(c);
    if (i >= 0 && i < end) end = i;
  }
  const hash = rest.indexOf("#");
  if (hash >= 0 && LINE_TERMINATOR.test(rest.slice(hash + 1))) return null;
  return { scheme, authority: rest.slice(0, end) };
}

/**
 * BK-P5. The raw text is checked first, because `URL` silently normalizes what the rule refuses
 * (`:0443`, `:08443`). The path then comes from `URL`, which is exactly what `fetch` sends.
 */
export function htu(url: string): string {
  const m = splitRaw(url);
  if (!m) throw new PossessioError("invalidUrl");
  const scheme = m.scheme.toLowerCase();
  const authority = m.authority;
  if ((scheme !== "https" && scheme !== "http") || authority === "" || authority.includes("@")) throw new PossessioError("invalidUrl");
  const hp = /^(\[[^\]]*\]|[^:]*)(?::(.*))?$/.exec(authority);
  if (!hp) throw new PossessioError("invalidUrl");
  const host = hp[1]!;
  const rawPort = hp[2];
  if (host === "" || host.endsWith(".")) throw new PossessioError("invalidUrl");
  if (rawPort !== undefined) {
    if (!/^[0-9]+$/.test(rawPort) || (rawPort.length > 1 && rawPort.startsWith("0"))) throw new PossessioError("invalidUrl");
    const p = Number(rawPort);
    if (p < 1 || p > 65535) throw new PossessioError("invalidUrl");
  }
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new PossessioError("invalidUrl");
  }
  // URL already lower-cases the host and drops the default port.
  const port = u.port ? `:${u.port}` : "";
  return `${scheme}://${u.hostname}${port}${u.pathname || "/"}`;
}

/** Origin as the nonce store and the allow-list see it: scheme://host[:port], default port omitted. */
export function originOf(url: string): string {
  htu(url);
  return new URL(url).origin;
}

/** BK-B8: SHA-256("possessio-attest-v1.<challenge>.<jkt>.<spki or ->"), base64url. */
export async function attestationClientDataHash(challenge: string, jkt: string, spkiS256: string | null): Promise<string> {
  for (const v of [challenge, jkt, spkiS256 ?? "x"]) {
    if (!/^[A-Za-z0-9_-]+$/.test(v)) throw new PossessioError("unsupported", "attestation inputs must be base64url");
  }
  return base64url.encode(await sha256(`possessio-attest-v1.${challenge}.${jkt}.${spkiS256 ?? "-"}`));
}

export type SessionKey = {
  readonly privateKey: CryptoKey;
  readonly jwk: EcPublicJwk;
  readonly jkt: string;
  readonly protection: "browser";
};

export type ProofInput = {
  method: string;
  url: string;
  accessToken?: string | undefined;
  nonce?: string | undefined;
  /** Seconds; defaults to the device clock. The client passes the server-corrected clock. */
  iat?: number;
  jti?: string;
};

const enc = new TextEncoder();

/** BK-P1..P3. WebCrypto ECDSA already returns R ‖ S (64 bytes for ES256, 96 for ES384), the JOSE form. */
export async function createProof(key: SessionKey, input: ProofInput): Promise<string> {
  const c = CURVES[curveOf(key.jwk.crv)];
  const header = `{"alg":"${c.alg}","jwk":{"crv":"${key.jwk.crv}","kty":"EC","x":${jsonString(key.jwk.x)},"y":${jsonString(key.jwk.y)}},"typ":"dpop+jwt"}`;
  let claims = "{";
  if (input.accessToken !== undefined) claims += `"ath":${jsonString(await ath(input.accessToken))},`;
  claims += `"htm":${jsonString(input.method.toUpperCase())}`;
  claims += `,"htu":${jsonString(htu(input.url))}`;
  claims += `,"iat":${input.iat ?? Math.floor(Date.now() / 1000)}`;
  claims += `,"jti":${jsonString(input.jti ?? crypto.randomUUID())}`;
  if (input.nonce !== undefined) claims += `,"nonce":${jsonString(input.nonce)}`;
  claims += "}";
  const signingInput = `${base64url.encode(enc.encode(header))}.${base64url.encode(enc.encode(claims))}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: c.hash }, key.privateKey, enc.encode(signingInput)));
  if (sig.length !== 2 * c.size) throw new PossessioError("unsupported", `${c.alg} needs ${2 * c.size} bytes`);
  return `${signingInput}.${base64url.encode(sig)}`;
}

/** Turns a key pair into a session key. The public half is exported; the private half never is. */
export async function sessionKeyFrom(pair: CryptoKeyPair): Promise<SessionKey> {
  const jwk = publicJwk(await crypto.subtle.exportKey("jwk", pair.publicKey));
  return { privateKey: pair.privateKey, jwk, jkt: await thumbprint(jwk), protection: "browser" };
}

/** Test vectors only: imports a known private JWK as non-extractable. Never use with a real key. */
export async function importSessionKeyForTests(jwk: JsonWebKey): Promise<SessionKey> {
  const algorithm = { name: "ECDSA", namedCurve: curveOf(jwk.crv) };
  const privateKey = await crypto.subtle.importKey("jwk", { ...jwk, ext: false, key_ops: ["sign"] }, algorithm, false, ["sign"]);
  const { d: _d, ...pub } = jwk;
  const publicKey = await crypto.subtle.importKey("jwk", { ...pub, key_ops: ["verify"] }, algorithm, true, ["verify"]);
  return sessionKeyFrom({ privateKey, publicKey });
}
