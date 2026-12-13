// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Assinatura ES256 determinística (k do RFC 6979) para os geradores de contrato: duas execuções dão o mesmo
// arquivo. Mesmo código de tools/contract/generate-gate.ts, exportado para os outros geradores.
import { createECDH, createHash, createHmac } from "node:crypto";

type Jwk = { kty: string; crv: string; x: string; y: string; d: string };
const b64u = (b: ArrayBuffer | Uint8Array) => Buffer.from(new Uint8Array(b)).toString("base64url");

// ECDSA P-256 determinístico (k do RFC 6979, HMAC-SHA-256): duas execuções do gerador dão o mesmo arquivo. O
// ponto k·G sai do ECDH do node:crypto (chave pública de k), então não há aritmética de curva escrita aqui.
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const bigOf = (b: Uint8Array) => BigInt("0x" + (Buffer.from(b).toString("hex") || "0"));
const bytesOf = (v: bigint, len: number) => Buffer.from(v.toString(16).padStart(len * 2, "0"), "hex");
const modPow = (b: bigint, e: bigint, m: bigint) => {
  let r = 1n;
  for (b %= m; e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) r = (r * b) % m;
  return r;
};
const modInv = (a: bigint, m: bigint) => modPow(((a % m) + m) % m, m - 2n, m); // m primo
const bits2int = (h: Uint8Array) => { const v = bigOf(h); return h.length * 8 > 256 ? v >> BigInt(h.length * 8 - 256) : v; };
function ecdsaP256(d: bigint, digest: Uint8Array): { r: bigint; s: bigint } {
  const hmac = (key: Buffer, ...parts: Uint8Array[]) => { const m = createHmac("sha256", key); for (const p of parts) m.update(p); return m.digest(); };
  const x = bytesOf(d, 32), h = bytesOf(bits2int(digest) % P256_N, 32);
  let V = Buffer.alloc(32, 1), K = Buffer.alloc(32, 0);
  K = hmac(K, V, Buffer.of(0), x, h); V = hmac(K, V);
  K = hmac(K, V, Buffer.of(1), x, h); V = hmac(K, V);
  const z = bits2int(digest);
  for (;;) {
    V = hmac(K, V);
    const k = bigOf(V);
    if (k >= 1n && k < P256_N) {
      const ecdh = createECDH("prime256v1");
      ecdh.setPrivateKey(bytesOf(k, 32));
      const r = bigOf(ecdh.getPublicKey().subarray(1, 33)) % P256_N;
      const s = (modInv(k, P256_N) * (z + r * d)) % P256_N;
      if (r !== 0n && s !== 0n) return { r, s };
    }
    K = hmac(K, V, Buffer.of(0)); V = hmac(K, V);
  }
}
const jwkD = (k: Jwk) => bigOf(Buffer.from(k.d, "base64url"));
export async function signDeterministic(k: Jwk, data: string): Promise<string> {
  const { r, s } = ecdsaP256(jwkD(k), createHash("sha256").update(data).digest());
  return b64u(Buffer.concat([bytesOf(r, 32), bytesOf(s, 32)]));
}
