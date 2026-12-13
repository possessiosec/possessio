// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Regras de formato contra spec/vectors (BK-B21): os mesmos vetores dos outros SDKs e do servidor.
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  ath,
  attestationClientDataHash,
  base64url,
  createProof,
  htu,
  importSessionKeyForTests,
  PossessioError,
  thumbprint,
} from "../src/index.ts";

const vectors = JSON.parse(readFileSync(join(import.meta.dir, "../../spec/vectors/vectors.json"), "utf8"));
const dec = new TextDecoder();
const part = (jwt: string, i: number) => JSON.parse(dec.decode(base64url.decode(jwt.split(".")[i]!)));

describe("BK-J3 thumbprint", () => {
  for (const t of vectors.thumbprints) {
    test(t.key, async () => expect(await thumbprint(t.jwk)).toBe(t.jkt));
  }
  test("RFC 7638 §3.1 (RSA)", async () => expect(await thumbprint(vectors.rfc7638.jwk)).toBe(vectors.rfc7638.jkt));
  test("BK-J2: coordinates with a leading zero stay 32 bytes", () => {
    for (const k of ["leadingZeroX", "leadingZeroY"]) {
      const j = vectors.keys[k];
      expect(base64url.decode(j.x).length).toBe(32);
      expect(base64url.decode(j.y).length).toBe(32);
    }
  });
});

describe("BK-P5 htu", () => {
  for (const c of vectors.htu) test(c.url, () => expect(htu(c.url)).toBe(c.htu));
  // A leitura do texto cru é uma varredura linear (CodeQL js/polynomial-redos): entrada longa e hostil volta rápido,
  // e o fragmento com quebra de linha continua recusado, como na regex de antes.
  test("entrada longa e hostil em tempo linear", () => {
    const t0 = performance.now();
    for (const evil of ["a".repeat(100_000), "a://" + "@".repeat(100_000) + "\n#\n", "a" + "+".repeat(100_000) + ":/"])
      expect(() => htu(evil)).toThrow(PossessioError);
    expect(performance.now() - t0).toBeLessThan(500);
  });
  for (const lt of ["\n", "\r", "\u2028", "\u2029"])
    test(`fragmento com terminador de linha U+${lt.charCodeAt(0).toString(16).padStart(4, "0")}`, () =>
      expect(() => htu(`https://api.example.com/x#a${lt}b`)).toThrow(PossessioError));
  for (const url of vectors.htuInvalid) {
    test(`refused: ${url}`, () => {
      expect(() => htu(url)).toThrow(PossessioError);
      try {
        htu(url);
      } catch (e) {
        expect((e as PossessioError).code).toBe("invalidUrl");
      }
    });
  }
});

describe("BK-P4 ath", () => {
  for (const c of vectors.ath) test(c.accessToken, async () => expect(await ath(c.accessToken)).toBe(c.ath));
  test("refuses a token outside ASCII", async () => {
    await expect(ath("tokén")).rejects.toThrow(PossessioError);
  });
});

describe("BK-B8 attestation binding", () => {
  for (const c of vectors.attestBinding) {
    test(c.input, async () =>
      expect(await attestationClientDataHash(c.challenge, c.jkt, c.spki === "-" ? null : c.spki)).toBe(c.clientDataHash));
  }
});

describe("BK-P1..P3 proof", () => {
  test("vector proof verifies with the vector public key (sanity of the parser)", async () => {
    const [h, p, s] = vectors.proof.jwt.split(".");
    const key = await crypto.subtle.importKey("jwk", part(vectors.proof.jwt, 0).jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, base64url.decode(s), new TextEncoder().encode(`${h}.${p}`));
    expect(ok).toBe(true);
  });

  test("same claims as the vector proof, signed by the vector key", async () => {
    const v = vectors.proof;
    const key = await importSessionKeyForTests(vectors.keys.primary);
    expect(key.jkt).toBe(v.jkt);
    const jwt = await createProof(key, {
      method: "post",
      url: v.url,
      accessToken: v.accessToken,
      nonce: v.nonce,
      iat: v.iat,
      jti: "6c1f3a3e-5f0b-4f43-8c57-1d1c1b8f3a11",
    });
    const header = part(jwt, 0);
    const claims = part(jwt, 1);
    const expected = part(v.jwt, 1);
    expect(header.typ).toBe("dpop+jwt");
    expect(header.alg).toBe("ES256");
    expect(Object.keys(header.jwk).sort()).toEqual(["crv", "kty", "x", "y"]);
    expect(await thumbprint(header.jwk)).toBe(v.jkt);
    expect(claims).toEqual(expected);
    const sig = base64url.decode(jwt.split(".")[2]!);
    expect(sig.length).toBe(64);
    const pub = await crypto.subtle.importKey("jwk", header.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const [h, p] = jwt.split(".");
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig, new TextEncoder().encode(`${h}.${p}`))).toBe(true);
  });

  test("BK-P2: new jti per proof, no ath without token, no nonce without one", async () => {
    const key = await importSessionKeyForTests(vectors.keys.primary);
    const a = part(await createProof(key, { method: "GET", url: "https://api.example.com/x" }), 1);
    const b = part(await createProof(key, { method: "GET", url: "https://api.example.com/x" }), 1);
    expect(a.jti).not.toBe(b.jti);
    expect(a.jti).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(a.ath).toBeUndefined();
    expect(a.nonce).toBeUndefined();
    expect(Number.isInteger(a.iat)).toBe(true);
  });
});
