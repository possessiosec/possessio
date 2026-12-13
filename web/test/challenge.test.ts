// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Desafio anti-robô do gate e nota do navegador (BK-CH05, BK-CH12, BK-CH15, BK-RS40..RS43) com um fetch falso.
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { base64url, behaviorHeader, importSessionKeyForTests, leadingZeroBits, PossessioWebClient, solveChallenge } from "../src/index.ts";

const vectors = JSON.parse(readFileSync(join(import.meta.dir, "../../spec/vectors/vectors.json"), "utf8"));
const API = "https://api.example.com";

/** Token com o formato do BK-CH11 e a dificuldade pedida; a assinatura não importa ao cliente. */
function token(bits: number): string {
  const p = new Uint8Array(59);
  p[0] = 1;
  p[25] = bits;
  return `v1.${base64url.encode(p)}.${base64url.encode(new Uint8Array(32))}`;
}

async function sha(s: string) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
}

type Seen = { headers: Headers };
async function client(responses: (() => Response)[], opts: Record<string, unknown> = {}) {
  const seen: Seen[] = [];
  const fn = async (_: RequestInfo | URL, init?: RequestInit) => {
    seen.push({ headers: new Headers(init?.headers) });
    const next = responses.shift();
    if (!next) throw new Error("unexpected request");
    return next();
  };
  const key = await importSessionKeyForTests(vectors.keys.primary);
  const c = new PossessioWebClient({ allowedOrigins: [API], fetch: fn as typeof fetch, session: { current: async () => key }, ...opts });
  return { c, seen };
}

const challenged = (bits: number) => () =>
  new Response('{"error":"challenge_required"}', { status: 429, headers: { "possessio-challenge": `pow ${token(bits)}` } });

describe("BK-CH12 solver", () => {
  test("the nonce gives at least the asked zero bits over <token>~<nonce>", async () => {
    const t = token(10);
    const n = await solveChallenge(t, 1 << 20);
    expect(n).toMatch(/^[a-z0-9]{1,32}$/);
    expect(leadingZeroBits(await sha(`${t}~${n}`))).toBeGreaterThanOrEqual(10);
  });

  test("leading zero bits", () => {
    expect(leadingZeroBits(new Uint8Array([0, 0, 0x10, 0xff]))).toBe(19);
    expect(leadingZeroBits(new Uint8Array([0x80]))).toBe(0);
  });

  test("gives up after maxTries", async () => {
    await expect(solveChallenge(token(26), 10)).rejects.toThrow();
  });
});

describe("BK-CH05, BK-CH15 client", () => {
  test("429 with pow: solves, retries once with possessio-pow and keeps the pass", async () => {
    const { c, seen } = await client([challenged(8), () => new Response("ok", { headers: { "possessio-pass": "p1.a.b" } }), () => new Response("ok")]);
    expect((await c.fetch(`${API}/v1/enroll`, { method: "POST", body: "{}" })).status).toBe(200);
    const sol = seen[1]!.headers.get("possessio-pow")!;
    expect(sol.startsWith(token(8) + "~")).toBe(true);
    expect(seen[0]!.headers.get("dpop")).not.toBe(seen[1]!.headers.get("dpop"));
    await c.fetch(`${API}/v1/next`);
    expect(seen[2]!.headers.get("possessio-pass")).toBe("p1.a.b");
    expect(seen[2]!.headers.get("possessio-pow")).toBeNull();
  });

  test("harder than maxChallengeBits is returned as is, without burning the device", async () => {
    const { c, seen } = await client([challenged(25)], { maxChallengeBits: 22 });
    expect((await c.fetch(`${API}/a`)).status).toBe(429);
    expect(seen.length).toBe(1);
  });

  test("external provider challenge is returned to the app", async () => {
    const { c, seen } = await client([() => new Response(null, { status: 429, headers: { "possessio-challenge": 'turnstile sitekey="s"' } })]);
    expect((await c.fetch(`${API}/a`)).status).toBe(429);
    expect(seen.length).toBe(1);
  });

  test("a challenge after the retry is not solved again", async () => {
    const { c, seen } = await client([challenged(8), challenged(8)]);
    expect((await c.fetch(`${API}/a`)).status).toBe(429);
    expect(seen.length).toBe(2);
  });
});

describe("BK-RS40..RS43 browser score", () => {
  test("header format and bounds", () => {
    expect(behaviorHeader({ score: 0.8333, source: "bot-signal" })).toBe("v=1;score=0.833;source=bot-signal");
    expect(behaviorHeader({ score: 1 })).toBe("v=1;score=1.000");
    for (const bad of [{ score: -0.1 }, { score: 1.5 }, { score: Number.NaN }, { score: 0.5, source: "Bad Name" }]) {
      expect(behaviorHeader(bad)).toBeNull();
    }
  });

  test("the score goes with every request; a failing provider never breaks the call", async () => {
    const ok = await client([() => new Response("ok")], { behavior: { score: async () => ({ score: 0.9, source: "bot-signal" }) } });
    await ok.c.fetch(`${API}/a`);
    expect(ok.seen[0]!.headers.get("possessio-behavior")).toBe("v=1;score=0.900;source=bot-signal");
    const broken = await client([() => new Response("ok")], { behavior: { score: async () => { throw new Error("x"); } } });
    expect((await broken.c.fetch(`${API}/a`)).status).toBe(200);
    expect(broken.seen[0]!.headers.get("possessio-behavior")).toBeNull();
  });

  test("the app cannot forge the gate headers through init.headers", async () => {
    const { c, seen } = await client([() => new Response("ok")]);
    await c.fetch(`${API}/a`, { headers: { "possessio-behavior": "v=1;score=1", "possessio-pow": "x~y", "possessio-tls-fingerprint": "ja3:x" } });
    expect(seen[0]!.headers.get("possessio-behavior")).toBeNull();
    expect(seen[0]!.headers.get("possessio-pow")).toBeNull();
    expect(seen[0]!.headers.get("possessio-tls-fingerprint")).toBeNull();
  });
});
