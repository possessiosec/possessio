// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Cliente HTTP do Web (BK-B22, BK-B26, BK-C1..C7) com um fetch falso.
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ath, base64url, importSessionKeyForTests, PossessioError, PossessioWebClient } from "../src/index.ts";

const vectors = JSON.parse(readFileSync(join(import.meta.dir, "../../spec/vectors/vectors.json"), "utf8"));
const API = "https://api.example.com";
const claims = (jwt: string) => JSON.parse(new TextDecoder().decode(base64url.decode(jwt.split(".")[1]!)));

type Seen = { url: string; init: RequestInit; headers: Headers };

function fakeFetch(responses: (() => Response)[]) {
  const seen: Seen[] = [];
  const fn = async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push({ url: String(input), init: init ?? {}, headers: new Headers(init?.headers) });
    const next = responses.shift();
    if (!next) throw new Error("unexpected request");
    return next();
  };
  return { fn: fn as typeof fetch, seen };
}

async function client(responses: (() => Response)[], opts: Partial<ConstructorParameters<typeof PossessioWebClient>[0]> = {}) {
  const f = fakeFetch(responses);
  const key = await importSessionKeyForTests(vectors.keys.primary);
  const c = new PossessioWebClient({ allowedOrigins: [API], fetch: f.fn, session: { current: async () => key }, ...opts });
  return { c, seen: f.seen, key };
}

const nonce401 = (n: string) => () =>
  new Response(null, { status: 401, headers: { "WWW-Authenticate": 'DPoP error="use_dpop_nonce", algs="ES256"', "DPoP-Nonce": n } });

describe("BK-C1, BK-C7", () => {
  test("proof per send, DPoP scheme and ath from the token", async () => {
    const { c, seen } = await client([() => new Response("ok")]);
    const r = await c.fetch(`${API}/v1/accounts?x=1`, { accessToken: vectors.ath[0].accessToken, headers: { DPoP: "forged" } });
    expect(r.status).toBe(200);
    const h = seen[0]!.headers;
    expect(h.get("authorization")).toBe(`DPoP ${vectors.ath[0].accessToken}`);
    const cl = claims(h.get("dpop")!);
    expect(cl.htm).toBe("GET");
    expect(cl.htu).toBe(`${API}/v1/accounts`);
    expect(cl.ath).toBe(await ath(vectors.ath[0].accessToken));
  });

  test("BK-B22: redirects are never followed with DPoP", async () => {
    const { c, seen } = await client([() => new Response("ok")]);
    await c.fetch(`${API}/x`);
    expect(seen[0]!.init.redirect).toBe("manual");
  });
});

describe("BK-C2, BK-C3 nonce and retry", () => {
  test("use_dpop_nonce: one retry with the new nonce and a new jti", async () => {
    const { c, seen } = await client([nonce401("n-1"), () => new Response("ok")]);
    const r = await c.fetch(`${API}/v1/a`, { method: "POST", body: "{}" });
    expect(r.status).toBe(200);
    expect(seen.length).toBe(2);
    const a = claims(seen[0]!.headers.get("dpop")!);
    const b = claims(seen[1]!.headers.get("dpop")!);
    expect(a.nonce).toBeUndefined();
    expect(b.nonce).toBe("n-1");
    expect(a.jti).not.toBe(b.jti);
  });

  test("nonce kept per origin for the next call", async () => {
    const { c, seen } = await client([() => new Response("ok", { headers: { "DPoP-Nonce": "n-2" } }), () => new Response("ok")]);
    await c.fetch(`${API}/a`);
    await c.fetch(`${API}/b`);
    expect(claims(seen[1]!.headers.get("dpop")!).nonce).toBe("n-2");
  });

  test("400 with use_dpop_nonce in the JSON body (token endpoint)", async () => {
    const { c, seen } = await client([
      () => new Response('{"error":"use_dpop_nonce"}', { status: 400, headers: { "DPoP-Nonce": "n-3" } }),
      () => new Response("ok"),
    ]);
    expect((await c.fetch(`${API}/token`, { method: "POST", body: "grant_type=x" })).status).toBe(200);
    expect(seen.length).toBe(2);
  });

  test("at most one retry", async () => {
    const { c, seen } = await client([nonce401("n-1"), nonce401("n-2")]);
    expect((await c.fetch(`${API}/a`)).status).toBe(401);
    expect(seen.length).toBe(2);
  });

  test("BK-C4: invalid_token is not retried", async () => {
    const { c, seen } = await client([
      () => new Response(null, { status: 401, headers: { "WWW-Authenticate": 'DPoP error="invalid_token"' } }),
    ]);
    expect((await c.fetch(`${API}/a`, { accessToken: "t" })).status).toBe(401);
    expect(seen.length).toBe(1);
  });

  test("invalid_dpop_proof is retried only when Date moved the clock past the threshold", async () => {
    const now = Date.UTC(2026, 10, 28, 12, 0, 0);
    const later = new Date(now + 120_000).toUTCString();
    const invalid = (date: string) => () =>
      new Response(null, { status: 401, headers: { "WWW-Authenticate": 'DPoP error="invalid_dpop_proof"', Date: date } });
    const moved = await client([invalid(later), () => new Response("ok")], { now: () => now });
    expect((await moved.c.fetch(`${API}/a`)).status).toBe(200);
    expect(claims(moved.seen[1]!.headers.get("dpop")!).iat).toBe(Math.floor(now / 1000) + 120);
    expect(moved.c.serverClockOffsetSeconds).toBe(120);

    const still = await client([invalid(new Date(now).toUTCString())], { now: () => now });
    expect((await still.c.fetch(`${API}/a`)).status).toBe(401);
    expect(still.seen.length).toBe(1);
  });

  test("BK-C6: a stream body disables the retry", async () => {
    const { c, seen } = await client([nonce401("n-1")]);
    const body = new ReadableStream({ start: (ctl) => { ctl.enqueue(new Uint8Array([1])); ctl.close(); } });
    expect((await c.fetch(`${API}/a`, { method: "POST", body, duplex: "half" } as RequestInit)).status).toBe(401);
    expect(seen.length).toBe(1);
  });
});

describe("BK-B26, BK-B29 refusals", () => {
  test("origin outside the allow-list is refused before signing", async () => {
    const { c, seen } = await client([]);
    const err = await c.fetch("https://evil.example.com/a").catch((e) => e);
    expect(err).toBeInstanceOf(PossessioError);
    expect(err.code).toBe("originNotAllowed");
    expect(seen.length).toBe(0);
  });

  test("same host on another port is another origin", async () => {
    const { c } = await client([]);
    expect((await c.fetch(`${API}:8443/a`).catch((e) => e)).code).toBe("originNotAllowed");
  });

  test("non-canonical URL is refused (BK-P5)", async () => {
    const { c } = await client([]);
    expect((await c.fetch("https://api.example.com:0443/a").catch((e) => e)).code).toBe("invalidUrl");
  });

  test("no session key", async () => {
    const { c } = await client([], { session: { current: async () => null } });
    expect((await c.fetch(`${API}/a`).catch((e) => e)).code).toBe("noSession");
  });

  test("network failure becomes a typed error without the request", async () => {
    const key = await importSessionKeyForTests(vectors.keys.primary);
    const c = new PossessioWebClient({
      allowedOrigins: [API],
      session: { current: async () => key },
      fetch: (async () => { throw new TypeError("Failed to fetch"); }) as unknown as typeof fetch,
    });
    const err = await c.fetch(`${API}/a`, { accessToken: "secret-token" }).catch((e) => e);
    expect(err.code).toBe("network");
    expect(String(err.message)).not.toContain("secret-token");
  });

  test("allowedOrigins must be canonical origins", () => {
    expect(() => new PossessioWebClient({ allowedOrigins: ["https://api.example.com/path"], session: { current: async () => null } })).toThrow(PossessioError);
  });
});
