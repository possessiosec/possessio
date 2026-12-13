// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import { createProof, htu, originOf, type SessionKey } from "./dpop.ts";
import { PossessioError } from "./errors.ts";
import { behaviorHeader, challengeBits, GATE_HEADERS, solveChallenge, type BehaviorProvider } from "./challenge.ts";

export type PossessioRequestInit = RequestInit & {
  /** Goes in `Authorization: DPoP <token>` and in `ath`. Omit at the token endpoint. */
  accessToken?: string;
};

export type WebClientOptions = {
  /** Canonical origins (`https://api.example.com`, `https://api.example.com:8443`). Others are refused (BK-B26). */
  allowedOrigins: string[];
  /** Where the session key comes from: a `WebSession` or anything with `current()`. */
  session: { current(): Promise<SessionKey | null>; requireCurrent?(): Promise<SessionKey> };
  fetch?: typeof fetch;
  /** How far `Date` must move the clock to retry an `invalid_dpop_proof` (BK-C3). Default 5 s. */
  skewRetryThresholdSeconds?: number;
  now?: () => number;
  /** Highest native challenge the SDK solves; harder ones come back to the app as 429 (BK-CH05). Default 22. */
  maxChallengeBits?: number;
  /** Optional browser bot score (for example bot-signal). Sent as a signal only; the gate never refuses on it (BK-RS40). */
  behavior?: BehaviorProvider;
};

type Challenge = "useNonce" | "invalidProof" | "invalidToken" | "none";

/** Same reading as the Kotlin and Swift `DPoPChallenge`. */
export function classifyChallenge(status: number, wwwAuthenticate: string | null, body: string | null): Challenge {
  let code: string | undefined;
  if (status === 401 && wwwAuthenticate) code = dpopError(wwwAuthenticate);
  if (status === 400 && body) code = /"error"\s*:\s*"([^"]*)"/.exec(body)?.[1];
  switch (code) {
    case "use_dpop_nonce": return "useNonce";
    case "invalid_dpop_proof": return "invalidProof";
    case "invalid_token": return "invalidToken";
    default: return "none";
  }
}

function dpopError(header: string): string | undefined {
  let inDPoP = false;
  let i = 0;
  const n = header.length;
  while (i < n) {
    while (i < n && (header[i] === " " || header[i] === ",")) i++;
    const start = i;
    while (i < n && header[i] !== " " && header[i] !== "=" && header[i] !== ",") i++;
    const token = header.slice(start, i);
    if (!token) break;
    if (header[i] === "=") {
      i++;
      let value = "";
      if (header[i] === '"') {
        i++;
        while (i < n && header[i] !== '"') {
          if (header[i] === "\\") i++;
          if (i < n) value += header[i++];
        }
        i++;
      } else {
        while (i < n && header[i] !== ",") value += header[i++];
      }
      if (inDPoP && token.toLowerCase() === "error") return value.trim();
    } else {
      inDPoP = token.toLowerCase() === "dpop";
    }
  }
  return undefined;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT") to epoch seconds, strict. */
export function parseImfFixdate(s: string): number | null {
  const m = /^[A-Z][a-z]{2}, (\d{2}) ([A-Z][a-z]{2}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/.exec(s);
  if (!m) return null;
  const month = MONTHS.indexOf(m[2]!);
  const [d, y, hh, mm, ss] = [m[1], m[3], m[4], m[5], m[6]].map(Number) as [number, number, number, number, number];
  if (month < 0 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 60) return null;
  return Date.UTC(y, month, d, hh, mm, ss) / 1000;
}

/**
 * `fetch` for protected APIs (BK-B22). A new proof per send, nonce per origin, at most one retry,
 * redirects never followed. The browser does the TLS: there is no client certificate here (BK-B23).
 *
 * CORS: a cross-origin API must allow the `DPoP` and `Authorization` request headers and expose
 * `DPoP-Nonce`, `WWW-Authenticate` and `Date`, or the nonce and clock rules cannot work.
 */
export class PossessioWebClient {
  private readonly origins: Set<string>;
  private readonly nonces = new Map<string, string>();
  private readonly passes = new Map<string, string>();
  private readonly fetchFn: typeof fetch;
  private readonly threshold: number;
  private readonly now: () => number;
  private offsetMs = 0;

  constructor(private readonly opts: WebClientOptions) {
    this.origins = new Set(opts.allowedOrigins.map((o) => {
      let canonical: string;
      try {
        canonical = originOf(o);
      } catch {
        throw new PossessioError("notConfigured", "allowedOrigins must be URLs");
      }
      if (canonical !== o.replace(/\/$/, "").toLowerCase()) throw new PossessioError("notConfigured", "allowedOrigins must be canonical origins");
      return canonical;
    }));
    this.fetchFn = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.threshold = opts.skewRetryThresholdSeconds ?? 5;
    this.now = opts.now ?? Date.now;
  }

  /** Server clock offset in seconds (server − device), from the last `Date`. */
  get serverClockOffsetSeconds(): number {
    return Math.trunc(this.offsetMs / 1000);
  }

  async fetch(url: string, init: PossessioRequestInit = {}): Promise<Response> {
    htu(url); // BK-P5 before anything else
    const origin = originOf(url);
    if (!this.origins.has(origin)) throw new PossessioError("originNotAllowed");
    const key = this.opts.session.requireCurrent ? await this.opts.session.requireCurrent() : await this.opts.session.current();
    if (!key) throw new PossessioError("noSession");

    const { accessToken, ...rest } = init;
    const method = (rest.method ?? "GET").toUpperCase();
    const replayable = !(typeof ReadableStream !== "undefined" && rest.body instanceof ReadableStream);

    const behavior = await this.behavior();
    let solution: string | null = null;

    for (let attempt = 0; ; attempt++) {
      const headers = new Headers(rest.headers);
      headers.delete("dpop");
      for (const h of GATE_HEADERS) headers.delete(h);
      const pass = this.passes.get(origin);
      if (pass) headers.set("possessio-pass", pass);
      if (solution) headers.set("possessio-pow", solution);
      if (behavior) headers.set("possessio-behavior", behavior);
      if (accessToken !== undefined) headers.set("Authorization", `DPoP ${accessToken}`);
      const proof = await createProof(key, {
        method,
        url,
        accessToken,
        nonce: this.nonces.get(origin),
        iat: Math.floor((this.now() + this.offsetMs) / 1000),
      });
      headers.set("DPoP", proof);

      let response: Response;
      try {
        response = await this.fetchFn(url, { ...rest, method, headers, redirect: "manual" });
      } catch {
        throw new PossessioError("network", "request failed");
      }

      const moved = this.updateClock(response.headers.get("Date"));
      const fresh = response.headers.get("DPoP-Nonce");
      if (fresh) this.nonces.set(origin, fresh);
      const earned = response.headers.get("possessio-pass");
      if (earned) this.passes.set(origin, earned);

      if (attempt === 0 && replayable && response.status === 429) {
        solution = await this.solve(response.headers.get("possessio-challenge"));
        if (!solution) return response;
        await response.body?.cancel().catch(() => undefined);
        continue;
      }

      if (attempt > 0 || !replayable || (response.status !== 400 && response.status !== 401)) return response;
      const body = response.status === 400 ? await response.clone().text().catch(() => null) : null;
      const challenge = classifyChallenge(response.status, response.headers.get("WWW-Authenticate"), body);
      const retry = challenge === "useNonce" || (challenge === "invalidProof" && moved >= this.threshold);
      if (!retry) return response;
      await response.body?.cancel().catch(() => undefined);
    }
  }

  /** Forgets the nonces (for example at logout). */
  clearNonces(): void {
    this.nonces.clear();
    this.passes.clear();
  }

  private async solve(challenge: string | null): Promise<string | null> {
    const token = challenge?.startsWith("pow ") ? challenge.slice(4).trim() : null;
    const bits = token ? challengeBits(token) : null;
    if (!token || bits === null || bits > (this.opts.maxChallengeBits ?? 22)) return null;
    try {
      return `${token}~${await solveChallenge(token, 2 ** Math.min(bits + 4, 30))}`;
    } catch {
      return null;
    }
  }

  private async behavior(): Promise<string | null> {
    if (!this.opts.behavior) return null;
    try {
      const s = await this.opts.behavior.score();
      return s ? behaviorHeader(s) : null;
    } catch {
      return null;
    }
  }

  private updateClock(date: string | null): number {
    const server = date ? parseImfFixdate(date) : null;
    if (server === null) return 0;
    const next = server * 1000 - this.now();
    const moved = Math.abs(next - this.offsetMs) / 1000;
    this.offsetMs = next;
    return Math.floor(moved);
  }
}
