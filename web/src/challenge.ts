// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Desafio anti-robô do gate (spec/suite/challenge.md, BK-CH12) e nota do navegador (BK-RS40..RS43).
import { base64url } from "./encoding.ts";

/** Leading zero bits of a digest. */
export function leadingZeroBits(d: Uint8Array): number {
  let n = 0;
  for (const b of d) {
    if (b === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(b) - 24;
  }
  return n;
}

/** Difficulty in bits from a `v1.` token, or null if malformed. */
export function challengeBits(token: string): number | null {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return null;
  let p: Uint8Array;
  try {
    p = base64url.decode(parts[1]!);
  } catch {
    return null;
  }
  return p.length === 59 && p[0] === 1 ? p[25]! : null;
}

/**
 * Finds a nonce such that SHA-256("<token>~<nonce>") starts with the token's difficulty in zero bits (BK-CH12).
 * Nonces are base 36 counters, so the result fits the gate's `[A-Za-z0-9_-]{1,32}`.
 */
export async function solveChallenge(token: string, maxTries = 1 << 26): Promise<string> {
  const bits = challengeBits(token);
  if (bits === null) throw new Error("malformed challenge");
  const enc = new TextEncoder();
  const batch = 256;
  for (let i = 0; i < maxTries; i += batch) {
    const ns = Array.from({ length: Math.min(batch, maxTries - i) }, (_, k) => (i + k).toString(36));
    const ds = await Promise.all(ns.map((n) => crypto.subtle.digest("SHA-256", enc.encode(`${token}~${n}`))));
    for (let k = 0; k < ds.length; k++) {
      if (leadingZeroBits(new Uint8Array(ds[k]!)) >= bits) return ns[k]!;
    }
  }
  throw new Error("challenge not solved within maxTries");
}

/** A browser-side bot score, for example a wrapper around bot-signal. 0 means bot, 1 means human. */
export type BehaviorScore = { score: number; source?: string };
export type BehaviorProvider = { score(): Promise<BehaviorScore | null> };

/** `possessio-behavior` header value, or null when out of bounds (BK-RS41). Only a score leaves the browser. */
export function behaviorHeader(s: BehaviorScore): string | null {
  if (typeof s.score !== "number" || !Number.isFinite(s.score) || s.score < 0 || s.score > 1) return null;
  if (s.source !== undefined && !/^[a-z0-9-]{1,32}$/.test(s.source)) return null;
  return `v=1;score=${s.score.toFixed(3)}` + (s.source ? `;source=${s.source}` : "");
}

/** Headers only the SDK or the edge may write; removed from what the app passes in. */
export const GATE_HEADERS = ["possessio-pow", "possessio-pass", "possessio-behavior", "possessio-tls-fingerprint"];
