// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import { PossessioError } from "./errors.ts";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const LOOKUP = new Map([...ALPHABET].map((c, i) => [c, i]));

/** base64url without padding (RFC 7515 §2). Decoding is strict: no padding, no other alphabet, zero trailing bits. */
export const base64url = {
  encode(data: ArrayBuffer | Uint8Array): string {
    const b = data instanceof Uint8Array ? data : new Uint8Array(data);
    let out = "";
    let i = 0;
    for (; i + 2 < b.length; i += 3) {
      const n = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
      out += ALPHABET[n >> 18]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]! + ALPHABET[n & 63]!;
    }
    if (i < b.length) {
      const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8);
      out += ALPHABET[n >> 18]! + ALPHABET[(n >> 12) & 63]!;
      if (i + 1 < b.length) out += ALPHABET[(n >> 6) & 63]!;
    }
    return out;
  },

  decode(s: string): Uint8Array {
    if (s.length % 4 === 1) throw new PossessioError("invalidUrl", "invalid base64url");
    const out = new Uint8Array(Math.floor((s.length * 3) / 4));
    let bits = 0;
    let acc = 0;
    let o = 0;
    for (const c of s) {
      const v = LOOKUP.get(c);
      if (v === undefined) throw new PossessioError("invalidUrl", "invalid base64url");
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[o++] = (acc >> bits) & 0xff;
      }
    }
    if ((acc & ((1 << bits) - 1)) !== 0) throw new PossessioError("invalidUrl", "non-canonical base64url");
    return out.subarray(0, o);
  },
};

const enc = new TextEncoder();

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>));
}

/** JSON string literal with the same escaping as the Kotlin and Swift factories. */
export function jsonString(s: string): string {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (c < 0x20) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += ch;
  }
  return out + '"';
}
