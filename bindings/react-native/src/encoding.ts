// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// base64 padrão e UTF-8 sem depender de atob/TextDecoder, que variam entre versões do Hermes.

const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const L = new Map([...A].map((c, i) => [c, i]));

export function toBase64(b: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < b.length; i += 3) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
    out += A[n >> 18]! + A[(n >> 12) & 63]! + A[(n >> 6) & 63]! + A[n & 63]!;
  }
  if (i < b.length) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8);
    out += A[n >> 18]! + A[(n >> 12) & 63]! + (i + 1 < b.length ? A[(n >> 6) & 63]! : "=") + "=";
  }
  return out;
}

export function fromBase64(s: string): Uint8Array {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 0x3d) end--; // tira o "=" do fim, em tempo linear
  const clean = s.slice(0, end);
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (const c of clean) {
    const v = L.get(c);
    if (v === undefined) throw new Error("invalid base64");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return out.subarray(0, o);
}

export function utf8Encode(s: string): Uint8Array {
  const out: number[] = [];
  for (const ch of s) {
    let c = ch.codePointAt(0)!;
    if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd;
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return new Uint8Array(out);
}

/** UTF-8 tolerante: sequência inválida vira U+FFFD, como o TextDecoder padrão. */
export function utf8Decode(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.length; ) {
    const x = b[i]!;
    let c = 0xfffd;
    let n = 1;
    const cont = (k: number) => i + k < b.length && (b[i + k]! & 0xc0) === 0x80;
    if (x < 0x80) c = x;
    else if (x >= 0xc2 && x < 0xe0 && cont(1)) { c = ((x & 31) << 6) | (b[i + 1]! & 63); n = 2; }
    else if (x >= 0xe0 && x < 0xf0 && cont(1) && cont(2)) {
      const v = ((x & 15) << 12) | ((b[i + 1]! & 63) << 6) | (b[i + 2]! & 63);
      if (v >= 0x800 && (v < 0xd800 || v > 0xdfff)) { c = v; n = 3; }
    } else if (x >= 0xf0 && x < 0xf5 && cont(1) && cont(2) && cont(3)) {
      const v = ((x & 7) << 18) | ((b[i + 1]! & 63) << 12) | ((b[i + 2]! & 63) << 6) | (b[i + 3]! & 63);
      if (v >= 0x10000 && v <= 0x10ffff) { c = v; n = 4; }
    }
    out += String.fromCodePoint(c);
    i += n;
  }
  return out;
}
