// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Base64 da ponte: ida e volta, "=" do fim, e tempo linear com muitos "=" fora do fim (CodeQL js/polynomial-redos).
import { describe, expect, test } from "bun:test";
import { fromBase64, toBase64 } from "../src/encoding";

describe("fromBase64", () => {
  test("ida e volta com e sem preenchimento", () => {
    for (const n of [0, 1, 2, 3, 4, 5, 31, 32, 33]) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + 11) & 255);
      const s = toBase64(b);
      expect(fromBase64(s)).toEqual(b);
      expect(fromBase64(s.replace(/=+$/, ""))).toEqual(b);
    }
  });

  test("muitos '=' fora do fim recusa em tempo linear", () => {
    const evil = "=".repeat(200_000) + "!";
    const t0 = performance.now();
    expect(() => fromBase64(evil)).toThrow("invalid base64");
    expect(performance.now() - t0).toBeLessThan(500);
  });
});
