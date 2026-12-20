// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Endereço de volta das páginas da passkey servidas pelo gate (go/reonboard/ui/ui.js): só caminho da própria origem,
// sem metacaractere de HTML cru vindo do atributo data-next (CodeQL js/xss-through-dom).
import { describe, expect, test } from "bun:test";

const src = await Bun.file(new URL("../../go/reonboard/ui/ui.js", import.meta.url)).text();
const body = src.match(/function nextURL\(\) \{[\s\S]*?\n  \}/);

function nextURL(next: string | null): string {
  if (!body) throw new Error("nextURL não achada em ui.js");
  const root = { getAttribute: () => next };
  return new Function("root", body[0] + "\nreturn nextURL();")(root) as string;
}

describe("nextURL das páginas da passkey", () => {
  test("caminho da própria origem segue como veio, inclusive %xx", () => {
    expect(nextURL("/home")).toBe("/home");
    expect(nextURL("/a%20b?x=1&y=%2F#f")).toBe("/a%20b?x=1&y=%2F#f");
    expect(nextURL(null)).toBe("/");
  });
  test("metacaractere de HTML sai codificado", () => {
    expect(nextURL('/a<b>"c')).toBe("/a%3Cb%3E%22c");
  });
  test("outro host, outro esquema e as rotas do Possessio voltam à raiz", () => {
    for (const n of ["//evil.example/x", "/\\evil.example", "javascript:alert(1)", "https://evil.example/", "/.possessio/passkey"]) {
      expect(nextURL(n)).toBe("/");
    }
  });
});
