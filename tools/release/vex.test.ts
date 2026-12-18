// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// BK-SC01: o VEX do release sai em OpenVEX 0.2.0 válido; ST-897.
import { expect, test } from "bun:test";
import { finish } from "./vex.ts";

const base = { "@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", author: "Unknown Author", timestamp: "2026-12-10T00:00:00Z", version: 1 };

test("documento sem vulnerabilidade sai com autor e @id da release", () => {
  const out = JSON.parse(finish(JSON.stringify(base), { GITHUB_SERVER_URL: "https://github.com", GITHUB_REPOSITORY: "o/r", GITHUB_REF_NAME: "v1.2.3" }));
  expect(out.author).toBe("Possessio release workflow");
  expect(out["@id"]).toBe("https://github.com/o/r/releases/download/v1.2.3/possessio-gate.openvex.json");
  expect(out.statements).toEqual([]);
});

test("not_affected exige justificativa do OpenVEX", () => {
  const st = { vulnerability: { name: "GO-2026-0001" }, products: [{ "@id": "pkg:golang/x" }], status: "not_affected" };
  expect(() => finish(JSON.stringify({ ...base, statements: [st] }), {})).toThrow("justificativa");
  const ok = { ...st, justification: "vulnerable_code_not_in_execute_path" };
  expect(JSON.parse(finish(JSON.stringify({ ...base, statements: [ok] }), {})).statements).toHaveLength(1);
});

test("status fora do OpenVEX e documento de outro formato são recusados", () => {
  const st = { vulnerability: { name: "GO-2026-0002" }, products: [{ "@id": "pkg:golang/x" }], status: "maybe" };
  expect(() => finish(JSON.stringify({ ...base, statements: [st] }), {})).toThrow("status");
  expect(() => finish(JSON.stringify({ ...base, "@context": "https://example.com" }), {})).toThrow("OpenVEX");
});
