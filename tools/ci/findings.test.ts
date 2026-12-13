// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Portão de achados (findings.ts gate) em modo block, contra uma árvore e uma linha de base temporárias:
// entrada vencida volta a bloquear, entrada sem casamento é avisada como obsoleta, achado fora da lista
// bloqueia, e mudar o trecho marcado invalida o aceite.
//
//   bun test tools/ci/findings.test.ts
import { expect, test } from "bun:test";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";

const script = join(import.meta.dir, "findings.ts");

// id do achado como o findings.ts calcula: ferramenta, regra, arquivo e o texto da linha sem espaços.
function id(rule: string, file: string, lineText: string): string {
  return createHash("sha256").update(["gosec", rule, file, lineText.replace(/\s+/g, "")].join("\0")).digest("hex").slice(0, 24);
}

function run(code: string, entries: object[]) {
  const dir = mkdtempSync(join(tmpdir(), "findings-test-"));
  try {
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src", "a.go"), code);
    writeFileSync(join(dir, "baseline.json"), JSON.stringify({ version: 1, entries }));
    const report = { Issues: [{ rule_id: "G402", severity: "HIGH", file: join(dir, "src", "a.go"), line: "2", details: "InsecureSkipVerify" }] };
    writeFileSync(join(dir, "gosec.json"), JSON.stringify(report));
    const p = Bun.spawnSync(["bun", script, "gate", "--tool", "gosec", join(dir, "gosec.json")], {
      env: { ...process.env, CI_ROOT: dir, FINDINGS_BASELINE: join(dir, "baseline.json"), FINDINGS_MODE: "block", LANE_DIR: "" },
    });
    return { code: p.exitCode, out: p.stdout.toString() };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const code = "package a\n\tInsecureSkipVerify: true,\n";
const entry = (over: object) => ({
  id: id("G402", "src/a.go", "\tInsecureSkipVerify: true,"), tool: "gosec", rule: "G402", file: "src/a.go", kind: "false-positive",
  reason: "teste", owner: "teste", added: "2026-11-29", expires: "2999-01-01", ...over,
});

test("achado fora da lista bloqueia", () => {
  const r = run(code, []);
  expect(r.code).toBe(1);
  expect(r.out).toContain("1 novos bloqueantes");
});

test("achado aceito e dentro do prazo passa", () => {
  const r = run(code, [entry({})]);
  expect(r.code).toBe(0);
  expect(r.out).toContain("1 na linha de base");
});

test("aceite vencido volta a bloquear", () => {
  const r = run(code, [entry({ expires: "2020-01-01" })]);
  expect(r.code).toBe(1);
  expect(r.out).toContain("1 vencidos");
});

test("mudar o trecho marcado invalida o aceite", () => {
  const r = run("package a\n\tInsecureSkipVerify: true, // outro texto\n", [entry({})]);
  expect(r.code).toBe(1);
  expect(r.out).toContain("1 novos bloqueantes");
});

test("aceite sem casamento é avisado como obsoleto", () => {
  const r = run(code, [entry({}), entry({ id: "000000000000000000000000", file: "src/b.go" })]);
  expect(r.code).toBe(0);
  expect(r.out).toContain("não aparecem mais");
});

test("aceite que não é falso positivo não vale no modo block", () => {
  const r = run(code, [entry({ kind: "accepted" })]);
  expect(r.code).toBe(1);
});
