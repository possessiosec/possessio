#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/suite/threat-traceability.md e .pt-BR.md: para cada ameaça ST-NN definida numa tabela de spec/,
// quais casos da bateria ofensiva a citam, quais testes a citam, quais das regras dela têm teste e se o
// modelo formal a cita. É uma busca por identificadores: mostra que existe um teste que nomeia a ameaça ou
// a regra, não que o teste basta.
// Uso: bun tools/threats/traceability.ts [--check]   (--check falha se os arquivos versionados estiverem fora de dia)
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "../..");
const check = process.argv.includes("--check");
const files = Bun.spawnSync(["git", "ls-files"], { cwd: ROOT }).stdout.toString().split("\n").filter(Boolean);
const read = (f: string) => readFileSync(join(ROOT, f), "utf8");
const isTr = (f: string) => /\.(pt-BR|es|zh-Hans)\.md$/.test(f) || /^docs\/(pt-BR|es|zh-Hans)\//.test(f);
const TEST_MARKS = ["_test.go", "/test/", "/Tests/", "/androidTest/", ".test.ts", ".test.sh", "/testdata/", "-cases.json"];
const isBattery = (f: string) => f.includes("/battery/");
const isTest = (f: string) => !isBattery(f) && (TEST_MARKS.some((m) => f.includes(m)) || /check-[a-z0-9-]+\.sh$/.test(f));

type Threat = { id: string; n: number; text: string; textPt?: string; risk: string; rules: string[]; source: string };
const threats = new Map<string, Threat>();

// "BK-I10..I13" e "BK-A30, BK-A32" viram a lista de regras
function expandRules(cell: string): string[] {
  const out = new Set<string>();
  for (const m of cell.matchAll(/BK-(L7-|[A-Z]+)(\d+)(?:\.\.(?:BK-)?(?:L7-|[A-Z]+)?(\d+))?/g)) {
    const [, fam, a, b] = m;
    const from = Number(a), to = b ? Number(b) : from;
    const pad = a.length > 1 && a.startsWith("0") ? a.length : 0;
    for (let i = from; i <= to && i - from < 60; i++) out.add(`BK-${fam}${pad ? String(i).padStart(pad, "0") : i}`);
  }
  return [...out];
}

function parseTables(f: string, pt: boolean) {
  let cols: string[] | null = null;
  for (const line of read(f).split("\n")) {
    if (!line.startsWith("|")) { cols = null; continue; }
    const cells = line.split("|").slice(1, -1).map((c) => c.trim());
    if (cells.every((c) => /^:?-+:?$/.test(c))) continue;
    if (!/^ST-\d+$/.test(cells[0])) { cols = cells.map((c) => c.toLowerCase()); continue; }
    if (!cols) continue;
    const col = (...names: string[]) => { const i = cols!.findIndex((c) => names.includes(c)); return i >= 0 ? cells[i] ?? "" : ""; };
    const id = cells[0];
    const text = col("threat", "ameaça");
    if (pt) { const t = threats.get(id); if (t && text) t.textPt = text; continue; }
    if (threats.has(id)) continue; // primeira definição vale; a rastreabilidade antiga não é fonte
    const risk = (col("risk", "risco").match(/Critical|High|Medium|Low/) ?? [""])[0];
    threats.set(id, { id, n: Number(id.slice(3)), text, risk, rules: expandRules(col("rules", "regras")), source: f });
  }
}
const specs = files.filter((f) => f.startsWith("spec/") && f.endsWith(".md") && !/threat-traceability/.test(f));
for (const f of specs.filter((f) => !isTr(f))) parseTables(f, false);
for (const f of specs.filter((f) => f.endsWith(".pt-BR.md"))) parseTables(f, true);

// citações
const batteryOf = new Map<string, Set<string>>();
const testsOf = new Map<string, Set<string>>();
const ruleTests = new Map<string, Set<string>>();
const leanOf = new Set<string>();
const add = (m: Map<string, Set<string>>, k: string, v: string) => (m.get(k) ?? m.set(k, new Set()).get(k)!).add(v);
let batteryCases = 0;
for (const f of files) {
  if (!/\.(go|java|kt|swift|ts|sh|json|lean|dart|js)$/.test(f)) continue;
  let t = "";
  try { t = read(f); } catch { continue; }
  if (isBattery(f)) {
    for (const m of t.matchAll(/ID:\s*"(BAT-[A-Z]+-\d+)"[\s\S]{0,400}?Threat:\s*"([^"]*)"/g)) {
      batteryCases++;
      for (const st of m[2].match(/ST-\d+/g) ?? []) add(batteryOf, st, m[1]);
      for (const r of expandRules(m[2])) add(ruleTests, r, m[1]);
    }
  } else if (f.endsWith(".lean")) {
    for (const st of t.match(/\bST-\d+\b/g) ?? []) leanOf.add(st);
    for (const r of expandRules(t)) leanOf.add(r);
  } else if (isTest(f)) {
    for (const st of new Set(t.match(/\bST-\d+\b/g) ?? [])) add(testsOf, st, f);
    for (const r of new Set(expandRules(t))) add(ruleTests, r, f);
  }
}

type Row = Threat & { battery: string[]; tests: number; rulesTested: string[]; lean: boolean; status: string };
const STATUS = ["attacked by the battery", "cited by tests", "tests of its rules", "formal model only", "no automated test"] as const;
const STATUS_PT: Record<string, string> = { "attacked by the battery": "atacada pela bateria", "cited by tests": "citada por testes", "tests of its rules": "testes das regras dela", "formal model only": "só no modelo formal", "no automated test": "sem teste automatizado" };
const rows: Row[] = [...threats.values()].sort((a, b) => a.n - b.n).map((t) => {
  const battery = [...(batteryOf.get(t.id) ?? [])].sort();
  const tests = testsOf.get(t.id)?.size ?? 0;
  const rulesTested = t.rules.filter((r) => ruleTests.has(r));
  const lean = leanOf.has(t.id) || t.rules.some((r) => leanOf.has(r));
  const status = battery.length ? STATUS[0] : tests ? STATUS[1] : rulesTested.length ? STATUS[2] : lean ? STATUS[3] : STATUS[4];
  return { ...t, battery, tests, rulesTested, lean, status };
});

const tally = (rs: Row[]) => STATUS.map((s) => [s, rs.filter((r) => r.status === s).length] as const);
const rated = rows.filter((r) => r.risk);
function render(pt: boolean): string {
  const L = pt
    ? { title: "# Rastreabilidade das ameaças da suíte de adoção", lang: "[English](threat-traceability.md) · **Português (Brasil)**",
        gen: "Gerado por `bun tools/threats/traceability.ts` a partir das tabelas de ameaças em `spec/`, dos casos da bateria ofensiva (`go/battery`, `go/sensor/battery`) e das citações de `ST-NN` e `BK-*` nos testes, nos scripts de conferência e no modelo formal. Não editar à mão: rode o comando de novo depois de mexer em ameaças, regras ou testes (`--check` diz se está em dia).",
        what: "A tabela é uma busca por identificadores. **Atacada pela bateria**: um caso da bateria cita a ameaça. **Citada por testes**: algum teste cita a ameaça. **Testes das regras dela**: algum teste cita ao menos uma das regras que a mitigam. **Só no modelo formal**: só o Lean a cita. **Sem teste automatizado**: nada a cita; é lacuna de cobertura, não falha conhecida. Um teste que cita uma ameaça mostra que alguém escreveu um teste com ela em mente, não que o teste basta. Parte das ameaças foi escrita depois do caso de bateria que as cita.",
        total: (n: number, r: number) => `**${n} ameaças** definidas em tabela, ${r} delas com nota de risco antes da mitigação.`, allT: "Todas", ratedT: "Com nota de risco",
        head: "| ST | Ameaça | Risco | Regras | Bateria | Testes que citam | Regras com teste | Lean | Estado |" }
    : { title: "# Threat traceability of the adoption suite", lang: "**English** · [Português (Brasil)](threat-traceability.pt-BR.md)",
        gen: "Generated by `bun tools/threats/traceability.ts` from the threat tables in `spec/`, the offensive battery cases (`go/battery`, `go/sensor/battery`) and the `ST-NN` and `BK-*` citations in tests, check scripts and the formal model. Do not edit by hand: run the command again after changing threats, rules or tests (`--check` tells whether it is current).",
        what: "The table is a search for identifiers. **Attacked by the battery**: a battery case cites the threat. **Cited by tests**: some test cites the threat. **Tests of its rules**: some test cites at least one of the rules that mitigate it. **Formal model only**: only the Lean development cites it. **No automated test**: nothing cites it; a coverage gap, not a known flaw. A test that cites a threat shows that someone wrote a test with it in mind, not that the test is sufficient. Some threats were written after the battery case that cites them.",
        total: (n: number, r: number) => `**${n} threats** defined in a table, ${r} of them rated for risk before mitigation.`, allT: "All", ratedT: "Rated",
        head: "| ST | Threat | Risk | Rules | Battery | Tests citing it | Rules with tests | Lean | Status |" };
  const st = (s: string) => (pt ? STATUS_PT[s] : s);
  let o = `${L.title}\n\n${L.lang}\n\n> ${L.gen}\n\n${L.what}\n\n${L.total(rows.length, rated.length)}\n\n`;
  o += `| | ${STATUS.map(st).join(" | ")} |\n|---|${STATUS.map(() => "---").join("|")}|\n`;
  o += `| ${L.allT} | ${tally(rows).map(([, n]) => n).join(" | ")} |\n| ${L.ratedT} | ${tally(rated).map(([, n]) => n).join(" | ")} |\n\n`;
  o += `${L.head}\n|---|---|---|---|---|---|---|---|---|\n`;
  for (const r of rows) {
    const text = ((pt && r.textPt) || r.text).replace(/\s+/g, " ");
    const short = text.length > 150 ? text.slice(0, 147) + "…" : text;
    const bat = r.battery.length > 4 ? `${r.battery.slice(0, 3).join(", ")} (+${r.battery.length - 3})` : r.battery.join(", ");
    o += `| ${r.id} | ${short} | ${r.risk || "—"} | ${r.rules.length} | ${bat || "—"} | ${r.tests || "—"} | ${r.rulesTested.length}/${r.rules.length} | ${r.lean ? "✓" : "—"} | ${st(r.status)} |\n`;
  }
  return o;
}

let stale = false;
for (const [f, pt] of [["spec/suite/threat-traceability.md", false], ["spec/suite/threat-traceability.pt-BR.md", true]] as const) {
  const text = render(pt);
  if (check) { if (read(f) !== text) { console.error(`✘ ${f} fora de dia: rode bun tools/threats/traceability.ts`); stale = true; } }
  else writeFileSync(join(ROOT, f), text);
}
console.log(`${rows.length} ameaças (${rated.length} com nota), ${batteryCases} casos de bateria lidos: ` + tally(rows).map(([s, n]) => `${s}=${n}`).join(", "));
process.exit(stale ? 1 : 0);
