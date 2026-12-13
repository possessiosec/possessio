#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Portão dos resultados do CodeQL (tools/release/codeql.sh), no mesmo formato da tools/ci/baseline.json.
//
//   bun codeql-gate.ts gate RAIZ_DO_REPO MÓDULO arquivo.sarif    modo padrão: achado fora dos aceites, ou aceite
//                                                                vencido, sai com 1; aceite sem casamento é avisado
//   bun codeql-gate.ts report MÓDULO arquivo.sarif               modo local: resumo por regra e arquivo, sai com 0
//
// MÓDULO "." quer dizer que o SARIF já traz caminhos relativos à raiz do repo (CodeQL do Actions). Com
// --min-severity medium, só contam resultados de severidade média ou maior: security-severity >= 4.0 da regra ou,
// sem ela, nível error/warning (a mesma régua do FINDINGS_MODE=block). Sem a opção, todo resultado conta.
//
// O id de um achado é a impressão digital do trecho: ferramenta (codeql), regra, arquivo relativo à raiz do repo e
// o texto da linha sem espaços. Mudar a linha invalida o aceite.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

type Result = { rule: string; file: string; line: number; message: string; severity: number };
type Entry = { id: string; tool: string; rule: string; file: string; reason: string; approved_by: string; approved_at: string; expires: string };

// Severidade numérica de um resultado: security-severity da regra (CVSS 0..10) ou, sem ela, o nível do resultado
// (error 7, warning 4, note/none 0). Desconhecido conta como 10, para nunca deixar passar por falta de dado.
function severity(run: any, r: any): number {
  const rules = [...(run.tool?.driver?.rules ?? []), ...(run.tool?.extensions ?? []).flatMap((e: any) => e.rules ?? [])];
  const rule = rules.find((x: any) => x.id === r.ruleId) ?? (typeof r.ruleIndex === "number" ? run.tool?.driver?.rules?.[r.ruleIndex] : undefined);
  const ss = Number(rule?.properties?.["security-severity"]);
  if (Number.isFinite(ss) && rule?.properties?.["security-severity"] !== undefined) return ss;
  const level = r.level ?? rule?.defaultConfiguration?.level ?? "warning";
  return ({ error: 7, warning: 4, note: 0, none: 0 } as Record<string, number>)[level] ?? 10;
}

function results(module: string, sarif: string): Result[] {
  const d = JSON.parse(readFileSync(sarif, "utf8"));
  return d.runs.flatMap((run: any) => (run.results ?? []).map((r: any) => {
    const l = r.locations?.[0]?.physicalLocation;
    const uri = l?.artifactLocation?.uri;
    return { rule: r.ruleId, file: module === "." ? uri : `${module}/${uri}`, line: l?.region?.startLine ?? 0,
      message: (r.message?.text ?? "").split("\n")[0], severity: severity(run, r) };
  }));
}

export function id(rule: string, file: string, text: string): string {
  return createHash("sha256").update(["codeql", rule, file, text.replace(/\s+/g, "")].join("\0")).digest("hex").slice(0, 24);
}

function lineText(root: string, file: string, line: number): string {
  try { return readFileSync(join(root, file), "utf8").split("\n")[line - 1] ?? ""; } catch { return ""; }
}

const [cmd, ...args] = process.argv.slice(2);
if (cmd === "gate") {
  const [root, module, sarif] = args.filter((a, i) => !a.startsWith("--") && args[i - 1] !== "--min-severity");
  const minArg = args[args.indexOf("--min-severity") + 1];
  const min = args.includes("--min-severity") ? ({ low: 0.1, medium: 4, high: 7, critical: 9 } as Record<string, number>)[minArg] : 0;
  if (min === undefined) { console.error("--min-severity: low, medium, high ou critical"); process.exit(2); }
  const acceptedPath = process.env.CODEQL_ACCEPTED ?? join(import.meta.dir, "codeql-accepted.json");
  const entries: Entry[] = existsSync(acceptedPath) ? JSON.parse(readFileSync(acceptedPath, "utf8")).entries ?? [] : [];
  const today = new Date().toISOString().slice(0, 10);
  const byId = new Map(entries.map((e) => [e.id, e]));
  const seen = new Set<string>();
  let bad = 0;
  for (const r of results(module, sarif)) {
    if (r.severity < min) { console.log(`  - ${r.rule} ${r.file}:${r.line}  abaixo do corte (${r.severity})`); continue; }
    const k = id(r.rule, r.file, lineText(root, r.file, r.line));
    seen.add(k);
    const e = byId.get(k);
    if (!e) { bad++; console.log(`  ✘ ${r.rule} ${r.file}:${r.line}  ${r.message.slice(0, 100)}\n      id ${k}`); }
    else if (e.expires < today) { bad++; console.log(`  ⏰ ${r.rule} ${r.file}:${r.line}  aceite venceu em ${e.expires}: ${e.reason}`); }
    else console.log(`  · ${r.rule} ${r.file}:${r.line}  aceito: ${e.reason}`);
  }
  // Aceites deste módulo que não casaram com nada (go/ não inclui go/sensor/, que é outro módulo).
  const mine = (f: string) => module === "." || (f.startsWith(module + "/") && (module === "go/sensor" || !f.startsWith("go/sensor/")));
  for (const e of entries.filter((e) => mine(e.file) && !seen.has(e.id))) console.log(`  ↺ aceite sem casamento (remova): ${e.rule} ${e.file} ${e.id}`);
  console.log(`  ${bad} bloqueante(s)`);
  process.exit(bad > 0 ? 1 : 0);
} else if (cmd === "report") {
  const [module, sarif] = args;
  const rs = results(module, sarif);
  const count = new Map<string, number>();
  for (const r of rs) count.set(`${r.rule}  ${r.file}`, (count.get(`${r.rule}  ${r.file}`) ?? 0) + 1);
  for (const [k, n] of [...count].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))) console.log(`  ${String(n).padStart(3)}  ${k}`);
  console.log(`  ${rs.length} resultado(s), só relatório`);
} else {
  console.error("uso: codeql-gate.ts gate RAIZ MÓDULO arquivo.sarif | report MÓDULO arquivo.sarif");
  process.exit(2);
}
