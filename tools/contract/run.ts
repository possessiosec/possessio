#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Runner neutro do contrato: manda cada caso de spec/contract/validator-cases.json, um por linha,
// para um adaptador (qualquer linguagem) e compara as respostas. Protocolo: spec/contract/README.md.
// Uso: bun tools/contract/run.ts [--cases arquivo.json] -- <comando do adaptador...>
import { readFileSync } from "node:fs";
import { join } from "node:path";

let args = process.argv.slice(2);
let casesPath = join(import.meta.dir, "../../spec/contract/validator-cases.json");
if (args[0] === "--cases") { casesPath = args[1]; args = args.slice(2); }
if (args[0] === "--") args = args.slice(1);
const command = args;
if (command.length === 0) {
  console.error("uso: bun tools/contract/run.ts [--cases arquivo.json] [--] <comando do adaptador...>");
  process.exit(2);
}
const { cases } = JSON.parse(readFileSync(casesPath, "utf8"));
const only = new Set((process.env.CONTRACT_KINDS ?? "validator,binding,device").split(","));
const selected = cases.filter((c: any) => only.has(c.kind));

const input = selected.map((c: any) => JSON.stringify(c)).join("\n") + "\n";
const proc = Bun.spawnSync(command, { stdin: new TextEncoder().encode(input), stdout: "pipe", stderr: "pipe" });
if (proc.exitCode !== 0) {
  console.error(`adaptador saiu com ${proc.exitCode}\n${proc.stderr.toString()}`);
  process.exit(2);
}
const answers = new Map<string, any>();
for (const line of proc.stdout.toString().split("\n")) if (line.trim()) { const a = JSON.parse(line); answers.set(a.id, a.outcomes); }

const show = (o: any) => (o == null ? "nada" : o.ok ? `aceito ${o.value}` : `recusado ${o.reason}`);
const failures: string[] = [];
for (const c of selected) {
  const got: any[] = answers.get(c.id) ?? [];
  const expects = c.kind === "validator" ? c.steps.map((s: any) => s.expect) : [c.expect];
  const key = c.kind === "validator" ? "jkt" : c.kind === "binding" ? "result" : "deviceId";
  expects.forEach((e: any, i: number) => {
    const g = got[i];
    const match = g && g.ok === e.ok && (e.ok ? g.value === e[key] : g.reason === e.reason);
    if (!match) {
      const id = expects.length > 1 ? `${c.id}#${i + 1}` : c.id;
      failures.push(`${id}: esperado ${e.ok ? `aceito ${e[key]}` : `recusado ${e.reason}`}, obtido ${show(g)}`);
    }
  });
}
for (const f of failures) console.log(`✘ ${f}`);
console.log(`${selected.length - new Set(failures.map((f) => f.split(/[#:]/)[0])).size}/${selected.length} casos conformes`);
process.exit(failures.length ? 1 : 0);
