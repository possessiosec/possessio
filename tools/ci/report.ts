#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Relatório da fila de merge (S-0020 §4). Junta os summary.tsv de cada rodada (CI da main e, se a
// branch muda a CI, a da branch), grava JSON e imprime o resumo. O merge só aceita relatório "pass"
// da mesma combinação base × branch × árvore.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { platform, arch } from "node:os";

const a = process.argv.slice(2);
const opt = (k: string) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : ""; };
const summaries = a.flatMap((x, i) => (x === "--summary" ? [a[i + 1]] : []));

type Lane = { run: string; lane: string; status: string; seconds: number; note: string };
const lanes: Lane[] = [];
for (const s of summaries) {
  const [run, path] = s.split(/=(.*)/s);
  if (!existsSync(path)) { lanes.push({ run, lane: "(rodada)", status: "fail", seconds: 0, note: "sem summary.tsv: a rodada não terminou" }); continue; }
  for (const line of readFileSync(path, "utf8").split("\n").filter(Boolean)) {
    const [lane, status, seconds, note] = line.split("\t");
    lanes.push({ run, lane, status, seconds: Number(seconds), note: note ?? "" });
  }
}
// Lane que a rodada devia executar (--expect run=lane1,lane2) e não aparece no summary não rodou (rodada morta
// no meio, lane interrompida): conta como falha, nunca como pass.
for (const e of a.flatMap((x, i) => (x === "--expect" ? [a[i + 1]] : []))) {
  const [run, list] = e.split(/=(.*)/s);
  for (const lane of (list ?? "").split(",").map((s) => s.trim()).filter(Boolean)) {
    if (!lanes.some((l) => l.run === run && l.lane === lane)) lanes.push({ run, lane, status: "fail", seconds: 0, note: "não executada: a rodada parou antes desta lane" });
  }
}
// A mesma regra do forge (verify-forge.sh): lane verde que não verificou nada, ou lane de teste que não diz quantos
// testes passaram, não é evidência. O pulo declarado por escrito (CI_ALLOW_SKIP) continua valendo aqui e fica visível.
for (const l of lanes) {
  if (l.status !== "pass") continue;
  if (/nada a verificar|sem java/.test(l.note)) {
    l.status = "fail"; l.note += " (lane verde sem verificar tudo)";
  } else if (/^(go|web|rn|jvm|flutter|swift)$/.test(l.lane) && !/(^|[ :])[1-9][0-9]* testes passaram/.test(l.note)) {
    l.status = "fail"; l.note += " (sem contagem de testes que passaram)";
  }
}
// Só pass e skip passam; status desconhecido ou vazio (linha truncada) reprova.
const result = lanes.length > 0 && lanes.every((l) => l.status === "pass" || l.status === "skip") ? "pass" : "fail";
const tool = (c: string[]) => { const p = Bun.spawnSync(c, { stdout: "pipe", stderr: "pipe" }); return p.exitCode === 0 ? (p.stdout.toString() || p.stderr.toString()).split("\n")[0].trim() : null; };
const report = {
  schema: "possessio-ci/merge-report@1",
  result,
  branch: opt("--branch"), branchSha: opt("--branch-sha"),
  base: opt("--base"), baseSha: opt("--base-sha"),
  tree: opt("--tree"),
  started: opt("--started"), finished: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
  runner: { platform: `${platform()}/${arch()}`, go: tool(["go", "version"]), java: tool(["java", "-version"]), bun: Bun.version },
  lanes,
};
writeFileSync(opt("--out"), JSON.stringify(report, null, 2) + "\n");
const icon = (s: string) => (s === "pass" ? "✔" : s === "skip" ? "○" : "✘");
console.log(`\nRelatório ${result.toUpperCase()}: ${report.branch} ${report.branchSha.slice(0, 8)} → ${report.base} ${report.baseSha.slice(0, 8)} (árvore ${report.tree.slice(0, 8)})`);
for (const l of lanes) console.log(`  ${icon(l.status)} ${l.run.padEnd(9)} ${l.lane.padEnd(9)} ${String(l.seconds).padStart(4)}s  ${l.note}`);
