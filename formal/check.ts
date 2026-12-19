#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Portão da verificação formal: build sem `sorry` nem avisos, só axiomas padrão do Lean,
// e o modelo conferindo com os vetores compartilhados. Uso: bun formal/check.ts
import { join } from "node:path";
import { lockFormalTree } from "./lock.ts";

const dir = import.meta.dir;
const ALLOWED = new Set(["propext", "Classical.choice", "Quot.sound"]);

function run(cmd: string[]): { code: number; out: string } {
  const p = Bun.spawnSync(cmd, { cwd: dir, stdout: "pipe", stderr: "pipe" });
  return { code: p.exitCode ?? 1, out: p.stdout.toString() + p.stderr.toString() };
}

lockFormalTree("check.ts");

let failed = false;
const fail = (msg: string) => { console.error(`✘ ${msg}`); failed = true; };

const build = run(["lake", "build"]);
if (build.code !== 0) fail(`lake build falhou\n${build.out}`);
else if (/warning|sorry/i.test(build.out)) fail(`build com avisos ou sorry\n${build.out}`);
else console.log("✔ build sem sorry e sem avisos");

const audit = run(["lake", "env", "lean", join(dir, "Audit.lean")]);
const lines = audit.out.split("\n").filter((l) => l.includes("depends on axioms") || l.includes("does not depend"));
const bad = lines.filter((l) => {
  const m = l.match(/axioms: \[(.*)\]/);
  return m ? m[1].split(", ").some((a) => !ALLOWED.has(a)) : false;
});
// A auditoria lista os teoremas a partir do ambiente do Lean; a contagem tem de bater com a das declarações
// `theorem` nos fontes, para que nenhum teorema fique fora dela e nenhum nome gerado pelo Lean entre na conta.
const declared = new Bun.Glob("PossessioFormal/**/*.lean").scanSync(dir);
let sourceCount = 0;
for (const f of declared) sourceCount += ((await Bun.file(join(dir, f)).text()).match(/^\s*(?:@\[[^\]]*\]\s*)?(?:private\s+|protected\s+)?theorem\s/gm) ?? []).length;
const axiomDecls = run(["grep", "-rnE", "^\\s*(private |protected )?(axiom|opaque|unsafe) |native_decide|implemented_by", "PossessioFormal"]);
if (axiomDecls.out.trim() !== "") fail(`declaração de axioma, opaque, unsafe, native_decide ou implemented_by nos fontes:\n${axiomDecls.out}`);
if (audit.code !== 0 || lines.length === 0) fail(`auditoria de axiomas não rodou\n${audit.out}`);
else if (lines.length !== sourceCount) fail(`a auditoria viu ${lines.length} teoremas e os fontes declaram ${sourceCount}`);
else if (bad.length) fail(`axiomas fora da lista permitida:\n${bad.join("\n")}`);
else console.log(`✔ ${lines.length} teoremas, só axiomas padrão (${[...ALLOWED].join(", ")})`);

const vec = run(["lake", "exe", "vectors", join(dir, "../spec/vectors/vectors.json")]);
if (vec.code !== 0) fail(`vetores\n${vec.out}`);
else console.log(`✔ ${vec.out.trim().split("\n").pop()}`);

// Ligação com o código: o esperado dos casos gerados (ordem das checagens do validador, matriz de vínculo ao
// aparelho) tem de ser o que o modelo decide hoje. Se o modelo mudar e os casos não forem regenerados, falha
// aqui; se o código divergir dos casos, falha na lane contract e nos testes do gate.
const contract = join(dir, "../spec/contract");
const raw = new Map<string, string>(); // a saída do oráculo por modo, para o diagnóstico de divergência
function oracleLines(kind: string, facts: string): Map<string, any> | null {
  // O binário que o `lake build` acima produziu, chamado direto: `lake exe` reconfere o build a cada chamada.
  const p = Bun.spawnSync([join(dir, ".lake", "build", "bin", "oracle"), kind, join(contract, facts)], { cwd: dir, stdout: "pipe", stderr: "pipe" });
  const out = p.stdout.toString();
  if (p.exitCode !== 0) { fail(`oráculo ${kind} saiu com ${p.exitCode}\n${out}${p.stderr.toString()}`); return null; }
  raw.set(kind, out);
  const m = new Map<string, any>();
  for (const l of out.split("\n")) if (l.trim().startsWith("{")) { const o = JSON.parse(l); m.set(o.id, o); }
  return m;
}
const order = oracleLines("validator", "validator-order-facts.json");
if (order) {
  const cases = JSON.parse(await Bun.file(join(contract, "validator-order-cases.json")).text()).cases;
  const bad = cases.filter((k: any) => JSON.stringify(k.steps.map((s: any) => s.expect)) !== JSON.stringify(order.get(k.id)?.outcomes));
  if (bad.length || cases.length !== order.size) fail(`matriz de ordem fora de dia com o modelo (${bad.length} de ${cases.length}): rode bun tools/contract/generate-order.ts`);
  else console.log(`✔ ${cases.length} casos da matriz de ordem do validador conferem com o modelo`);
}
const dev = oracleLines("device", "gate-device-matrix-facts.json");
if (dev) {
  const cases = JSON.parse(await Bun.file(join(contract, "gate-device-matrix-cases.json")).text()).cases;
  const bad = cases.filter((k: any) => k.expect.verdict !== dev.get(k.id)?.verdict);
  if (bad.length || cases.length !== dev.size) fail(`matriz de aparelho fora de dia com o modelo (${bad.length} de ${cases.length}): rode bun tools/contract/generate-gate.ts`);
  else console.log(`✔ ${cases.length} casos da matriz de vínculo ao aparelho conferem com o modelo`);
}

const tr = oracleLines("token-route", "gate-token-route-matrix-facts.json");
if (tr) {
  const cases = JSON.parse(await Bun.file(join(contract, "gate-token-route-matrix-cases.json")).text()).cases;
  const bad = cases.filter((k: any) => k.expect.verdict !== tr.get(k.id)?.verdict);
  if (bad.length || cases.length !== tr.size) fail(`matriz das rotas sem aparelho fora de dia com o modelo (${bad.length} de ${cases.length}): rode bun tools/contract/generate-gate.ts`);
  else console.log(`✔ ${cases.length} casos da matriz das rotas sem aparelho conferem com o modelo`);
}

// O gate inteiro: para cada pedido gravado por go/gate/full_model_test.go (o que cada peça do gate respondeu e o
// que o gate decidiu), o modelo completo (Suite.Full.decide) tem de decidir igual: tipo da decisão, motivo e se o
// jti da prova vai ao cache de replay. O teste do gate garante que o arquivo é o que o código produz hoje.
const full = oracleLines("gate-full", "gate-full-observations.json");
if (full) {
  const cases = JSON.parse(await Bun.file(join(contract, "gate-full-observations.json")).text()).cases;
  const bad = cases.filter((k: any) => { const m = full.get(k.id); return !m || m.kind !== k.gate.kind || m.reason !== k.gate.reason || m.asksReplay !== k.gate.asksReplay; });
  if (bad.length || cases.length !== full.size) fail(`modelo completo diverge do gate em ${bad.length} de ${cases.length} pedidos (primeiro: ${bad[0]?.id})`);
  else if (cases.length < 5000) fail(`só ${cases.length} pedidos observados; esperava ao menos 5000`);
  else console.log(`✔ ${cases.length} pedidos observados: o modelo completo decide como o gate (tipo, motivo e gravação do jti)`);
}

// Os demais módulos: cada teste Go grava, por entrada, o que as peças do módulo disseram (obs) e o que o código
// decidiu (code), com go/internal/formalobs; o oráculo roda a função de decisão do modelo nas mesmas respostas e o
// tipo e o motivo têm de bater em toda linha. O teste Go garante que o arquivo é o que o código produz hoje.
// [modo do oráculo, arquivo, onde o código decide, mínimo de entradas]
const MODULES: [string, string, string, number][] = [
  ["sync", "control-plane-sync-observations.json", "go/cpsync (Verify)", 2000],
  ["require-order", "require-order-observations.json", "go/cpsync (stronger)", 49],
  ["fence", "fence-observations.json", "go/sensor/internal/fence (Handle, Tick, Start, Clear)", 400],
  ["client-cert", "client-cert-observations.json", "go/server (ClientCertPolicy.Check)", 1000],
  ["vpatch", "vpatch-observations.json", "go/waf/vpatch (Verify)", 1000],
  ["guard", "guard-observations.json", "go/guard (Evaluate)", 1000],
  ["app-session", "app-session-observations.json", "go/gate (appSession)", 1000],
  ["deceive", "deceive-observations.json", "go/deceive (Diversion.Decide)", 1000],
  ["crl-number", "crl-number-observations.json", "go/pki (CRLPublisher)", 300],
  ["adapter", "adapter-observations.json", "go/adapter/core (Adapter.Check)", 1000],
  ["audit-chain", "audit-chain-observations.json", "go/audit (VerifyChain)", 1000],
];
const bound: string[] = [];
// Modelos sem motivo (o oráculo devolve reason vazio) conferem só o tipo. A comparação é a nativa (Bun.deepEquals)
// sobre pares normalizados: a mesma comparação escrita com !== entre strings vindas de JSON.parse diferentes deu,
// às vezes, "diferente" para strings iguais depois que o JIT otimizava o laço (a CI viu módulos inteiros
// divergirem numa rodada e passarem na seguinte, com o mesmo código e o mesmo modelo).
const differs = (m: any, code: any): string | null => {
  if (!m) return "o oráculo não devolveu a entrada";
  if (!Bun.deepEquals(String(m.kind), String(code.kind))) return "tipo";
  const model = String(m.reason ?? ""), have = String(code.reason ?? "");
  if (Bun.deepEquals(model, "") && !Bun.deepEquals(have, "")) return null;
  return Bun.deepEquals(model, have) ? null : "motivo";
};
for (const [mode, file, where, min] of MODULES) {
  const text = await Bun.file(join(contract, file)).text();
  const got = oracleLines(mode, file);
  if (!got) continue;
  const cases = JSON.parse(text).cases;
  let bad = cases.filter((k: any) => differs(got.get(k.id), k.code) !== null);
  if (bad.length) {
    // Confere a divergência por outro caminho (texto canônico de cada lado), antes de acusar o modelo.
    const canon = (m: any, code: any) => m && JSON.stringify([m.kind, m.reason === "" && (code.reason ?? "") !== "" ? "" : m.reason])
      === JSON.stringify([code.kind, m.reason === "" && (code.reason ?? "") !== "" ? "" : (code.reason ?? "")]);
    const again = cases.filter((k: any) => !canon(got.get(k.id), k.code));
    if (again.length !== bad.length) {
      fail(`${where}: a comparação deu ${bad.length} divergências e a conferência ${again.length}, sobre os mesmos dados; ` +
        "é o runtime do bun, não o modelo; rode de novo e guarde formal/.lake/check-diverge/");
      bad = again;
    }
  }
  if (bad.length || cases.length !== got.size) {
    const b = bad[0], m = b && got.get(b.id);
    // Diagnóstico para divergência que some na rodada seguinte: a saída e as observações lidas ficam em
    // .lake/check-diverge/, e o oráculo roda de novo sobre o mesmo arquivo para dizer se repete o resultado.
    const { mkdirSync, writeFileSync } = await import("node:fs");
    const dbg = join(dir, ".lake", "check-diverge");
    mkdirSync(dbg, { recursive: true });
    writeFileSync(join(dbg, `${mode}.oracle.jsonl`), raw.get(mode) ?? "");
    writeFileSync(join(dbg, `${mode}.observations.json`), text);
    const again = Bun.spawnSync([join(dir, ".lake", "build", "bin", "oracle"), mode, join(contract, file)], { cwd: dir, stdout: "pipe" }).stdout.toString();
    const disk = await Bun.file(join(contract, file)).text();
    fail(`${where}: o modelo diverge do código em ${bad.length} de ${cases.length} entradas, ${got.size} respostas do oráculo ` +
      `(primeira: ${b?.id}, ${b ? differs(m, b.code) : "contagem"}; código ${JSON.stringify(b?.code)}, modelo ${JSON.stringify(m && { kind: m.kind, reason: m.reason })}). ` +
      `Segunda chamada do oráculo ${again === raw.get(mode) ? "igual" : "DIFERENTE"}; arquivo de observações ${disk === text ? "o mesmo" : "MUDOU durante a checagem"}; saída em formal/.lake/check-diverge/`);
  } else if (cases.length < min) fail(`${where}: só ${cases.length} entradas observadas; esperava ao menos ${min}`);
  else bound.push(`${where} ${cases.length}`);
}
if (bound.length) console.log(`✔ módulos ligados ao modelo, entradas observadas que conferem: ${bound.join(", ")}`);

// Os pedidos dos casos têm de ser os que o gerador produz hoje a partir dos fatos: regenera e compara byte a byte.
// Sem isto, um caso editado à mão (ou um gerador alterado sem regenerar) passaria com o veredito do modelo para
// outro pedido. Se algo mudar, os arquivos versionados voltam ao que eram e a verificação falha.
{
  const { readFileSync, writeFileSync } = await import("node:fs");
  const files = ["gate-cases.json", "gate-device-matrix-facts.json", "gate-device-matrix-cases.json",
    "gate-token-route-matrix-facts.json", "gate-token-route-matrix-cases.json"].map((n) => join(contract, n));
  const before = files.map((p) => readFileSync(p));
  const gen = run(["bun", join(dir, "../tools/contract/generate-gate.ts")]);
  const changed = files.filter((p, i) => !readFileSync(p).equals(before[i]));
  files.forEach((p, i) => writeFileSync(p, before[i]));
  if (gen.code !== 0) fail(`gerador dos casos do gate falhou\n${gen.out}`);
  else if (changed.length) fail(`casos do gate diferentes do que o gerador produz: ${changed.map((p) => p.split("/").pop()).join(", ")}; rode bun tools/contract/generate-gate.ts`);
  else console.log(`✔ ${files.length} arquivos de casos do gate são exatamente o que o gerador produz`);
}

process.exit(failed ? 1 : 0);
