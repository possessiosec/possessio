// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Trava única da árvore formal/. check.ts lê os modelos, o oráculo compilado e spec/contract/*-observations.json;
// model-mutants.ts e module-mutants.ts trocam os mesmos arquivos no lugar (modelo Lean, código Go, observações) e
// recompilam o oráculo. Rodando juntos na mesma cópia, o check lê um modelo ou uma observação trocada e acusa
// divergência que some na rodada seguinte. Quem pega a trava espera o outro terminar; trava de processo morto é
// retomada.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const LOCK = join(import.meta.dir, ".lake", "formal-tree.lock");

function alive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch (e: any) { return e?.code === "EPERM"; }
}

/** Pega a trava (espera até `waitMs`) e a solta na saída do processo. */
export function lockFormalTree(who: string, waitMs = 60 * 60 * 1000): void {
  mkdirSync(join(import.meta.dir, ".lake"), { recursive: true });
  const until = Date.now() + waitMs;
  let told = false;
  for (;;) {
    try {
      mkdirSync(LOCK);
      writeFileSync(join(LOCK, "owner"), `${process.pid} ${who}\n`);
      break;
    } catch (e: any) {
      if (e?.code !== "EEXIST") throw e;
      let owner = "";
      try { owner = readFileSync(join(LOCK, "owner"), "utf8").trim(); } catch { /* ainda sendo criada */ }
      const pid = Number(owner.split(" ")[0]);
      if (owner && pid > 0 && !alive(pid)) { rmSync(LOCK, { recursive: true, force: true }); continue; }
      if (Date.now() > until) throw new Error(`formal/: trava ocupada há tempo demais (${owner || "dono desconhecido"})`);
      if (!told) { console.error(`… esperando a árvore formal/ (${owner || "outro processo"})`); told = true; }
      Bun.sleepSync(500);
    }
  }
  const release = () => {
    try { if (readFileSync(join(LOCK, "owner"), "utf8").startsWith(`${process.pid} `)) rmSync(LOCK, { recursive: true, force: true }); } catch { /* já solta */ }
  };
  process.on("exit", release);
  for (const s of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(s, () => { release(); process.exit(130); });
}
