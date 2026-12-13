#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Portão de achados de segurança (S-0020 §3). Normaliza a saída de gosec, gitleaks, osv-scanner,
// govulncheck e semgrep, compara com tools/ci/baseline.json e decide pelo FINDINGS_MODE.
//
//   bun findings.ts gate --tool gosec a.json [b.json...]
//   bun findings.ts baseline update --reason "..." [--days 30] --dir .ci
//
// Impressão digital: ferramenta, regra, arquivo e o texto da linha (sem espaços), não o número da
// linha; mover código não invalida a linha de base, mudar a linha marcada invalida.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative, resolve, dirname } from "node:path";

const ciDir = import.meta.dir;
const root = resolve(process.env.CI_ROOT ?? process.cwd());
const env = parseEnv(readFileSync(join(ciDir, "policy.env"), "utf8"));
const MODE = (process.env.FINDINGS_MODE ?? env.FINDINGS_MODE ?? "baseline") as "baseline" | "block" | "report";
const SEV = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const MIN = SEV.indexOf((process.env.FINDINGS_MIN_SEVERITY ?? env.FINDINGS_MIN_SEVERITY ?? "MEDIUM").toUpperCase());
const baselinePath = process.env.FINDINGS_BASELINE ?? join(ciDir, "baseline.json"); // o teste aponta para uma cópia

export type Finding = { tool: string; rule: string; severity: string; file: string; line: number; message: string; id: string };
type Entry = { kind?: "false-positive" | "accepted"; id: string; tool: string; rule: string; file: string; reason: string; owner: string; added: string; expires: string };

function parseEnv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const l of text.split("\n")) {
    const m = l.match(/^([A-Z_]+)=(.*)$/);
    if (m) out[m[1]] = m[2].replace(/\s+#.*$/, "").trim().replace(/^['"]|['"]$/g, "");
  }
  return out;
}

function rel(p: string): string {
  if (!p) return "";
  const r = p.startsWith("/") ? relative(root, p) : p;
  return r.replace(/^\.\//, "");
}

function lineText(file: string, line: number): string {
  try {
    const l = readFileSync(join(root, file), "utf8").split("\n")[line - 1] ?? "";
    return l.replace(/\s+/g, "");
  } catch { return ""; }
}

function fp(tool: string, rule: string, file: string, anchor: string): string {
  return createHash("sha256").update([tool, rule, file, anchor].join("\0")).digest("hex").slice(0, 24);
}

function mk(tool: string, rule: string, severity: string, file: string, line: number, message: string, anchor?: string): Finding {
  file = rel(file);
  return { tool, rule, severity: severity.toUpperCase(), file, line, message, id: fp(tool, rule, file, anchor ?? lineText(file, line)) };
}

function load(path: string): any {
  if (!existsSync(path)) return null;
  if (path.endsWith(".txt")) return readFileSync(path, "utf8");
  const t = readFileSync(path, "utf8").trim();
  if (!t) return null;
  try { return JSON.parse(t); } catch {
    // govulncheck -format json escreve uma sequência de objetos
    return t.split(/\n(?=\{)/).map((x) => JSON.parse(x));
  }
}

// Todo arquivo entra no portão, inclusive as ferramentas de laboratório (bench e microbench).
function parse(tool: string, path: string): Finding[] {
  return parseAll(tool, path);
}

function parseAll(tool: string, path: string): Finding[] {
  const d = load(path);
  if (d == null) return [];
  const out: Finding[] = [];
  switch (tool) {
    case "gosec":
      for (const i of d.Issues ?? []) {
        out.push(mk("gosec", i.rule_id, i.severity, i.file, Number(String(i.line).split("-")[0]), i.details));
      }
      // pacote que o gosec não carregou não foi analisado: não é "zero achados"
      for (const [pkg, errs] of Object.entries(d["Golang errors"] ?? {})) {
        for (const e of (errs as any[]) ?? []) {
          out.push(mk("gosec", "not-analyzed", "HIGH", e.file ?? pkg, Number(e.line ?? 0), `pacote não analisado: ${e.error ?? ""}`, `${pkg} ${e.error ?? ""}`));
        }
        if (!((errs as any[])?.length)) out.push(mk("gosec", "not-analyzed", "HIGH", pkg, 0, "pacote não analisado", pkg));
      }
      break;
    case "gitleaks":
      for (const i of Array.isArray(d) ? d : []) {
        const secret = createHash("sha256").update(i.Secret ?? i.Match ?? "").digest("hex");
        out.push(mk("gitleaks", i.RuleID, "HIGH", i.File, i.StartLine, i.Description, secret));
      }
      break;
    case "osv":
      for (const r of d.results ?? []) for (const p of r.packages ?? []) for (const v of p.vulnerabilities ?? []) {
        const sev = osvSeverity(v, p);
        const name = `${p.package.ecosystem}:${p.package.name}@${p.package.version}`;
        out.push(mk("osv", v.id, sev, r.source?.path ?? "", 0, `${name} ${v.summary ?? ""}`.trim(), name));
      }
      break;
    case "govulncheck": {
      // Só conta vulnerabilidade com chamada alcançável (finding com trace até função), como o próprio govulncheck.
      const objs = Array.isArray(d) ? d : [d];
      const seen = new Set<string>();
      for (const o of objs) {
        const f = o.finding;
        if (!f || !f.trace?.length || !f.trace[0].function) continue;
        const key = f.osv + (f.trace[0].module ?? "");
        if (seen.has(key)) continue;
        seen.add(key);
        // O arquivo é govulncheck-go_sensor.json: o módulo sai do nome, nunca do caminho temporário da fila.
        const mod = (path.match(/govulncheck-(.+)\.json$/)?.[1] ?? "go").replace(/_/g, "/");
        out.push(mk("govulncheck", f.osv, "HIGH", mod, 0, `${f.trace[0].module}@${f.trace[0].version ?? ""} alcançável`, f.osv + (f.trace[0].module ?? "")));
      }
      break;
    }
    case "staticcheck":
      for (const o of Array.isArray(d) ? d : [d]) {
        if (!o?.code) continue;
        // compile (ou severidade error) = pacote não checado: bloqueia; SA = provável bug; ST/S/QF = estilo
        const sev = o.code === "compile" || o.severity === "error" ? "HIGH" : /^SA/.test(o.code) ? "MEDIUM" : "LOW";
        out.push(mk("staticcheck", o.code, sev, o.location.file, o.location.line, o.message));
      }
      break;
    case "semgrep":
      for (const r of d.results ?? []) {
        const s = ({ ERROR: "HIGH", WARNING: "MEDIUM", INFO: "LOW" } as any)[r.extra?.severity] ?? "MEDIUM";
        out.push(mk("semgrep", r.check_id.split(".").pop(), s, r.path, r.start?.line ?? 0, r.extra?.message ?? ""));
      }
      // erro de análise (arquivo que o semgrep não leu, regra que não carregou): o arquivo não foi analisado
      for (const e of d.errors ?? []) {
        const where = e.path ?? e.spans?.[0]?.file ?? "";
        out.push(mk("semgrep", "not-analyzed", "HIGH", where, 0, `não analisado: ${String(e.message ?? e.type ?? "").slice(0, 200)}`, `${where} ${e.type ?? ""}`));
      }
      break;
    case "errcheck":
      for (const l of String(d).split("\n")) {
        const m = l.match(/^(.+?\.go):(\d+):\d+:\s*(.*)$/);
        if (!m) continue;
        out.push(mk("errcheck", "unchecked-error", "MEDIUM", m[1], Number(m[2]), `erro ignorado: ${m[3].trim()}`));
      }
      break;
    default:
      throw new Error(`ferramenta desconhecida: ${tool}`);
  }
  return out;
}

function osvSeverity(v: any, p: any): string {
  const g = p.groups?.find((x: any) => x.ids?.includes(v.id));
  const score = Number(g?.max_severity ?? NaN);
  if (!Number.isNaN(score)) return score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : "LOW";
  const db = String(v.database_specific?.severity ?? "").toUpperCase();
  return SEV.includes(db) ? db : db === "MODERATE" ? "MEDIUM" : "HIGH"; // sem nota: trata como alta
}

function readBaseline(): Entry[] {
  if (!existsSync(baselinePath)) return [];
  return JSON.parse(readFileSync(baselinePath, "utf8")).entries ?? [];
}

const today = new Date().toISOString().slice(0, 10);

// Relatório que não existe não é "zero achados": o scanner quebrou ou nem rodou. Vazio só vale para quem escreve
// nada quando não acha nada (staticcheck -f json, errcheck).
const emptyMeansClean = new Set(["staticcheck", "errcheck"]);

function gate(tool: string, files: string[]) {
  if (files.length === 0) {
    console.error(`${tool}: nenhum relatório para conferir`);
    process.exit(1);
  }
  for (const f of files) {
    if (!existsSync(f)) {
      console.error(`${tool}: relatório ausente (${f}): o scanner não rodou até o fim`);
      process.exit(1);
    }
    if (!emptyMeansClean.has(tool) && !readFileSync(f, "utf8").trim()) {
      console.error(`${tool}: relatório vazio (${f}): o scanner não rodou até o fim`);
      process.exit(1);
    }
  }
  const all = files.flatMap((f) => parse(tool, f));
  const uniq = [...new Map(all.map((f) => [f.id, f])).values()];
  const base = new Map(readBaseline().filter((e) => e.tool === tool).map((e) => [e.id, e]));
  const blocking: string[] = [], accepted: string[] = [], expired: string[] = [], info: string[] = [];
  for (const f of uniq) {
    const where = `${f.file}${f.line ? ":" + f.line : ""}`;
    const line = `${f.severity.padEnd(8)} ${f.rule.padEnd(14)} ${where}  ${f.message.slice(0, 110)}`;
    const e = base.get(f.id);
    const sev = SEV.indexOf(f.severity);
    if (e && (MODE === "baseline" || e.kind === "false-positive")) {
      if (e.expires < today) expired.push(`${line}\n           linha de base venceu em ${e.expires}: ${e.reason}`);
      else accepted.push(line);
    } else if (MODE === "report" || sev < MIN) info.push(line);
    else blocking.push(`${line}\n           id ${f.id}`);
  }
  const live = new Set(uniq.map((f) => f.id));
  const stale = [...base.values()].filter((e) => !live.has(e.id));
  const dir = process.env.LANE_DIR;
  if (dir) writeFileSync(join(dir, `findings-${tool}.json`), JSON.stringify({ tool, mode: MODE, findings: uniq, blocking: blocking.length + expired.length, accepted: accepted.length, stale: stale.map((e) => e.id) }, null, 2));
  console.log(`${tool}: ${uniq.length} achados · ${blocking.length} novos bloqueantes · ${expired.length} vencidos · ${accepted.length} na linha de base · ${info.length} só informativos (modo ${MODE}, mínimo ${SEV[MIN]})`);
  for (const l of blocking) console.log(`  ✘ ${l}`);
  for (const l of expired) console.log(`  ⏰ ${l}`);
  if (process.env.CI_VERBOSE) for (const l of [...accepted, ...info]) console.log(`  · ${l}`);
  if (stale.length) console.log(`  ↺ ${stale.length} entradas da linha de base não aparecem mais; remova: ${stale.map((e) => e.id).join(" ")}`);
  if (blocking.length + expired.length > 0 && MODE !== "report") process.exit(1);
}

function baselineUpdate(args: string[]) {
  const reason = valueOf(args, "--reason");
  if (!reason) throw new Error('precisa de --reason "por que estes achados são aceitos agora"');
  const days = Number(valueOf(args, "--days") ?? env.BASELINE_DAYS ?? 30);
  const dir = valueOf(args, "--dir") ?? join(root, ".ci");
  const owner = valueOf(args, "--owner") ?? (Bun.spawnSync(["git", "config", "user.name"]).stdout.toString().trim() || "mantenedor");
  const expires = new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);
  const current = readBaseline();
  const have = new Set(current.map((e) => e.id));
  let added = 0;
  for (const lane of existsSync(dir) ? readdirSync(dir) : []) {
    for (const f of existsSync(join(dir, lane)) && !lane.includes(".") ? readdirSync(join(dir, lane)) : []) {
      const m = f.match(/^findings-(\w+)\.json$/);
      if (!m) continue;
      const d = JSON.parse(readFileSync(join(dir, lane, f), "utf8"));
      for (const x of d.findings as Finding[]) {
        if (have.has(x.id) || SEV.indexOf(x.severity) < MIN) continue;
        current.push({ id: x.id, tool: x.tool, rule: x.rule, file: x.file, reason, owner, added: today, expires });
        have.add(x.id); added++;
      }
    }
  }
  current.sort((a, b) => (a.tool + a.file + a.rule).localeCompare(b.tool + b.file + b.rule));
  writeFileSync(baselinePath, JSON.stringify({ version: 1, policy: "S-0020 §3: entrada vencida volta a bloquear", entries: current }, null, 2) + "\n");
  console.log(`linha de base: +${added} entradas (vencem em ${expires}); total ${current.length}`);
}

function valueOf(args: string[], k: string): string | undefined {
  const i = args.indexOf(k);
  return i >= 0 ? args[i + 1] : undefined;
}

const [cmd, ...rest] = process.argv.slice(2);
if (cmd === "gate") {
  const tool = valueOf(rest, "--tool")!;
  const files = rest.filter((x, i) => x !== "--tool" && rest[i - 1] !== "--tool");
  gate(tool, files);
} else if (cmd === "baseline" && rest[0] === "update") {
  baselineUpdate(rest.slice(1));
} else {
  console.error("uso: findings.ts gate --tool T arquivos... | baseline update --reason R [--days N] [--dir D]");
  process.exit(2);
}
