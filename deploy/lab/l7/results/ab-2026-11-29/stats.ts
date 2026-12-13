// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Mediana e dispersão (mín–máx) das rodadas A/B: bun stats.ts DIR side1 side2 ...
import { readFileSync, existsSync } from "fs";
const [dir, ...sides] = process.argv.slice(2);
type Row = Record<string, number[]>;
const data: Record<string, Record<string, Row>> = {};
for (const side of sides) {
  for (let i = 1; i <= 9; i++) {
    const f = `${dir}/${side}-${i}.jsonl`;
    if (!existsSync(f)) continue;
    for (const line of readFileSync(f, "utf8").split("\n")) {
      if (!line.trim()) continue;
      let m: any;
      try { m = JSON.parse(line); } catch { continue; }
      const [mode, attack, kind] = String(m.name ?? "").split("/");
      if (!kind) continue;
      const key = `${attack}|${mode}`;
      data[key] ??= {};
      const row = (data[key][side] ??= {});
      const push = (k: string, v: number) => ((row[k] ??= []).push(v));
      if (kind === "legit") {
        const ok = m.ok_per_second * m.seconds;
        push("ok/s", m.ok_per_second);
        push("p50", m.ok_latency_ms.p50);
        push("p99", m.ok_latency_ms.p99);
        push("falha%", m.sent ? (100 * (m.sent - ok)) / m.sent : 0);
      } else if (kind === "usage") {
        for (const [c, v] of Object.entries<any>(m.usage)) push("cpu " + c.replace("pb-lab-l7-", ""), Number(v.cpu_pct));
      } else if (kind === "attack" && m.status) {
        push("429", m.status["429"] ?? 0);
        push("503", m.status["503"] ?? 0);
      }
    }
  }
}
const med = (a: number[]) => { const s = [...a].sort((x, y) => x - y); const n = s.length; return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : NaN; };
const f = (a?: number[]) => (a && a.length ? `${+med(a).toFixed(1)} (${+Math.min(...a).toFixed(1)}–${+Math.max(...a).toFixed(1)})` : "-");
const cols = ["ok/s", "p50", "p99", "falha%", "cpu legacy", "cpu envoy", "cpu waf", "429", "503"];
console.log(`| Ataque | Modo | Lado | n | ${cols.join(" | ")} |`);
console.log(`|${"---|".repeat(cols.length + 4)}`);
const order = ["none", "flood-one", "flood-many", "expensive", "slowloris"];
for (const key of Object.keys(data).sort((a, b) => order.indexOf(a.split("|")[0]) - order.indexOf(b.split("|")[0]) || a.localeCompare(b))) {
  const [attack, mode] = key.split("|");
  for (const side of sides) {
    const r = data[key][side];
    if (!r) continue;
    console.log(`| ${attack} | ${mode} | ${side} | ${r["ok/s"]?.length ?? 0} | ${cols.map((c) => f(r[c])).join(" | ")} |`);
  }
}
