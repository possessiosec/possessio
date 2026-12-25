// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Latency of the output guard at the edge: one request at a time over kept-alive connections, alternating the cases so
// that noise of the machine falls on all of them. The first case is the reference.
const edge = process.argv[2], n = Number(process.argv[3] ?? 1500);
const cases: [string, string, string][] = [
  ["no guard, 16 KiB", "other.example.com", "/conta/"],
  ["guard, route not covered", "shop.example.com", "/grande"],
  ["guard, covered route in observation", "shop.example.com", "/conta/"],
];
const ms: number[][] = cases.map(() => []);
for (let i = -100; i < n; i++)
  for (let j = 0; j < cases.length; j++) {
    const [, host, path] = cases[(j + i + 300) % 3];
    const t = performance.now();
    const r = await fetch(edge + path, { headers: { host } });
    const size = (await r.arrayBuffer()).byteLength;
    if (r.status !== 200 || size !== 16384) throw new Error(`${host}${path}: ${r.status}, ${size} bytes`);
    if (i >= 0) ms[(j + i + 300) % 3].push(performance.now() - t);
  }
const q = (a: number[], p: number) => a.toSorted((x, y) => x - y)[Math.floor(a.length * p)];
for (const [j, [name]] of cases.entries())
  console.log(`${name.padEnd(38)} p50 ${q(ms[j], 0.5).toFixed(3)} ms (${(q(ms[j], 0.5) - q(ms[0], 0.5)).toFixed(3)})  p95 ${q(ms[j], 0.95).toFixed(3)} ms (${(q(ms[j], 0.95) - q(ms[0], 0.95)).toFixed(3)})  n=${n}`);
