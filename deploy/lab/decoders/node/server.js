// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Diz por quais leituras deste runtime o token do laboratório aparece no pedido recebido.
const express = require("express"), cookies = require("cookie-parser"), multer = require("multer");
const needle = process.env.NEEDLE, app = express();
app.set("query parser", "extended");
const raws = new WeakMap(), verify = (req, _res, buf) => raws.set(req, buf);
app.use(cookies());
app.use(express.json({ verify, strict: false, limit: "1mb" }), express.urlencoded({ verify, extended: true, limit: "1mb" }), multer().any(), express.text({ type: "*/*", limit: "1mb" }));
const leaves = (v, how, out) => {
  if (Array.isArray(v)) v.forEach((x) => leaves(x, how, out));
  else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) { out.push([how, k]); leaves(x, how, out); }
  else if (typeof v === "string") out.push([how, v]);
};
const tries = { url: (s) => decodeURIComponent(s), form: (s) => decodeURIComponent(s.replaceAll("+", " ")), b64: (s) => Buffer.from(s, "base64").toString("utf8") };
const answer = (req, res) => {
  let vals = [], hit = new Set();
  leaves(req.query, "query", vals); leaves(req.body, "body", vals); leaves(req.cookies, "cookie", vals);
  for (const [k, v] of Object.entries(req.headers)) if (k !== "cookie") leaves(v, "header", vals);
  let path = req.path; try { path = decodeURIComponent(path); } catch {}
  leaves(path.split("/"), "path", vals);
  if (raws.has(req)) vals.push(["raw", raws.get(req).toString("utf8")]);
  for (const f of req.files ?? []) { vals.push(["file", f.buffer.toString("utf8")], ["file", f.originalname]); }
  const join = new Map(); // cookies em pedaços, juntados pelo índice; Map: o nome do cookie nunca vira propriedade
  for (const [k, v] of Object.entries(req.cookies)) {
    const m = /^(.*)\.(\d+)$/.exec(k);
    if (m && typeof v === "string") { const p = join.get(m[1]) ?? []; p[Number(m[2]) % 100] = v; join.set(m[1], p); }
  }
  for (const p of join.values()) vals.push(["cookie-join", p.join("")]);
  for (let depth = 0; depth < 3; depth++) {
    const next = [];
    for (const [how, v] of vals) {
      if (v.includes(needle)) { hit.add(how); continue; }
      if (v.length < 24) continue;
      for (const [n, f] of Object.entries(tries)) { try { const d = f(v); if (d !== v) next.push([`${how}>${n}`, d]); } catch {} }
      try { leaves(JSON.parse(v), `${how}>json`, next); } catch {}
    }
    vals = next;
  }
  res.json([...hit]);
};
app.use(answer);
app.use((err, _req, res, _next) => res.status(err.status ?? 400).json([]));
app.listen(8080);
