#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Proveniência local no formato in-toto / SLSA v1 (S-0011 BK-H20). No laboratório é SLSA Build L1:
// quem constrói é a máquina do mantenedor. No forge, actions/attest-build-provenance assina com a
// identidade do workflow (L2/L3). Uso: bun provenance.ts --dir DIST --out arquivo.json
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const a = process.argv.slice(2);
const opt = (k: string) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : ""; };
const dir = opt("--dir");
const git = (...c: string[]) => Bun.spawnSync(["git", ...c], { stdout: "pipe" }).stdout.toString().trim();
const subject = readdirSync(dir)
  .filter((f) => statSync(join(dir, f)).isFile() && !/\.(bundle|sig|pub)$/.test(f) && !f.startsWith("provenance"))
  .map((f) => ({ name: f, digest: { sha256: createHash("sha256").update(readFileSync(join(dir, f))).digest("hex") } }));
const statement = {
  _type: "https://in-toto.io/Statement/v1",
  subject,
  predicateType: "https://slsa.dev/provenance/v1",
  predicate: {
    buildDefinition: {
      buildType: "https://possessiosec.com/ci/release-local@v1",
      externalParameters: { source: { commit: git("rev-parse", "HEAD"), tree: git("rev-parse", "HEAD^{tree}"), dirty: git("status", "--porcelain", "--untracked-files=no") !== "" } },
      resolvedDependencies: [{ uri: "git+file://possessio", digest: { gitCommit: git("rev-parse", "HEAD") } }],
    },
    runDetails: { builder: { id: "local:maintainer-workstation" }, metadata: { startedOn: new Date().toISOString() } },
  },
};
writeFileSync(opt("--out"), JSON.stringify(statement, null, 2) + "\n");
