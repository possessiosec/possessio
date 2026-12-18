#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Documento VEX (OpenVEX 0.2.0) do binário do gate, publicado ao lado do SBOM (BK-SC01):
//
//   govulncheck -format openvex ./cmd/possessio-gate | bun tools/release/vex.ts > dist/possessio-gate.openvex.json
//
// O govulncheck já decide, pela análise de chamadas, se cada vulnerabilidade conhecida das dependências alcança o
// código (affected) ou não (not_affected, vulnerable_code_not_present / vulnerable_code_not_in_execute_path). Este
// script só confere a forma, põe autor e @id estáveis da release e recusa status fora do OpenVEX. Sem
// vulnerabilidade conhecida, o documento sai sem statements, e isso também é uma declaração: nada conhecido em
// 'timestamp'. Quem consome cruza com o SBOM CycloneDX pelo purl do pacote Go.
const STATUS = new Set(["not_affected", "affected", "fixed", "under_investigation"]);
const JUSTIFICATION = new Set([
  "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist",
]);

export function finish(input: string, env: Record<string, string | undefined>): string {
  const doc = JSON.parse(input);
  if (doc["@context"] !== "https://openvex.dev/ns/v0.2.0") throw new Error("não é OpenVEX 0.2.0");
  const statements: any[] = doc.statements ?? [];
  for (const s of statements) {
    if (!STATUS.has(s.status)) throw new Error(`status fora do OpenVEX: ${s.status}`);
    if (s.status === "not_affected" && !JUSTIFICATION.has(s.justification) && !s.impact_statement)
      throw new Error(`not_affected sem justificativa: ${s.vulnerability?.name ?? "?"}`);
    if (!Array.isArray(s.products) || s.products.length === 0) throw new Error("statement sem produto");
  }
  const server = env.GITHUB_SERVER_URL, repo = env.GITHUB_REPOSITORY, tag = env.GITHUB_REF_NAME;
  doc.author = "Possessio release workflow";
  if (server && repo && tag) doc["@id"] = `${server}/${repo}/releases/download/${tag}/possessio-gate.openvex.json`;
  doc.statements = statements;
  return JSON.stringify(doc, null, 2) + "\n";
}

if (import.meta.main) {
  process.stdout.write(finish(await Bun.stdin.text(), process.env));
}
