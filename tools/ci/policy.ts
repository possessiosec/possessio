#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Regras do projeto que nenhuma ferramenta pronta conhece (S-0020 §2, lane policy).
//
//   bun policy.ts --base REF [--range A..B] [--out DIR]   lane: árvore + commits da faixa
//   bun policy.ts --staged                                  hook pre-commit (rápido)
//   bun policy.ts --commit-msg ARQ                          hook commit-msg
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const ciDir = import.meta.dir;
const root = Bun.spawnSync(["git", "rev-parse", "--show-toplevel"], { stdout: "pipe" }).stdout.toString().trim() || process.cwd();
const env = Object.fromEntries(
  readFileSync(join(ciDir, "policy.env"), "utf8").split("\n").map((l) => l.match(/^([A-Z_]+)=(.*)$/)).filter(Boolean)
    .map((m) => [m![1], m![2].replace(/\s+#.*$/, "").trim().replace(/^['"]|['"]$/g, "")]),
) as Record<string, string>;

function git(args: string[], allowFail = false): string {
  const p = Bun.spawnSync(["git", ...args], { cwd: root, stdout: "pipe", stderr: "pipe" });
  if (p.exitCode !== 0 && !allowFail) throw new Error(`git ${args.join(" ")}: ${p.stderr.toString()}`);
  return p.stdout.toString();
}

type Level = "block" | "warn";
const results: { check: string; level: Level; msg: string }[] = [];
const block = (check: string, msg: string) => results.push({ check, level: "block", msg });
const warn = (check: string, msg: string) => results.push({ check, level: "warn", msg });

// ------------------------------------------------------------------ privacidade (AGENTS.md, CONTRIBUTING §4)

// Padrões genéricos que nunca entram: caminhos locais, URNs que não sejam de exemplo ou IETF.
const GENERIC: [RegExp, string][] = [
  [/\/Volumes\/[A-Za-z]/, "caminho local de disco (/Volumes/...)"],
  [/\/Users\/[a-z][a-z0-9._-]+\//, "caminho local de usuário (/Users/...)"],
  [/[A-Z]:\\Users\\/, "caminho local de usuário (C:\\Users\\...)"],
  [/\burn:(?!example:|ietf:|uuid:|oid:|x-|possessio:)[a-z0-9-]{3,}:/i, "URN que não é de exemplo (use urn:example:)"],
];
// Termos privados (nomes de clientes, fornecedores contratados, hosts): ficam FORA do repositório,
// um regex por linha, em .git/info/possessio-private-terms ou no arquivo de POSSESSIO_PRIVATE_TERMS.
function privateTerms(): RegExp[] {
  const common = git(["rev-parse", "--git-common-dir"]).trim();
  const paths = [process.env.POSSESSIO_PRIVATE_TERMS, join(root, common, "info", "possessio-private-terms"), join(common, "info", "possessio-private-terms")];
  for (const p of paths) if (p && existsSync(p)) {
    return readFileSync(p, "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((l) => new RegExp(l, "i"));
  }
  return [];
}
const SKIP_PRIVACY = [/^tools\/ci\/policy\.ts$/, /\.(png|jpg|ico|jar|bundle|lockb)$/, /^gradle\/wrapper\//];

function checkPrivacyLines(lines: { file: string; text: string }[], terms: RegExp[]) {
  for (const { file, text } of lines) {
    if (SKIP_PRIVACY.some((r) => r.test(file))) continue;
    for (const [re, why] of GENERIC) if (re.test(text)) block("privacidade", `${file}: ${why}: ${text.trim().slice(0, 100)}`);
    for (const re of terms) if (re.test(text) || re.test(file)) block("privacidade", `${file}: termo privado (${re.source})`);
  }
}

function addedLines(diffArgs: string[]): { file: string; text: string }[] {
  const out: { file: string; text: string }[] = [];
  let file = "";
  for (const l of git(["diff", "--no-color", "-U0", ...diffArgs], true).split("\n")) {
    if (l.startsWith("+++ ")) file = l.slice(6);
    else if (l.startsWith("+") && !l.startsWith("+++")) out.push({ file, text: l.slice(1) });
  }
  return out;
}

function privacyTree(terms: RegExp[]) {
  if (terms.length === 0) {
    warn("privacidade", "sem lista de termos privados (.git/info/possessio-private-terms); só os padrões genéricos rodaram");
    return;
  }
  // git grep na árvore inteira: o termo do cliente não pode estar em lugar nenhum, novo ou antigo.
  for (const re of terms) {
    const hits = git(["grep", "-nIiE", re.source, "--", ".", ":!tools/ci/policy.ts"], true).trim();
    if (hits) for (const h of hits.split("\n").slice(0, 20)) block("privacidade", `termo privado na árvore: ${h.slice(0, 140)}`);
  }
}

// ------------------------------------------------------------------ cabeçalho de licença

const SOURCE = /\.(go|java|kt|kts|swift|ts|mjs|js|rs|lean|sh|ya?ml|dart|toml)$/;
const HEADER_EXEMPT = [/^gradle\/wrapper\//, /^gradlew(\.bat)?$/, /lake-manifest\.json$/, /^\.github\/ISSUE_TEMPLATE\//, /\.d\.ts$/, /^web\/dist\//];
// S-0049: SDKs de cliente e o build Gradle da raiz em Apache-2.0; o resto em AGPL-3.0-only.
const CLIENT_APACHE = [/^swift\//, /^Package\.swift$/, /^kotlin\//, /^web\//, /^bindings\//, /^build\.gradle\.kts$/,
  /^settings\.gradle\.kts$/, /^gradle\.properties$/, /^gradle\//, /^gradlew(\.bat)?$/];
function checkHeaders(files: string[], read: (f: string) => string | null) {
  for (const f of files) {
    if (!SOURCE.test(f) || HEADER_EXEMPT.some((r) => r.test(f))) continue;
    const t = read(f);
    if (t == null) continue;
    const want = CLIENT_APACHE.some((r) => r.test(f)) ? "Apache-2.0" : "AGPL-3.0-only";
    const head = t.split("\n").slice(0, 8).join("\n");
    if (!head.includes(`SPDX-License-Identifier: ${want}`))
      block("licença", `${f}: falta o cabeçalho SPDX-License-Identifier: ${want} nas primeiras linhas (LICENSING.md, S-0049)`);
  }
}

// ------------------------------------------------------------------ commits

const CONVENTIONAL = /^(feat|fix|test|docs|chore|refactor|perf|build|ci|spec|style|revert|security)(\([a-z0-9/_.,-]+\))?!?: \S/;
const MERGE = /^(merge: \S|Merge (branch|remote-tracking branch|commit) )/;
function checkMessage(msg: string, where: string) {
  const subject = msg.split("\n")[0];
  if (/^(fixup|squash|amend)! /.test(subject)) { block("commit", `${where}: commit fixup!/squash! precisa ser absorvido antes do merge`); return; }
  if (!CONVENTIONAL.test(subject) && !MERGE.test(subject))
    block("commit", `${where}: assunto fora de Conventional Commits: "${subject.slice(0, 80)}"`);
  if (subject.length > 100) warn("commit", `${where}: assunto com ${subject.length} caracteres (até 72 é o ideal)`);
  const signoffs = [...msg.matchAll(/^Signed-off-by: (.+)$/gm)].map((m) => m[1].trim());
  if (signoffs.length === 0 && !MERGE.test(subject)) {
    (env.DCO_MODE === "block" ? block : warn)("dco", `${where}: sem Signed-off-by (git commit -s)`);
  }
  const id = identity();
  for (const so of signoffs) {
    const m = so.match(/^(.+?) <([^<>]+)>$/);
    if (!id || !m || m[2].trim().toLowerCase() !== id.email)
      block("dco", `${where}: Signed-off-by de outra identidade (só a do projeto, .git/info/possessio-identity)`);
  }
}
// Identidade única aceita em autor e Signed-off-by ("Nome <e-mail>"): fica FORA do repositório, como os termos
// privados, em .git/info/possessio-identity, ou na variável POSSESSIO_IDENTITY (no Actions, variável do repositório).
// Sem identidade configurada, todo commit verificado reprova: ausência não é aceite.
let identityCache: { name: string; email: string } | null | undefined;
function identity(): { name: string; email: string } | null {
  if (identityCache !== undefined) return identityCache;
  let raw = process.env.POSSESSIO_IDENTITY?.trim() ?? "";
  if (!raw) {
    const common = git(["rev-parse", "--git-common-dir"], true).trim();
    for (const p of [join(root, common, "info", "possessio-identity"), join(common, "info", "possessio-identity")])
      if (common && existsSync(p)) { raw = readFileSync(p, "utf8").split("\n").map((l) => l.trim()).find((l) => l && !l.startsWith("#")) ?? ""; break; }
  }
  const m = raw.match(/^([^<>\n]+?) <([^<>\s]+@[^<>\s]+)>$/);
  identityCache = m ? { name: m[1], email: m[2].toLowerCase() } : null;
  return identityCache;
}
function checkAuthor(email: string, where: string) {
  const id = identity();
  if (!id) { block("autor", `${where}: identidade não configurada (.git/info/possessio-identity ou POSSESSIO_IDENTITY)`); return; }
  if (email.trim().toLowerCase() !== id.email) block("autor", `${where}: autor ${email} não é a identidade do projeto`);
}
function checkRange(range: string) {
  const log = git(["log", "--format=%H%x00%ae%x00%B%x1e", range], true);
  for (const rec of log.split("\x1e").map((r) => r.trim()).filter(Boolean)) {
    const [sha, email, body] = rec.split("\x00");
    const where = sha.slice(0, 8);
    checkAuthor(email, where);
    checkMessage(body, where);
  }
  // TDD (AGENTS.md): feat/fix que muda código sem nenhum teste na faixa é aviso.
  const files = git(["diff", "--name-only", symmetric(range)], true).split("\n").filter(Boolean);
  const code = files.filter((f) => /\.(go|java|kt|swift|rs|ts|dart)$/.test(f) && !/(_test\.go|Test\.(java|kt)|Tests?\.swift|\.test\.ts|_test\.dart|\/tests?\/)/.test(f) && !f.startsWith("tools/"));
  const tests = files.filter((f) => /(_test\.go|Test\.(java|kt)|Tests?\.swift|\.test\.ts|_test\.dart|\/tests?\/|spec\/contract\/|spec\/vectors\/)/.test(f));
  if (code.length && !tests.length) warn("tdd", `faixa muda ${code.length} arquivo(s) de código sem nenhum teste (AGENTS.md: teste primeiro)`);
  // Três implementações juntas (CONTRIBUTING §3): mexeu no formato de um SDK, os outros dois deveriam vir junto.
  const sdk = { swift: /^swift\/Sources\//, kotlin: /^kotlin\/core\//, java: /^java\/server\// };
  const touched = Object.entries(sdk).filter(([, re]) => files.some((f) => re.test(f))).map(([k]) => k);
  if (touched.length === 1 || touched.length === 2)
    warn("três-implementações", `mudou ${touched.join(" e ")} sem ${Object.keys(sdk).filter((k) => !touched.includes(k)).join(" e ")}: se é regra de formato, as três mudam juntas`);
  // Tradução (CONTRIBUTING §7): página em inglês mudou sem a pt-BR.
  for (const f of files.filter((f) => /\.md$/.test(f) && !/\.(pt-BR|es|zh-Hans)\.md$/.test(f) && !/^docs\/(pt-BR|es|zh-Hans)\//.test(f) && f !== "CHANGELOG.md" && !f.startsWith("_reversa"))) {
    const pt = f.startsWith("docs/") ? f.replace(/^docs\//, "docs/pt-BR/") : f.replace(/\.md$/, ".pt-BR.md");
    if (existsSync(join(root, pt)) && !files.includes(pt)) warn("tradução", `${f} mudou e ${pt} não`);
  }
}

// ------------------------------------------------------------------ Go (S-0015 §7)

const STRICT_JSON_DIRS = [/^go\/server\//, /^go\/gate\//, /^go\/jsonstrict\//, /^go\/deceive\//, /^go\/passkey\//, /^go\/ssf\//, /^go\/cmd\/possessio-gate\//, /^go\/cmd\/contract-adapter\//];
function checkGo(files: string[], read: (f: string) => string | null) {
  for (const f of files.filter((f) => f.endsWith(".go"))) {
    const t = read(f);
    if (t == null) continue;
    const test = f.endsWith("_test.go");
    if (!test && /"encoding\/json"/.test(t)) {
      if (STRICT_JSON_DIRS.some((r) => r.test(f))) block("go-json", `${f}: encoding/json é proibido para entrada de segurança (use go/jsonstrict)`);
      else if (/^go\/sensor\/internal\//.test(f)) warn("go-json", `${f}: encoding/json no sensor (Fable R15; trocar pelo parser estrito)`);
    }
    if (!test && /"math\/rand(\/v2)?"/.test(t) && !/^go\/cmd\/possessio-(bench|microbench)\//.test(f))
      block("go-rand", `${f}: math/rand fora de benchmark; use crypto/rand`);
    if (/InsecureSkipVerify:\s*true/.test(t) && !/VerifyPeerCertificate|VerifyConnection/.test(t))
      block("go-tls", `${f}: InsecureSkipVerify sem VerifyPeerCertificate/VerifyConnection no mesmo arquivo`);
    for (const m of t.matchAll(/(#nosec|\/\/\s*nolint)([^\n]*)/g))
      if (!/--\s*\S|\/\/.*\S{8,}/.test(m[2]) && !/ G\d{3} .{8,}/.test(m[2]))
        block("go-supressão", `${f}: ${m[1]} sem justificativa (escreva "-- motivo")`);
  }
  // Lista fechada de dependências diretas.
  const allow = new Set(readFileSync(join(ciDir, "go-deps-allow.txt"), "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")));
  for (const mod of files.filter((f) => /^go\/(.+\/)?go\.mod$/.test(f))) {
    const t = read(mod) ?? "";
    const block_ = t.match(/require\s*\(([\s\S]*?)\)/g) ?? [];
    const single = [...t.matchAll(/^require\s+(\S+)\s+\S+\s*$/gm)].map((m) => m[1]);
    const direct = block_.flatMap((b) => b.split("\n").filter((l) => /^\s+\S+\s+v\S+\s*$/.test(l)).map((l) => l.trim().split(/\s+/)[0]));
    for (const d of [...direct, ...single]) if (!allow.has(d)) block("go-deps", `${mod}: dependência direta ${d} fora de tools/ci/go-deps-allow.txt (S-0015 §7)`);
  }
}

// ------------------------------------------------------------------ workflows do forge

function checkWorkflows(files: string[], read: (f: string) => string | null) {
  for (const f of files.filter((f) => /^\.github\/workflows\/.+\.ya?ml$/.test(f))) {
    const t = read(f) ?? "";
    if (!/^permissions:/m.test(t)) block("actions", `${f}: falta "permissions:" no topo (padrão do token é amplo demais)`);
    if (/pull_request_target/.test(t)) block("actions", `${f}: pull_request_target roda código de fork com segredos`);
    if (/\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit)\.[a-z_.]*(title|body|message|name|label)/.test(t))
      block("actions", `${f}: texto do evento interpolado em script (injeção de comando); passe por env:`);
    for (const m of t.matchAll(/uses:\s*([\w.-]+\/[\w./-]+)@([\w.-]+)/g))
      if (!/^[0-9a-f]{40}$/.test(m[2])) (env.ACTIONS_PIN_MODE === "block" ? block : warn)("actions", `${f}: ${m[1]}@${m[2]} por tag; fixe por SHA (tools/ci/ci.sh pin-actions)`);
  }
}

// ------------------------------------------------------------------ execução

function report(out?: string) {
  const blocks = results.filter((r) => r.level === "block"), warns = results.filter((r) => r.level === "warn");
  for (const r of blocks) console.log(`  ✘ [${r.check}] ${r.msg}`);
  for (const r of warns) console.log(`  ⚠ [${r.check}] ${r.msg}`);
  console.log(`policy: ${blocks.length} bloqueios, ${warns.length} avisos`);
  if (out) writeFileSync(join(out, "policy.json"), JSON.stringify(results, null, 2));
  process.exit(blocks.length ? 1 : 0);
}

const args = process.argv.slice(2);
// Faixa "a..b" vira "a...b" (diff desde o merge-base). Só aceita exatamente um ".." entre duas pontas não vazias:
// faixa com "...", com mais de um ".." ou com ponta vazia é recusada, em vez de trocada pela metade.
function symmetric(range: string): string {
  const parts = range.split("..");
  if (parts.length !== 2 || parts.some((x) => x === "" || x.startsWith(".") || x.endsWith(".")))
    throw new Error(`faixa inválida: ${JSON.stringify(range)} (esperado <base>..<ponta>)`);
  return `${parts[0]}...${parts[1]}`;
}
const opt = (k: string) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
const readTree = (f: string) => { try { return readFileSync(join(root, f), "utf8"); } catch { return null; } };

if (args.includes("--commit-msg")) {
  const path = opt("--commit-msg")!;
  let msg = readFileSync(path, "utf8").split("\n").filter((l) => !l.startsWith("#")).join("\n").trim();
  if (env.DCO_AUTO_SIGNOFF === "1" && !/^Signed-off-by: /m.test(msg) && !MERGE.test(msg)) {
    const who = git(["var", "GIT_COMMITTER_IDENT"]).replace(/>.*$/s, ">");
    git(["interpret-trailers", "--in-place", "--if-exists", "doNothing", "--trailer", `Signed-off-by: ${who}`, path]);
    msg += `\n\nSigned-off-by: ${who}`;
  }
  checkMessage(msg, "mensagem");
  checkAuthor(git(["var", "GIT_AUTHOR_IDENT"]).replace(/^.*<(.*)>.*$/s, "$1").trim(), "autor");
  report();
} else if (args.includes("--staged")) {
  const files = git(["diff", "--cached", "--name-only", "--diff-filter=ACMR"]).split("\n").filter(Boolean);
  const readStaged = (f: string) => { const p = Bun.spawnSync(["git", "show", `:${f}`], { cwd: root, stdout: "pipe" }); return p.exitCode === 0 ? p.stdout.toString() : null; };
  checkPrivacyLines(addedLines(["--cached"]), privateTerms());
  checkHeaders(git(["diff", "--cached", "--name-only", "--diff-filter=A"]).split("\n").filter(Boolean), readStaged);
  checkGo(files, readStaged);
  checkWorkflows(files, readStaged);
  const branch = git(["symbolic-ref", "--short", "-q", "HEAD"], true).trim();
  if (branch === (env.PROTECTED_BRANCH ?? "main") && !process.env.POSSESSIO_CI_BYPASS)
    block("fluxo", `commit direto na ${branch}: crie uma branch (git switch -c tipo/assunto) e passe pela fila`);
  report();
} else {
  const base = opt("--base") ?? env.PROTECTED_BRANCH ?? "main";
  const range = opt("--range") || `${git(["merge-base", base, "HEAD"], true).trim() || base}..HEAD`;
  const all = git(["ls-files"]).split("\n").filter(Boolean);
  const terms = privateTerms();
  privacyTree(terms);
  checkPrivacyLines(addedLines([symmetric(range)]), []);
  checkHeaders(all, readTree);
  checkGo(all, readTree);
  checkWorkflows(all, readTree);
  checkRange(range);
  report(opt("--out"));
}
