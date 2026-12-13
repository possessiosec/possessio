// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Pulos de teste Go na lane go. Um teste que se pula dentro de uma lane verde não passou: cada pulo precisa estar
// aceito por escrito em tools/ci/go-skips.txt ("pacote Teste # motivo"); pulo novo bloqueia, e saída sem nenhum
// evento de teste também (ausência não é sucesso).
//   bun go-skips.ts check go-skips.txt gotest.json notes [testfiles.txt golist-linux.json golist-darwin.json]
// Também bloqueia: pacote que passou sem nenhum teste ter passado (TestMain que sai cedo, retorno antes de t.Run),
// arquivo _test.go que o build deixou de fora (build tag) sem aceite "pacote arquivo_test.go", e subteste pulado
// cujo nome exato não está aceito ("pacote TesteX/*" aceita todos os subtestes de TesteX).
//   bun go-skips.ts fail gotest.json        (mostra a saída dos testes que falharam)
import { appendFileSync, readFileSync, realpathSync } from "node:fs";

type Ev = { Action?: string; Package?: string; Test?: string; Output?: string };
const events = (file: string): Ev[] =>
  readFileSync(file, "utf8").split("\n").filter((l) => l.startsWith("{")).map((l) => { try { return JSON.parse(l) as Ev; } catch { return {}; } });

const [cmd, ...args] = process.argv.slice(2);
if (cmd === "fail") {
  const evs = events(args[0]);
  const failed = new Set(evs.filter((e) => e.Action === "fail").map((e) => `${e.Package} ${e.Test ?? ""}`));
  for (const e of evs) if (e.Output && failed.has(`${e.Package} ${e.Test ?? ""}`)) process.stdout.write(e.Output);
  for (const e of evs) if (e.Output && !e.Test && /FAIL|panic|cannot|undefined/.test(e.Output)) process.stdout.write(e.Output);
  process.exit(0);
}
if (cmd !== "check" || args.length < 3) {
  console.error("uso: go-skips.ts check go-skips.txt gotest.json notes [testfiles.txt golist-linux.json golist-darwin.json] | fail gotest.json");
  process.exit(2);
}
const [baselineFile, jsonFile, notes, testFiles, ...lists] = args;
const accepted = new Set(
  readFileSync(baselineFile, "utf8").split("\n").map((l) => l.replace(/#.*/, "").trim()).filter(Boolean).map((l) => l.split(/\s+/).slice(0, 2).join(" ")),
);
const evs = events(jsonFile);
const passed = evs.filter((e) => e.Action === "pass" && e.Test).length;
if (passed === 0) {
  console.error(`go-skips: nenhum teste passou em ${jsonFile}: não há evidência de execução`);
  process.exit(1);
}
const ok = (key: string) => {
  if (accepted.has(key)) return true;
  const [pkg, name] = key.split(" ");
  const i = name.indexOf("/");
  return i > 0 && accepted.has(`${pkg} ${name.slice(0, i)}/*`);
};
const problems: string[] = [];
const skipped = [...new Set(evs.filter((e) => e.Action === "skip" && e.Test).map((e) => `${e.Package} ${e.Test}`))].sort();
for (const s of skipped) if (!ok(s)) problems.push(`teste pulado sem aceite: ${s}`);
// Pacote que passou sem nenhum teste ter passado: nada foi testado ali.
const pkgPassed = new Map<string, number>();
for (const e of evs) if (e.Package && e.Test && e.Action === "pass") pkgPassed.set(e.Package, (pkgPassed.get(e.Package) ?? 0) + 1);
for (const e of evs) {
  if (e.Package && !e.Test && e.Action === "pass" && !pkgPassed.get(e.Package) && !accepted.has(`${e.Package} *`)) {
    problems.push(`pacote passou sem nenhum teste passar: ${e.Package}`);
  }
}
// Arquivo de teste que não entra no build nem no Linux (forge) nem no macOS (fila local): build tag própria,
// versão futura, outro sistema, nome com "_" na frente, diretório que `go list ./...` nem lista. O teste existe e
// não roda em lugar nenhum; só com aceite "pacote arquivo_test.go" (ou "dir/arquivo_test.go" relativo ao módulo).
// Entrada: lista de todos os *_test.go do módulo (find) e o `go list -e -json` com GOOS=linux e GOOS=darwin.
if (testFiles) {
  const modPath = readFileSync("go.mod", "utf8").match(/^module\s+(\S+)/m)?.[1] ?? "";
  // caminhos físicos dos dois lados: o go devolve o $PWD lógico (com link simbólico), o bun o físico
  const real = (p: string) => { try { return realpathSync(p); } catch { return p; } };
  const cwd = real(process.cwd());
  const compiled = new Set<string>();
  for (const lf of lists) {
    const text = readFileSync(lf, "utf8");
    for (const m of text.matchAll(/"Dir":\s*"([^"]+)"([^}]*)/g)) {
      for (const f of m[2].matchAll(/"([^"]+_test\.go)"/g)) compiled.add(`${real(m[1])}/${f[1]}`);
    }
  }
  for (const rel0 of readFileSync(testFiles, "utf8").split("\n").filter(Boolean)) {
    const rel = rel0.replace(/^\.\//, "");
    if (compiled.has(`${cwd}/${rel}`)) continue;
    const i = rel.lastIndexOf("/");
    const dir = i < 0 ? "" : rel.slice(0, i), file = rel.slice(i + 1);
    const pkg = dir ? `${modPath}/${dir}` : modPath;
    if (!accepted.has(`${pkg} ${file}`) && !accepted.has(rel)) problems.push(`arquivo de teste que não roda nem no Linux nem no macOS: ${pkg} ${file}`);
  }
}
// Alvo de fuzz sem nenhuma semente que passou (sem sementes, ou toda entrada pulada) não testa nada na lane go.
const fuzzTargets = new Set(evs.filter((e) => e.Test && /^Fuzz/.test(e.Test) && !e.Test.includes("/")).map((e) => `${e.Package} ${e.Test}`));
const seeded = new Set(evs.filter((e) => e.Action === "pass" && e.Test && /^Fuzz[^/]*\//.test(e.Test)).map((e) => `${e.Package} ${e.Test!.split("/")[0]}`));
for (const f of fuzzTargets) if (!seeded.has(f) && !accepted.has(f)) problems.push(`alvo de fuzz sem semente que passou: ${f}`);
appendFileSync(notes, `go: ${passed} testes passaram, ${skipped.length} pulados (aceitos em go-skips.txt); `);
if (problems.length > 0) {
  console.error("go-skips: ausência de teste sem aceite em tools/ci/go-skips.txt:");
  for (const p of problems) console.error(`  ${p}`);
  process.exit(1);
}
