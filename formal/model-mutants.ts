// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Mede o que os pedidos gravados em spec/contract/gate-full-observations.json exercitam do modelo completo do gate
// (PossessioFormal/Suite/GateFull.lean). Cada item troca UMA regra do modelo; se nenhum pedido gravado passar a
// discordar do gate, aquela regra não é exercitada por pedido nenhum (ou é redundante com outra). O arquivo do
// modelo é restaurado no fim. Leva uns 15 minutos; não roda na CI. Uso: bun formal/model-mutants.ts [filtro]
//
// Resultado em 2026-12-09, com as regras do off que falha fechado e do token de outro usuário: 85 de 91 trocas
// detectadas (78 por pedido gravado, 7 por um teorema que deixa de valer). Das 6 não detectadas, duas são lacuna
// dos pedidos gravados:
//  - "usuário não verificado, sem olhar a prova": nenhum pedido tem usuário não verificado com aparelho e a prova
//    assinada pelo aparelho desse mesmo usuário com o veredito dependendo disso;
//  - "usuário verificado vinculado é consultado": era percebida por pedidos com o token de outro usuário fora do
//    Authorization, que agora são recusados antes do passo 5. Não está demonstrado que a regra ficou redundante.
// As outras 4 são regras redundantes no modelo:
//  - "token de fora do próprio usuário conta sempre" e "usuário com aparelho conferido é consultado": as duas
//    regras protegem o mesmo caso (o usuário cujo aparelho já conferiu não é consultado de novo); tirar uma só
//    deixa a outra cobrindo;
//  - "cadastro fora com prova sempre marca dúvida": o pedido já vinculado com o cadastro fora do ar fica
//    indisponível em todo modo desde que o off falha fechado, com ou sem a marca de dúvida;
//  - "corpo em enforce": em enforce o pedido com falha já foi recusado antes da regra do corpo
//    (teorema enforce_forwards_clean).
import { lockFormalTree } from "./lock.ts";
import { readFileSync, writeFileSync } from "node:fs";
process.chdir(import.meta.dir);
lockFormalTree("model-mutants.ts");
const F = "PossessioFormal/Suite/GateFull.lean";
const keep = readFileSync(F, "utf8");
const obs = "../spec/contract/gate-full-observations.json";
const root = JSON.parse(readFileSync(obs, "utf8"));
const M: [string, string, string][] = [
  ["pre: caminho ambíguo", `if !o.pathOk then some`, `if false then some`],
  ["pre: troca de método", `else if o.overrideAmbiguous || o.overrideOtherRoute then`, `else if false then`],
  ["pre: política vencida", `else if o.mode == .enforce && o.stale then`, `else if false then`],
  ["pre: política vencida em todo modo", `else if o.mode == .enforce && o.stale then`, `else if o.stale then`],
  ["pre: prova malformada", `else if o.proofHeader == .invalid then`, `else if false then`],
  ["pre: authorization inválido", `else if o.authState == .invalid && !o.legacyBrowser then`, `else if false then`],
  ["pre: sem exceção do navegador legado", `else if o.authState == .invalid && !o.legacyBrowser then`, `else if o.authState == .invalid then`],
  ["pre: grafia de identidade", `else if o.identitySpelling then`, `else if false then`],
  ["pre: charset", `else if o.charsetBlock then`, `else if false then`],
  ["pre: POST com corpo não visto", `else if o.postOverrideRisk then`, `else if false then`],
  ["pre: esquema com token", `else if o.schemeScanFound then`, `else if false then`],
  ["pre: token fora do Authorization", `else if o.strayReason != "" && (o.strayReason != "token.QUERY" || o.require != .reonboard) then`, `else if false then`],
  ["pre: sem exceção da query no reonboard", `(o.strayReason != "token.QUERY" || o.require != .reonboard)`, `true`],
  ["pre: entrada do dbsc", `else if o.dbscInstalled && o.dbscInputReason != "" then`, `else if false then`],
  ["pre: navegador legado", `else if o.require == .reonboard && !native o then`, `else if false then`],
  ["pre: ordem charset antes da grafia", `  else if o.identitySpelling then some ⟨.deny, "header.IDENTITY_SPELLING"⟩
  else if o.charsetBlock then some ⟨.deny, "request.CHARSET_UNKNOWN"⟩`, `  else if o.charsetBlock then some ⟨.deny, "request.CHARSET_UNKNOWN"⟩
  else if o.identitySpelling then some ⟨.deny, "header.IDENTITY_SPELLING"⟩`],
  ["pre: ordem stray antes do esquema", `  else if o.schemeScanFound then some ⟨.deny, "token.SCHEME"⟩
  else if o.strayReason != "" && (o.strayReason != "token.QUERY" || o.require != .reonboard) then
    some ⟨.deny, o.strayReason⟩`, `  else if o.strayReason != "" && (o.strayReason != "token.QUERY" || o.require != .reonboard) then
    some ⟨.deny, o.strayReason⟩
  else if o.schemeScanFound then some ⟨.deny, "token.SCHEME"⟩`],
  ["wantsDpop: mista sem cabeçalho", `o.require != .dbsc && !(o.require == .dbscOrDpop && o.proofHeader == .absent)`, `o.require != .dbsc`],
  ["native: sem cnf", `o.proofHeader == .single || (hasToken o && o.unverifiedCnf) || (hasToken o && o.schemeDpop)`, `o.proofHeader == .single || (hasToken o && o.schemeDpop)`],
  ["native: sem esquema", `o.proofHeader == .single || (hasToken o && o.unverifiedCnf) || (hasToken o && o.schemeDpop)`, `o.proofHeader == .single || (hasToken o && o.unverifiedCnf)`],
  ["reonboard não é rota de aparelho", `o.require == .dpopDevice || o.require == .dpopDeviceMtls || o.require == .reonboard`, `o.require == .dpopDevice || o.require == .dpopDeviceMtls`],
  ["passo 1: prova não conta", `if wantsDpop o && o.proofCheck != "" then s.fail o.proofCheck else s`, `s`],
  ["passo 2: falha de forma em toda rota", `    if wantsDpop o then s.fail o.tokenFailure0 else s`, `    s.fail o.tokenFailure0`],
  ["passo 2: falha de forma ignorada", `    if wantsDpop o then s.fail o.tokenFailure0 else s`, `    s`],
  ["passo 2: vínculo não sai das claims", `    let s := { s with bound := o.claimsCnf }`, `    let s := s`],
  ["passo 2: acr", `    if !o.acrOk then s.fail "token.ACR" else s`, `    s`],
  ["passo 2: JWKS fora vira recusa", `  else if o.tokenVerify == "jwksdown" then s.down "unavailable.JWKS"`, `  else if o.tokenVerify == "jwksdown" then s.fail "token.UNKNOWN_KEY"`],
  ["passo 3: falha do certificado", `  let s := if o.certFailure != "" then s.fail o.certFailure else s`, `  let s := s`],
  ["passo 3: certificado ausente", `  if o.require == .dpopDeviceMtls && !o.x5t then s.fail "cert.MISSING" else s`, `  s`],
  ["passo 4: vínculo falho", `    if isFail b then s.fail b`, `    if false then s.fail b`],
  ["passo 4: token sem vínculo", `    else if claims o && tokenPath o && (b == "BEARER" || b == "MTLS") then s.fail "binding.UNBOUND_TOKEN"`, `    else if false then s`],
  ["passo 4: token sem vínculo em toda rota", `    else if claims o && tokenPath o && (b == "BEARER" || b == "MTLS") then`, `    else if claims o && (b == "BEARER" || b == "MTLS") then`],
  ["passo 4: só claims verificadas", `  if hasToken o && (claims o || unverifiedCnfNow o) then`, `  if hasToken o && claims o then`],
  ["passo 4: vínculo sem a chave da prova", `(if proofOk o then o.bindVP else o.bindV)`, `o.bindV`],
  ["passo 5: settled sem rota de token (regressão S3)", `tokenPath o && s.clean`, `s.clean`],
  ["passo 5: sem settled (regra S1)", `def settled (o : Obs) (s : St) : Bool := tokenPath o && s.clean`, `def settled (_o : Obs) (_s : St) : Bool := false`],
  ["passo 5: consulta em enforce", `deviceRoute o || (o.mode != .enforce && !settled o s)`, `deviceRoute o || !settled o s`],
  ["passo 5: só rota de aparelho", `deviceRoute o || (o.mode != .enforce && !settled o s)`, `deviceRoute o`],
  ["passo 5: token sem sub", `    let s := if deviceRoute o && claims o && (sub o).isNone then s.fail "device.NO_SUBJECT" else s`, `    let s := s`],
  ["passo 5: cadastro fora com prova não marca dúvida", `      (if !s.bound then { s with boundUnknown := true } else s, false, false)`, `      (s, false, false)`],
  ["passo 5: cadastro fora com prova sempre marca dúvida", `      (if !s.bound then { s with boundUnknown := true } else s, false, false)`, `      ({ s with boundUnknown := true }, false, false)`],
  ["passo 5: aparelho não conferido", `          if o.checkDevice != "" then (s.fail o.checkDevice, false) else (s, true)`, `          (s, true)`],
  ["passo 5: chave de aparelho inativo vincula", `      let s := if o.proofDevFound && o.proofDevActive then { s with bound := true } else s`, `      let s := if o.proofDevFound then { s with bound := true } else s`],
  ["passo 5: chave cadastrada não vincula", `      let s := if o.proofDevFound && o.proofDevActive then { s with bound := true } else s`, `      let s := s`],
  ["passo 5: token não verificado com aparelho na prova", `      let s := if o.proofDevFound && (sub o).isNone && !claims o && hasToken o && !unverifiedCnfNow o then
        { s with boundUnknown := true } else s`, `      let s := s`],
  ["passo 5: chave ilegível da prova falha", `    if o.uProofKey == "unknown" then ({ s with boundUnknown := true }, false, false)`, `    if o.uProofKey == "unknown" then (s, false, false)`],
  ["passo 5: prova falha, cadastro fora", `    else if !o.registryUp then ({ s.down "unavailable.REGISTRY" with boundUnknown := true }, false, false)`, `    else if !o.registryUp then (s, false, false)`],
  ["passo 5: prova falha de chave cadastrada", `    else if o.uProofKey == "registered" then ({ s with bound := true }, false, false)`, `    else if o.uProofKey == "registered" then (s, false, false)`],
  ["passo 5: sub não verificado não conta", `    | none => if !claims o && hasToken o && o.unverifiedSub != "" then [o.unverifiedSub] else []`, `    | none => []`],
  ["passo 5: sub numérico não conta", `  let text : List String := if (sub o).isNone && claims o && o.subText != "" then [o.subText] else []`, `  let text : List String := []`],
  ["passo 5: tokens de fora não contam", `  observed ++ text ++ stray`, `  observed ++ text`],
  ["passo 5: token de fora do próprio usuário conta sempre", `  let stray := o.straySubs.filter (fun x => !device || (sub o).isNone || sub o != some x)`, `  let stray := o.straySubs`],
  ["passo 5: sem teto de usuários", `    if subjects.length > maxSubjects then none`, `    if false then none`],
  ["passo 5: usuário com aparelho conferido é consultado", `  if (device && sub o == some x) || (s.bound && verifiedSubject o x) then s`, `  if (s.bound && verifiedSubject o x) then s`],
  ["passo 5: usuário verificado vinculado é consultado", `  if (device && sub o == some x) || (s.bound && verifiedSubject o x) then s`, `  if (device && sub o == some x) then s`],
  ["passo 5: cadastro fora na consulta do usuário", `  else if !o.registryUp then { s.down "unavailable.REGISTRY" with boundUnknown := true }`, `  else if !o.registryUp then s`],
  ["passo 5: usuário com aparelho não vincula", `    let s := { s with bound := true }
    if !verifiedSubject`, `    let s := s
    if !verifiedSubject`],
  ["passo 5: usuário não verificado com aparelho passa", `    if !verifiedSubject o x && (!proofDev || o.proofDevSubject != x) then { s with boundUnknown := true } else s`, `    s`],
  ["passo 5: usuário não verificado, sem olhar a prova", `(!proofDev || o.proofDevSubject != x)`, `true`],
  ["passo 6: módulo não vincula", `  let s := if !m.boundErr && m.bound then { s with bound := true } else s`, `  let s := s`],
  ["passo 6: erro do módulo ignorado", `  if m.boundErr || m.evalErr then { s.down "unavailable.MODULE" with boundUnknown := true }`, `  if false then s`],
  ["passo 6: erro do módulo sem dúvida", `  if m.boundErr || m.evalErr then { s.down "unavailable.MODULE" with boundUnknown := true }`, `  if m.boundErr || m.evalErr then s.down "unavailable.MODULE"`],
  ["passo 6: recusa do módulo ignorada", `    s.fail m.reason`, `    s`],
  ["passo 6: desafio do módulo", `    let s := if s.failure == "" && m.challenge then { s with challenge := true } else s`, `    let s := s`],
  ["passo 6: desafio mesmo com falha anterior", `    let s := if s.failure == "" && m.challenge then`, `    let s := if m.challenge then`],
  ["passo 6: dbsc não é exigido na rota dbsc", `  let s := if o.require == .dbsc || (o.require == .dbscOrDpop && !wantsDpop o) then moduleStep o.dbsc s else s`, `  let s := if (o.require == .dbscOrDpop && !wantsDpop o) then moduleStep o.dbsc s else s`],
  ["passo 6: dbsc não é exigido na mista sem prova", `  let s := if o.require == .dbsc || (o.require == .dbscOrDpop && !wantsDpop o) then moduleStep o.dbsc s else s`, `  let s := if o.require == .dbsc then moduleStep o.dbsc s else s`],
  ["passo 6: passo a mais ignorado", `  let s := if o.stepUp then moduleStep o.stepUpMod s else s`, `  let s := s`],
  ["passo 6: sessão vinculada passa na mista com DPoP (regra antiga)", `  if (o.require == .dbscOrDpop && wantsDpop o) || (!sessionRoute o && o.dbscInstalled) then`, `  if (!sessionRoute o && o.dbscInstalled) then`],
  ["passo 6: sessão vinculada passa fora das rotas de sessão", `  if (o.require == .dbscOrDpop && wantsDpop o) || (!sessionRoute o && o.dbscInstalled) then`, `  if (o.require == .dbscOrDpop && wantsDpop o) then`],
  ["passo 6: erro ao perguntar pela sessão", `    if o.dbsc.boundErr then { s.down "unavailable.MODULE" with boundUnknown := true }`, `    if false then s`],
  ["passo 6: sessão vinculada sem prova", `    else if o.dbsc.bound then moduleStep o.dbsc s`, `    else if false then s`],
  ["passo 7: replay fora", `    if o.replay == "down" then s.down "unavailable.REPLAY_CACHE"`, `    if false then s`],
  ["passo 7: jti repetido", `    else if o.replay == "seen" then s.fail "proof.JTI"`, `    else if false then s`],
  ["passo 7: grava com falha", `verdictOf o s == .allow && proofOk o && s.failure == ""`, `verdictOf o s == .allow && proofOk o`],
  ["passo 7: grava sem passar", `verdictOf o s == .allow && proofOk o && s.failure == ""`, `proofOk o && s.failure == ""`],
  ["fim: sem desafio", `⟨if s.challenge then .challenge else .deny, s.failure⟩`, `⟨.deny, s.failure⟩`],
  ["fim: corpo não inspecionado ignorado", `    else if bodyBlock o && !s.clean then ⟨.deny, "request.BODY_NOT_INSPECTED"⟩`, `    else if false then ⟨.deny, ""⟩`],
  ["fim: corpo recusa o pedido conforme (antes da S3)", `    else if bodyBlock o && !s.clean then`, `    else if bodyBlock o then`],
  ["fim: corpo em enforce", `o.bodyUnknown && o.mode != .enforce && dpopInRequire o && o.bodyCarry`, `o.bodyUnknown && dpopInRequire o && o.bodyCarry`],
  ["fim: corpo em toda rota", `o.bodyUnknown && o.mode != .enforce && dpopInRequire o && o.bodyCarry`, `o.bodyUnknown && o.mode != .enforce && o.bodyCarry`],
  ["fim: corpo sem olhar se pode levar token", `o.bodyUnknown && o.mode != .enforce && dpopInRequire o && o.bodyCarry`, `o.bodyUnknown && o.mode != .enforce && dpopInRequire o`],
  ["fim: monitor-allow em off", `⟨if !s.clean && o.mode == .monitor then .monitorAllow else .allow,`, `⟨if !s.clean then .monitorAllow else .allow,`],
  ["fim: motivo da dependência antes da falha", `if s.failure != "" then s.failure else s.unavailable⟩`, `if s.unavailable != "" then s.unavailable else s.failure⟩`],
  ["início: cnf lido sem verificar não vincula", `{ bound := hasToken o && (o.unverifiedCnf || o.cnfAmbiguous) }`, `{ bound := false }`],
  ["início: cnf ambíguo não vincula", `{ bound := hasToken o && (o.unverifiedCnf || o.cnfAmbiguous) }`, `{ bound := hasToken o && o.unverifiedCnf }`],
  ["alheio: regra tirada", `    if foreignSubject o then ⟨.deny, "token.FOREIGN_SUBJECT"⟩`, `    if false then ⟨.deny, "token.FOREIGN_SUBJECT"⟩`],
  ["alheio: sem olhar se há token no pedido", `hasToken o && o.straySubs.any (fun x => x != ownSubject o)`, `o.straySubs.any (fun x => x != ownSubject o)`],
  ["alheio: só compara com o usuário verificado", `  | none => if claims o then o.subText else o.unverifiedSub`, `  | none => ""`],
  ["alheio: ignora o sub lido sem verificar", `  | none => if claims o then o.subText else o.unverifiedSub`, `  | none => o.subText`],
  ["veredito: dúvida passa", `    s.boundUnknown (tokenCnf o)`, `    false (tokenCnf o)`],
];
const only = process.argv[2];
let killed = 0, byTheorem = 0, total = 0; const alive: string[] = [];
for (const [name, a, b] of M) {
  if (only && !name.includes(only)) continue;
  total++;
  if (keep.split(a).length !== 2) { console.log(`ÂNCORA  ${name}`); alive.push(name + " (âncora)"); continue; }
  writeFileSync(F, keep.replace(a, () => b));
  const build = Bun.spawnSync(["lake", "build", "oracle"], { stdout: "pipe", stderr: "pipe" });
  // a troca quebra a prova de um teorema: detectada sem precisar de pedido nenhum
  if (build.exitCode !== 0) { console.log(`TEOREMA  ${name}`); byTheorem++; continue; }
  const run = Bun.spawnSync(["lake", "exe", "oracle", "gate-full", obs], { stdout: "pipe", stderr: "pipe" });
  const out = new Map<string, any>();
  for (const l of run.stdout.toString().split("\n")) if (l.trim().startsWith("{")) { const o = JSON.parse(l); out.set(o.id, o); }
  let bad = 0;
  for (const c of root.cases) { const m = out.get(c.id); if (!m || m.kind !== c.gate.kind || m.reason !== c.gate.reason || m.asksReplay !== c.gate.asksReplay) bad++; }
  if (bad > 0) killed++; else alive.push(name);
  console.log(`${String(bad).padStart(5)}  ${name}`);
}
writeFileSync(F, keep);
Bun.spawnSync(["lake", "build", "oracle"]);
console.log(`\n${total} trocas: ${killed} detectadas por pedidos gravados, ${byTheorem} por um teorema que deixa de valer, ${alive.length} não detectadas`);
for (const a of alive) console.log("  - " + a);
