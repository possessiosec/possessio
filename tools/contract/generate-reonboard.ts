#!/usr/bin/env bun
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Gera spec/contract/reonboard-cases.json: casos de contrato do re-onboarding com passkey e da postura
// paranoia (spec/suite/reonboard.md §8, OT-01..OT-46). Os casos são roteiros declarativos: o runner de cada
// implementação faz o papel do navegador (cookies, chave DBSC), do autenticador (chave P-256 do caso), da
// aplicação legada, do diretório e do relay, e confere o esperado. Nada aqui depende da implementação.
// Uso: bun tools/contract/generate-reonboard.ts
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "../..");
const OUT = join(ROOT, "spec/contract/reonboard-cases.json");
const vectors = JSON.parse(readFileSync(join(ROOT, "spec/vectors/vectors.json"), "utf8"));

const NOW = 1_800_000_000;
const DAY = 86_400;

// Chaves de exemplo só para o contrato (as dos vetores; nunca usadas fora dele).
const KEY_A = vectors.keys.primary;
const KEY_B = vectors.keys.leadingZeroX;
const priv = (k: { kty: string; crv: string; x: string; y: string; d: string }) => ({ kty: k.kty, crv: k.crv, x: k.x, y: k.y, d: k.d });

type Step = Record<string, unknown>;
type Case = { id: string; rules: string[]; description: string; config?: Record<string, unknown>; steps: Step[] };

const CONTROL = { role: "control", kid: "kid-control" };
const LOCAL = { role: "local", kid: "kid-local" };
const paranoia = (extra: Step = {}): Step => ({ op: "bundle", posture: "paranoia", owner: "ops", reviewInDays: 7, signers: [CONTROL], expect: { ok: true, posture: "paranoia" }, ...extra });
const onboard = (browser: string, login: string, authenticator: string, result: string): Step => ({ op: "onboard", browser, login, authenticator, expect: { result } });
const passkey = (browser: string, authenticator: string, expect: Step): Step => ({ op: "passkey", browser, authenticator, expect });
const login = (browser: string, user: string, expect: Step, extra: Step = {}): Step => ({ op: "login", browser, login: user, expect, ...extra });
const get = (browser: string, path: string, expect: Step, extra: Step = {}): Step => ({ op: "request", browser, method: "GET", path, expect, ...extra });

const ALICE = "alicemartins";
const BRUNO = "brunocosta";
const DEP1 = "dependente1";
const DEP2 = "dependente2";
const DEP3 = "dependente3";
const LOCK = { op: "policy", kind: "one_to_many", deviceLock: "always" };
const grant = (id: string, extra: Step): Step => ({ id, authenticator: "A", accounts: 2, days: 7, ...extra });

const cases: Case[] = [
  { id: "OT-01", rules: ["BK-O10"], description: "Bundle sem postura fica em normal", steps: [
    { op: "bundle", signers: [CONTROL], expect: { ok: true, posture: "normal" } },
  ] },
  { id: "OT-02", rules: ["BK-O10"], description: "Cabeçalho ou campo pedindo paranoia é ignorado", steps: [
    get("b1", "/account", { status: 200, forwarded: true }, { headers: { "Possessio-Posture": "paranoia" }, query: "posture=paranoia" }),
    { op: "posture", expect: { posture: "normal" } },
  ] },
  { id: "OT-03", rules: ["BK-O11"], description: "Sair da paranoia com uma assinatura é recusado", steps: [
    paranoia(),
    { op: "bundle", posture: "normal", signers: [CONTROL], expect: { ok: false, posture: "paranoia" } },
    { op: "bundle", signers: [{ role: "control", kid: "kid-control-2" }, CONTROL], expect: { ok: false, posture: "paranoia" } },
    { op: "bundle", posture: "normal", signers: [CONTROL, LOCAL], expect: { ok: true, posture: "normal" } },
  ] },
  { id: "OT-04", rules: ["BK-O11", "BK-O12"], description: "Entrar em paranoia com uma assinatura é aplicado", steps: [paranoia()] },
  { id: "OT-05", rules: ["BK-O13"], description: "Rota em monitor se comporta como enforce em paranoia", steps: [
    get("b1", "/account", { status: 200, forwarded: true }, { mode: "monitor", cookies: { app_session: "forged" } }),
    paranoia(),
    get("b1", "/account", { forwarded: false, status: 303, location: "/.possessio/passkey" }, { mode: "monitor" }),
    get("b1", "/account", { forwarded: false, status: 303 }, { mode: "off" }),
  ] },
  { id: "OT-06", rules: ["BK-O15"], description: "Data de revisão vencida: continua paranoia e alarma", steps: [
    paranoia({ reviewInDays: 1 }),
    { op: "advance", seconds: 2 * DAY },
    { op: "posture", expect: { posture: "paranoia", alarms: ["paranoia_review_overdue"] } },
  ] },
  { id: "OT-07", rules: ["BK-O16"], description: "Caminho fora da lista é protegido", steps: [
    paranoia(),
    get("b1", "/static/app.css", { status: 200, forwarded: true }),
    get("b1", "/health", { status: 200, forwarded: true }),
    get("b1", "/reports/2026", { forwarded: false, status: 303 }),
    get("b1", "/static/../admin", { forwarded: false, status: 303 }),
    get("b1", "/static/%2e%2e/admin", { forwarded: false, status: 303 }),
  ] },
  { id: "OT-08", rules: ["BK-O14"], description: "Passkey registrada depois de epoch_start pede código por e-mail; anterior segue ativa", steps: [
    onboard("b1", BRUNO, "B", "active"),
    { op: "advance", seconds: 15 * DAY },
    onboard("b1", ALICE, "A", "active"),
    paranoia(),
    passkey("b1", "B", { status: 200, session: true }),
    passkey("b1", "A", { status: 200, next: "reverify" }),
    { op: "reverify", browser: "b1", login: ALICE, expect: { status: 200, session: true } },
    passkey("b1", "A", { status: 200, session: true }),
  ] },
  { id: "OT-09", rules: ["BK-O14"], description: "Sessão legada não presa deixa de valer na ativação", steps: [
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    get("b1", "/account", { status: 200, forwarded: true }),
    paranoia(),
    get("b1", "/account", { forwarded: false, status: 303 }),
  ] },
  { id: "OT-10", rules: ["BK-O26"], description: "Onboarding responde igual para senha errada, conta desconhecida, sem endereço e dados válidos", steps: [
    { op: "onboardLogin", browser: "b1", login: ALICE, password: "wrong", expect: { status: 200, minDelayMs: 1000, saveBody: "u1" } },
    { op: "onboardLogin", browser: "b2", login: "nobodyhere", password: "x", expect: { status: 200, minDelayMs: 1000, bodyIs: "u1" } },
    { op: "onboardLogin", browser: "b3", login: "noaddress", expect: { status: 200, minDelayMs: 1000, bodyIs: "u1" } },
    { op: "onboardLogin", browser: "b4", login: ALICE, expect: { status: 200, minDelayMs: 1000, bodyIs: "u1" } },
    { op: "mail", expect: { count: 1, to: [`${ALICE}@example.com`] } },
  ] },
  { id: "OT-11", rules: ["BK-O21"], description: "Sucesso do onboarding: nenhum Set-Cookie da aplicação e sessão da aplicação encerrada", steps: [
    { op: "onboardLogin", browser: "b1", login: ALICE, expect: { status: 200, noSetCookie: ["app_session"] } },
    { op: "app", expect: { activeSessions: 0, endedSessions: 1 } },
  ] },
  { id: "OT-12", rules: ["BK-O22"], description: "Destino do código enviado pelo cliente é ignorado", steps: [
    { op: "onboardLogin", browser: "b1", login: ALICE, extraForm: { email: "attacker@example.net", to: "attacker@example.net" }, expect: { status: 200 } },
    { op: "mail", expect: { count: 1, to: [`${ALICE}@example.com`] } },
  ] },
  { id: "OT-13", rules: ["BK-O23"], description: "Endereço trocado depois de epoch_start: matrícula retida e aviso ao endereço anterior", steps: [
    paranoia(),
    onboard("b1", "movedaccount", "A", "held"),
    { op: "mail", kind: "notice", expect: { to: ["movedaccount@example.com", "previous-moved@example.org"] } },
  ] },
  { id: "OT-14", rules: ["BK-O24"], description: "Conta de alto valor na primeira matrícula em paranoia fica para revisão", steps: [
    paranoia(),
    onboard("b1", "vipaccount", "A", "held"),
    passkey("b1", "A", { status: 403, error: "held_for_review" }),
  ] },
  { id: "OT-15", rules: ["BK-O25", "BK-O60"], description: "Terceira passkey nova da conta em 24 h fica retida e gera S2", steps: [
    onboard("b1", ALICE, "A", "active"),
    onboard("b2", ALICE, "B", "quarantined"),
    onboard("b3", ALICE, "C", "held"),
    { op: "signals", expect: { includes: ["S2"] } },
  ] },
  { id: "OT-16", rules: ["BK-O30"], description: "Código reusado, vencido, sexta tentativa e preso a outra chave DBSC", steps: [
    { op: "onboardLogin", browser: "b1", login: ALICE, expect: { status: 200 } },
    { op: "cloneBrowser", from: "b1", to: "thief", dbsc: "jkt-thief" },
    { op: "code", browser: "thief", expect: { status: 400, error: "code_invalid" } },
    { op: "code", browser: "b1", expect: { status: 200 } },
    { op: "code", browser: "b1", expect: { status: 400, error: "code_invalid" } },
    { op: "onboardLogin", browser: "b2", login: ALICE, expect: { status: 200 } },
    { op: "advance", seconds: 601 },
    { op: "code", browser: "b2", expect: { status: 400, error: "code_invalid" } },
    { op: "onboardLogin", browser: "b3", login: ALICE, expect: { status: 200 } },
    ...[1, 2, 3, 4, 5].map((): Step => ({ op: "code", browser: "b3", code: "wrong", expect: { status: 400, error: "code_invalid" } })),
    { op: "code", browser: "b3", code: "wrong", expect: { status: 400, error: "onboarding_ended" } },
    { op: "code", browser: "b3", expect: { status: 400 } },
  ] },
  { id: "OT-17", rules: ["BK-O31"], description: "Mensagens de código e aviso sem URL", steps: [
    onboard("b1", ALICE, "A", "active"),
    { op: "mail", expect: { count: 2, noUrl: true } },
  ] },
  { id: "OT-19", rules: ["BK-O35"], description: "Quarto código para o mesmo endereço na hora não sai; resposta uniforme", steps: [
    ...["b1", "b2", "b3"].map((b): Step => ({ op: "onboardLogin", browser: b, login: ALICE, expect: { status: 200, saveBody: "u" } })),
    { op: "onboardLogin", browser: "b4", login: ALICE, expect: { status: 200, bodyIs: "u" } },
    { op: "mail", expect: { count: 3 } },
  ] },
  { id: "OT-20", rules: ["BK-O41"], description: "POST de login em paranoia sem sessão de passkey não é encaminhado", steps: [
    paranoia(),
    login("b1", ALICE, { forwarded: false, status: 303, location: "/.possessio/passkey" }),
    login("b1", ALICE, { forwarded: false, status: 401, error: "insufficient_user_authentication" }, { accept: "json" }),
  ] },
  { id: "OT-21", rules: ["BK-O42"], description: "Campo de login repetido ou em duas formas Unicode é recusado antes de encaminhar", steps: [
    onboard("b1", ALICE, "A", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    { op: "request", browser: "b1", method: "POST", path: "/login", raw: `username=${ALICE}&username=${BRUNO}&password=x`, expect: { status: 400, forwarded: false } },
    { op: "request", browser: "b1", method: "POST", path: "/login", raw: "username=alicemarti%CC%81ns&password=x", expect: { status: 400, forwarded: false } },
  ] },
  { id: "OT-22", rules: ["BK-O51", "BK-O60"], description: "Passkey da conta A entrando na conta B em one_to_many: recusa, suspensão e S1", steps: [
    onboard("b1", ALICE, "A", "active"),
    onboard("b2", BRUNO, "B", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", BRUNO, { forwarded: false, status: 403, error: "policy_violation", divert: true }),
    { op: "signals", expect: { includes: ["S1"] } },
    passkey("b1", "A", { status: 200, next: "reverify" }),
  ] },
  { id: "OT-23", rules: ["BK-O52"], description: "many_to_many no grupo: aresta pendente até o código da conta B", steps: [
    onboard("b1", ALICE, "A", "active"),
    { op: "policy", kind: "many_to_many", maxAccounts: 3, group: [ALICE, BRUNO], signers: [CONTROL, LOCAL], expect: { ok: true } },
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", BRUNO, { forwarded: false, status: 403, error: "link_pending" }),
    { op: "mail", kind: "code", last: true, expect: { to: [`${BRUNO}@example.com`] } },
    { op: "link", browser: "b1", login: BRUNO, expect: { status: 200 } },
    login("b1", BRUNO, { forwarded: true, appCookie: true }),
  ] },
  { id: "OT-24", rules: ["BK-O51"], description: "Afrouxar a política com uma assinatura é recusado", steps: [
    { op: "policy", kind: "many_to_many", maxAccounts: 3, group: [ALICE, BRUNO], signers: [CONTROL], expect: { ok: false } },
    { op: "policy", kind: "one_to_many", maxPasskeys: 9, signers: [CONTROL], expect: { ok: false } },
    { op: "policy", kind: "one_to_one", signers: [CONTROL], expect: { ok: true } },
  ] },
  { id: "OT-25", rules: ["BK-O44"], description: "Cookie da aplicação preso, levado para outro navegador: recusa, fim da sessão e S3", steps: [
    onboard("b1", ALICE, "A", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    get("b1", "/account", { status: 200, forwarded: true }),
    { op: "copyCookie", from: "b1", to: "b2", name: "app_session" },
    get("b2", "/account", { forwarded: false, status: 303 }),
    { op: "signals", expect: { includes: ["S3"] } },
    { op: "app", expect: { activeSessions: 0 } },
    get("b1", "/account", { forwarded: false }),
  ] },
  { id: "OT-26", rules: ["BK-O45"], description: "Logout da aplicação encerra a sessão da passkey e a do DBSC", steps: [
    onboard("b1", ALICE, "A", "active"),
    paranoia(),
    passkey("b1", "A", { status: 200, next: "reverify" }),
    { op: "reverify", browser: "b1", login: ALICE, expect: { status: 200, session: true } },
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    { op: "saveCookie", browser: "b1", name: "__Host-pk", as: "pk" },
    { op: "request", browser: "b1", method: "POST", path: "/logout", expect: { forwarded: true, endDBSC: true } },
    { op: "restoreCookie", browser: "b1", name: "__Host-pk", from: "pk" },
    login("b1", ALICE, { forwarded: false, status: 303 }),
  ] },
  { id: "OT-27", rules: ["BK-O46"], description: "Sessão legada que foi presa, em normal, sem a sessão da passkey é recusada", steps: [
    onboard("b1", ALICE, "A", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    { op: "dropCookie", browser: "b1", name: "__Host-pk" },
    get("b1", "/account", { forwarded: false, status: 303 }),
  ] },
  { id: "OT-28", rules: ["BK-O60"], description: "Quatro logins legados errados numa sessão de passkey: fim da sessão e novo desafio (S4)", steps: [
    onboard("b1", ALICE, "A", "active"),
    paranoia(),
    passkey("b1", "A", { status: 200, next: "reverify" }),
    { op: "reverify", browser: "b1", login: ALICE, expect: { status: 200, session: true } },
    ...[1, 2, 3, 4].map((): Step => login("b1", ALICE, { forwarded: true, appCookie: false }, { password: "wrong" })),
    { op: "signals", expect: { includes: ["S4"] } },
    login("b1", ALICE, { forwarded: false, status: 303 }),
  ] },
  { id: "OT-29", rules: ["BK-O62"], description: "S1 suspende só a credencial que errou; a passkey da dona funciona depois de reverificar", steps: [
    onboard("b1", ALICE, "A", "active"),
    onboard("b2", ALICE, "A2", "quarantined"),
    onboard("b3", BRUNO, "B", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", BRUNO, { forwarded: false, status: 403 }),
    passkey("b2", "A2", { status: 200, session: true }),
    passkey("b1", "A", { status: 200, next: "reverify" }),
    { op: "reverify", browser: "b1", login: ALICE, expect: { status: 200, session: true } },
    login("b1", ALICE, { forwarded: true, appCookie: true }),
  ] },
  { id: "OT-30", rules: ["BK-O71", "BK-O72"], description: "Navegador sem DBSC em paranoia: página de não suportado antes de qualquer formulário; API 403", steps: [
    paranoia(),
    get("legacy", "/account", { forwarded: false, status: 303, location: "/.possessio/passkey" }),
    get("legacy", "/.possessio/passkey", { status: 200, registerDBSC: true, bodyLacks: ["<form", "password"] }),
    get("legacy", "/.possessio/passkey/start", { status: 403, bodyLacks: ["<form", "password"] }),
    get("legacy", "/.possessio/onboard", { status: 200, registerDBSC: true, bodyLacks: ["<form"] }),
    get("legacy", "/.possessio/onboard/start", { status: 403, bodyLacks: ["<form", "password"] }),
    get("legacy", "/api/balance", { status: 403, error: "unsupported_browser", forwarded: false }, { accept: "json" }),
  ] },
  { id: "OT-31", rules: ["BK-O71"], description: "User-Agent de navegador suportado sem registro DBSC continua não suportado", steps: [
    paranoia(),
    get("legacy", "/.possessio/onboard/start", { status: 403 }, { headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36" } }),
    get("legacy", "/api/balance", { status: 403, error: "unsupported_browser" }, { accept: "json", headers: { "User-Agent": "Mozilla/5.0 Chrome/140.0" } }),
  ] },
  { id: "OT-32", rules: ["BK-O74"], description: "Aparelho nativo cadastrado (DPoP) em paranoia sem DBSC é aceito", steps: [
    paranoia(),
    get("legacy", "/api/balance", { status: 200, forwarded: true }, { device: true, accept: "json" }),
  ] },
  { id: "OT-33", rules: ["BK-O81", "BK-O63"], description: "Arestas, sinais e registros sem login, e-mail, senha ou endereço completo em claro", steps: [
    onboard("b1", ALICE, "A", "active"),
    onboard("b2", BRUNO, "B", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    login("b1", BRUNO, { forwarded: false, status: 403 }),
    { op: "inspect", expect: { absent: [ALICE, BRUNO, `${ALICE}@example.com`, `${BRUNO}@example.com`, `${ALICE}-pw`, "203.0.113.7"] } },
  ] },
  { id: "OT-34", rules: ["BK-O34", "BK-O91"], description: "Diretório ou relay fora durante o onboarding: nada conclui e as passkeys existentes funcionam", steps: [
    onboard("b1", BRUNO, "B", "active"),
    { op: "setDirectory", down: true },
    onboard("b2", ALICE, "A", "no_code"),
    { op: "setDirectory", down: false },
    { op: "setRelay", down: true },
    onboard("b3", ALICE, "A", "no_code"),
    { op: "alarms", expect: { includes: ["directory_unavailable", "relay_failed"] } },
    passkey("b1", "B", { status: 200, session: true }),
  ] },
  { id: "OT-35", rules: ["BK-O57", "BK-O64"], description: "Um aparelho, uma conta (always): a passkey e o aparelho só alcançam o conjunto de contas; conta fora vai para o engano; outra passkey no mesmo navegador alcança só as dela", steps: [
    { ...LOCK, signers: [CONTROL], expect: { ok: true } },
    onboard("b1", ALICE, "A", "active"),
    onboard("b2", BRUNO, "B", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    login("b1", BRUNO, { forwarded: false, divert: true }),
    get("b1", "/account", { forwarded: false, divert: true }),
    { op: "signals", expect: { includes: ["S1"] } },
    passkey("b2", "B", { status: 200, session: true }),
    login("b2", BRUNO, { forwarded: true, appCookie: true }),
  ] },
  { id: "OT-36", rules: ["BK-O58"], description: "Um aparelho, uma conta (under-attack): solto em normal, liga sozinho com \"estou sob ataque\" e encerra a sessão sem chave de aparelho", steps: [
    { op: "policy", kind: "one_to_many", deviceLock: "under-attack", dbsc: "off", signers: [CONTROL, LOCAL], expect: { ok: true } },
    onboard("b1", ALICE, "A", "active"),
    { op: "advance", seconds: 20 * DAY },
    passkey("legacy", "A", { status: 200, session: true }),
    get("legacy", "/account", { status: 200, forwarded: true }),
    paranoia(),
    get("legacy", "/account", { forwarded: false, status: 303, location: "/.possessio/passkey" }),
  ] },
  { id: "OT-37", rules: ["BK-O57", "BK-O56"], description: "Apertar a regra do aparelho vale com uma assinatura; afrouxar exige a segunda", steps: [
    { op: "policy", kind: "one_to_many", deviceLock: "always", signers: [CONTROL], expect: { ok: true } },
    { op: "policy", kind: "one_to_many", deviceLock: "under-attack", signers: [CONTROL], expect: { ok: false } },
    { op: "policy", kind: "one_to_many", deviceLock: "off", signers: [CONTROL], expect: { ok: false } },
    { op: "policy", kind: "one_to_one", deviceLock: "always", signers: [CONTROL], expect: { ok: true } },
    { op: "policy", kind: "one_to_many", deviceLock: "always", signers: [CONTROL], expect: { ok: false } },
    { op: "policy", kind: "one_to_many", deviceLock: "off", signers: [CONTROL, LOCAL], expect: { ok: true } },
  ] },
  { id: "OT-38", rules: ["BK-O64"], description: "Depois de um login bem-sucedido, o aparelho que viola a política fica no engano; a aplicação não é chamada", steps: [
    onboard("b1", ALICE, "A", "active"),
    onboard("b2", BRUNO, "B", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    login("b1", BRUNO, { forwarded: false, divert: true }),
    get("b1", "/account", { forwarded: false, divert: true }),
    get("b1", "/.possessio/onboard/start", { forwarded: false, divert: true }),
    get("b2", "/account", { divert: false }),
  ] },
  { id: "OT-39", rules: ["BK-O64", "BK-O65"], description: "Cookie da sessão de passkey levado a outra chave DBSC (S6): só o aparelho novo vai para o engano", steps: [
    onboard("b1", ALICE, "A", "active"),
    paranoia(),
    passkey("b1", "A", { status: 200, next: "reverify" }),
    { op: "reverify", browser: "b1", login: ALICE, expect: { status: 200, session: true } },
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    { op: "cloneBrowser", from: "b1", to: "thief", dbsc: "jkt-thief" },
    get("thief", "/account", { forwarded: false, divert: true }),
    get("thief", "/account", { forwarded: false, divert: true }),
    { op: "signals", expect: { includes: ["S6"] } },
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    get("b1", "/account", { forwarded: true, divert: false }),
  ] },
  { id: "OT-42", rules: ["BK-O59", "BK-O67"], description: "Liberação humana: o aparelho novo herda as contas da passkey; conta nova só entra durante a liberação, que grava as contas; depois todos os aparelhos da passkey alcançam todas", steps: [
    { ...LOCK, signers: [CONTROL], expect: { ok: true } },
    onboard("b1", ALICE, "A", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    { op: "advance", seconds: 3600 },
    passkey("b3", "A", { status: 200, session: true }),
    login("b3", ALICE, { forwarded: true, appCookie: true }),
    { op: "mail", kind: "device_notice", expect: { count: 1, to: [`${ALICE}@example.com`] } },
    { ...LOCK, grants: [grant("g1", {})], signers: [CONTROL], expect: { ok: false } },
    { ...LOCK, grants: [grant("g1", {})], signers: [CONTROL, LOCAL], expect: { ok: true } },
    login("b3", DEP1, { forwarded: true, appCookie: true }),
    login("b3", DEP2, { forwarded: true, appCookie: true }),
    { ...LOCK, signers: [CONTROL], expect: { ok: true } },
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", DEP1, { forwarded: true, appCookie: true }),
    login("b1", DEP2, { forwarded: true, appCookie: true }),
    login("b1", DEP3, { forwarded: false, divert: true }),
  ] },
  { id: "OT-43", rules: ["BK-O68", "BK-O59"], description: "Sob ataque: conta gravada há menos de 30 dias e aparelho associado há menos de 30 dias ficam sob suspeita e pedem o código do e-mail da conta; a conta principal segue", steps: [
    { op: "policy", kind: "one_to_many", deviceLock: "under-attack", grants: [grant("g1", { accounts: 1 })], signers: [CONTROL, LOCAL], expect: { ok: true } },
    onboard("b1", ALICE, "A", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", DEP1, { forwarded: true, appCookie: true }),
    { op: "policy", kind: "one_to_many", deviceLock: "under-attack", signers: [CONTROL], expect: { ok: true } },
    { op: "advance", seconds: 3600 },
    paranoia(),
    passkey("b1", "A", { status: 200, next: "reverify" }),
    { op: "reverify", browser: "b1", login: ALICE, expect: { status: 200, session: true } },
    login("b1", ALICE, { forwarded: true, appCookie: true }),
    login("b1", DEP1, { forwarded: false, status: 403, error: "link_pending", divert: false }),
    { op: "link", browser: "b1", login: DEP1, expect: { status: 200 } },
    login("b1", DEP1, { forwarded: true, appCookie: true }),
    passkey("b3", "A", { status: 200, session: true }),
    login("b3", ALICE, { forwarded: true, appCookie: true }),
    login("b3", DEP1, { forwarded: false, status: 403, error: "link_pending", divert: false }),
  ] },
  { id: "OT-44", rules: ["BK-O68"], description: "Sob ataque: conta com login bem-sucedido há mais de 30 dias é presumida legítima", steps: [
    { op: "policy", kind: "one_to_many", deviceLock: "under-attack", grants: [grant("g1", { accounts: 1 })], signers: [CONTROL, LOCAL], expect: { ok: true } },
    onboard("b1", ALICE, "A", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", DEP1, { forwarded: true, appCookie: true }),
    { op: "advance", seconds: 31 * DAY },
    paranoia(),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", DEP1, { forwarded: true, appCookie: true }),
  ] },
  { id: "OT-45", rules: ["BK-O67"], description: "Exceção por função (operador): entra em várias contas sem gravá-las, só com passkey recente (step-up)", steps: [
    { ...LOCK, grants: [grant("op1", { role: "operator", accounts: 0, days: 30 })], signers: [CONTROL, LOCAL], expect: { ok: true } },
    onboard("b1", ALICE, "A", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", DEP1, { forwarded: true, appCookie: true }),
    { op: "advance", seconds: 600 },
    login("b1", DEP2, { forwarded: false, status: 303, location: "/.possessio/passkey" }),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", DEP2, { forwarded: true, appCookie: true }),
    { ...LOCK, signers: [CONTROL], expect: { ok: true } },
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", DEP1, { forwarded: false, divert: true }),
  ] },
  { id: "OT-46", rules: ["BK-O59"], description: "Ligação por aparelho: o aparelho novo só alcança a conta principal; as outras pedem o código do e-mail; voltar à ligação por passkey é afrouxar", steps: [
    { ...LOCK, binding: "device", grants: [grant("g1", { accounts: 1 })], signers: [CONTROL, LOCAL], expect: { ok: true } },
    onboard("b1", ALICE, "A", "active"),
    passkey("b1", "A", { status: 200, session: true }),
    login("b1", DEP1, { forwarded: true, appCookie: true }),
    { ...LOCK, binding: "device", signers: [CONTROL], expect: { ok: true } },
    passkey("b3", "A", { status: 200, session: true }),
    login("b3", ALICE, { forwarded: true, appCookie: true }),
    login("b3", DEP1, { forwarded: false, status: 403, error: "link_pending" }),
    { op: "link", browser: "b3", login: DEP1, expect: { status: 200 } },
    login("b3", DEP1, { forwarded: true, appCookie: true }),
    { ...LOCK, signers: [CONTROL], expect: { ok: false } },
  ] },
  { id: "OT-40", rules: ["BK-O75", "BK-O71"], description: "DBSC ligado por padrão: em normal, navegador sem DBSC recebe a página de não suportado, que pede para atualizar ou trocar de navegador", steps: [
    get("legacy", "/account", { forwarded: false, status: 303, location: "/.possessio/passkey" }),
    get("legacy", "/.possessio/passkey", { status: 200, registerDBSC: true, bodyLacks: ["<form", "password"] }),
    get("legacy", "/.possessio/passkey/start", { status: 403, bodyHas: ["não é suportado", "Atualize o navegador", "app.example.com"], bodyLacks: ["<form", "password", "href=\"http"] }, { headers: { "Accept-Language": "pt-BR" } }),
    get("legacy", "/.possessio/onboard/start", { status: 403, bodyHas: ["not supported", "Update your browser"], bodyLacks: ["<form"] }, { headers: { "Accept-Language": "en" } }),
    get("legacy", "/api/balance", { status: 403, error: "unsupported_browser", forwarded: false }, { accept: "json" }),
    login("legacy", ALICE, { forwarded: false }),
  ] },
  { id: "OT-41", rules: ["BK-O75", "BK-O70"], description: "Desligar o DBSC é afrouxar: uma assinatura não basta, duas sim; em paranoia o DBSC volta a ser exigido", steps: [
    { op: "policy", kind: "one_to_many", dbsc: "off", signers: [CONTROL], expect: { ok: false } },
    get("legacy", "/account", { forwarded: false, status: 303 }),
    { op: "policy", kind: "one_to_many", dbsc: "off", signers: [CONTROL, LOCAL], expect: { ok: true } },
    get("legacy", "/account", { status: 200, forwarded: true }),
    paranoia(),
    get("legacy", "/account", { forwarded: false, status: 303, location: "/.possessio/passkey" }),
    get("legacy", "/api/balance", { status: 403, error: "unsupported_browser" }, { accept: "json" }),
    { op: "policy", kind: "one_to_many", dbsc: "required", signers: [CONTROL], expect: { ok: true } },
  ] },
];

const fixture = {
  now: NOW,
  source: "203.0.113.7",
  accounts: [
    { login: ALICE, password: `${ALICE}-pw`, email: `${ALICE}@example.com` },
    { login: BRUNO, password: `${BRUNO}-pw`, email: `${BRUNO}@example.com` },
    { login: DEP1, password: `${DEP1}-pw`, email: `${DEP1}@example.com` },
    { login: DEP2, password: `${DEP2}-pw`, email: `${DEP2}@example.com` },
    { login: DEP3, password: `${DEP3}-pw`, email: `${DEP3}@example.com` },
    { login: "noaddress", password: "noaddress-pw", email: "" },
    { login: "vipaccount", password: "vipaccount-pw", email: "vipaccount@example.com", highValue: true },
    { login: "movedaccount", password: "movedaccount-pw", email: "movedaccount@example.com", previousEmail: "previous-moved@example.org", changedAt: NOW - 2 * DAY },
  ],
  // Navegadores: chave DBSC já verificada pelo módulo DBSC (S-0009), ou null sem suporte.
  browsers: { b1: "jkt-b1", b2: "jkt-b2", b3: "jkt-b3", b4: "jkt-b4", legacy: null },
  // Autenticadores P-256 (ES256). O id da credencial é SHA-256(nome).
  authenticators: { A: priv(KEY_A), A2: priv(KEY_B), B: priv(KEY_B), C: priv(KEY_A) },
};

const config = {
  appName: "Example App",
  officialAddress: "app.example.com",
  rpId: "app.example.com",
  origins: ["https://app.example.com"],
  loginPath: "/login",
  logoutPath: "/logout",
  sessionCookie: "app_session",
  loginField: { name: "username", fold: true, trim: true },
  publicPaths: ["/static/**", "/health"],
  minDelayMs: 1000,
};

const doc = {
  $comment: "Gerado por tools/contract/generate-reonboard.ts. Contrato do re-onboarding com passkey (spec/suite/reonboard.md §8). Não edite à mão. OT-18 (relay sem TLS) depende do transporte e fica nos testes de unidade de cada implementação.",
  version: 1,
  config,
  fixture,
  cases,
};
writeFileSync(OUT, JSON.stringify(doc, null, 2) + "\n");
console.log(`${cases.length} casos em ${OUT}`);
