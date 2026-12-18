// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Mede o que as entradas gravadas pelos testes Go dos módulos (spec/contract/*-observations.json) exercitam dos
// modelos deles, como model-mutants.ts faz para o gate. Cada item troca UMA regra do modelo; a troca é detectada
// quando algum teorema deixa de valer (o build falha) ou quando alguma entrada gravada passa a discordar do código.
// Uma troca não detectada é uma regra que nenhuma entrada exercita, ou que é redundante com outra. Os arquivos do
// modelo são restaurados no fim. Não roda na CI. Uso: bun formal/module-mutants.ts [filtro]
import { lockFormalTree } from "./lock.ts";
import { readFileSync, writeFileSync } from "node:fs";
process.chdir(import.meta.dir);
lockFormalTree("module-mutants.ts");

type Mutant = [name: string, from: string, to: string];
type Target = { mode: string; obs: string; file: string; mutants: Mutant[] };
// Trocas no código Go: o teste do módulo regrava as observações com o código trocado e o oráculo do modelo tem de
// discordar em alguma entrada. Mede se a ligação pegaria um erro do código que o modelo proíbe.
type CodeTarget = { mode: string; obs: string; file: string; dir: string; pkg: string; test: string; mutants: Mutant[] };

const T: Target[] = [
  {
    mode: "vpatch", obs: "vpatch-observations.json", file: "PossessioFormal/Suite/EdgeCert.lean", mutants: [
      ["vpatch: releitura sem conferir o conteúdo", `(decide (p.serial = last) && decide (p.digest = lastDigest) && admit (last - 1) now p)`, `(decide (p.serial = last) && admit (last - 1) now p)`],
    ],
  },
  {
    mode: "adapter", obs: "adapter-observations.json", file: "PossessioFormal/Suite/AdapterCode.lean", mutants: [
      ["adaptador: como no modelo de referência, que descartava os cabeçalhos do desafio", `def reserved (pass fixed : List String) (h : String) : Bool := identity fixed h && !pass.contains h`, `def reserved (pass fixed : List String) (h : String) : Bool := identity fixed h`],
      ["adaptador: como no modelo de referência, sem o certificado montado do declarado", `  translateCode pass fp fixed ch act r ++ (if r.edge && r.certDeclared then declared else [])`, `  translateCode pass fp fixed ch act r`],
      ["adaptador: como no modelo de referência, que só removia o certificado que o cliente mandou", `    ++ (if keepCert r then [] else certNames ch)`, ``],
      ["adaptador: cabeçalho de outra fonte segue da borda (S-0062)", `(!isCert ch h || certKept act r h) && (h != fp || r.edge)`, `(!isCert ch h || keepCert r) && (h != fp || r.edge)`],
    ],
  },
  {
    mode: "sync", obs: "control-plane-sync-observations.json", file: "PossessioFormal/Suite/Sync.lean", mutants: [
      ["sync: rollback aceito", `  else if b.version < st.version then (.refuse, "bundle.ROLLBACK")`, `  else if false then (.refuse, "bundle.ROLLBACK")`],
      ["sync: mesma versão com outro conteúdo aceita", `(if b.digest = st.digest then (.unchanged, "") else (.refuse, "bundle.VERSION_CONFLICT"))`, `(.unchanged, "")`],
      ["sync: anti-downgrade ignorado", `  else if !b.antiDowngrade then (.refuse, "floor.ANTI_DOWNGRADE")`, `  else if false then (.refuse, "floor.ANTI_DOWNGRADE")`],
      ["sync: piso antes da versão", `  else if b.version < st.version then (.refuse, "bundle.ROLLBACK")
  else if b.version = st.version then
    (if b.digest = st.digest then (.unchanged, "") else (.refuse, "bundle.VERSION_CONFLICT"))
  else if !b.antiDowngrade then (.refuse, "floor.ANTI_DOWNGRADE")`, `  else if !b.antiDowngrade then (.refuse, "floor.ANTI_DOWNGRADE")
  else if b.version < st.version then (.refuse, "bundle.ROLLBACK")
  else if b.version = st.version then
    (if b.digest = st.digest then (.unchanged, "") else (.refuse, "bundle.VERSION_CONFLICT"))`],
      ["sync: segunda assinatura só para afrouxar", `def needsSecond (st : State) (b : Bundle) : Bool := loosens st b || b.indeterminate`, `def needsSecond (st : State) (b : Bundle) : Bool := loosens st b`],
      ["sync: saída de paranoia não afrouxa", `def loosens (st : State) (b : Bundle) : Bool := b.loosensPolicy || (st.paranoia && !b.paranoia)`, `def loosens (st : State) (b : Bundle) : Bool := b.loosensPolicy`],
      ["sync: exceção revogada de paranoia", `  else if needsSecond st b && !b.localOk then (.refuse, "floor.SECOND_SIGNATURE")`, `  else if needsSecond st b && !b.localOk && !(st.paranoia && b.paranoia && !b.indeterminate) then (.refuse, "floor.SECOND_SIGNATURE")`],
    ],
  },
  {
    mode: "fence", obs: "fence-observations.json", file: "PossessioFormal/Suite/Fence.lean", mutants: [
      ["fence: host não conferido", `&& decide (c.host = pol.host)`, ``],
      ["fence: sequência não conferida", `&& decide (s.lastSeq < c.seq)`, ``],
      ["fence: id visto não conferido", `&& !(s.seen.contains c.id)`, ``],
      ["fence: validade sem teto", `&& decide (c.expiresAt - c.issuedAt ≤ maxValidity)`, ``],
      ["fence: emissão no futuro aceita", `&& decide (c.issuedAt ≤ now + clockSkew)`, ``],
      ["fence: apply com uma assinatura", `(if c.action = .apply then pol.requiredApply else 1)`, `1`],
      ["fence: fora do escopo aceito", `  if !c.inScope then (s, .refused) else`, `  if false then (s, .refused) else`],
      ["fence: simulação velha aceita", `if sim.rule ≠ c.rule ∨ planMaxAge < now - sim.at_ then`, `if sim.rule ≠ c.rule then`],
      ["fence: simulação de outra regra aceita", `if sim.rule ≠ c.rule ∨ planMaxAge < now - sim.at_ then`, `if planMaxAge < now - sim.at_ then`],
      ["fence: trava ignorada", `else if !sim.allowedSourceSeen && !c.acceptUnseenGate then (s, .refused)`, `else if false then (s, .refused)`],
      ["fence: falha do backend sem restaurar", `else if !installOk then (restore s (confirmedBase s.active) restoreOk, .refused)`, `else if !installOk then (s, .refused)`],
      ["fence: simulação reaproveitável", `sims := s.sims.filter (·.hash != c.planHash) }, .ok)`, `sims := s.sims }, .ok)`],
      ["fence: provisória sem anterior", `confirmedBase s.active⟩,`, `none⟩,`],
      ["fence: confirm atrasado aceito", `else if a.confirmBy < now then (restore s a.previous restoreOk, .refused)`, `else if false then (restore s a.previous restoreOk, .refused)`],
      ["fence: confirm não zera falhas", `previous := none }, fails := 0 }, .ok)`, `previous := none } }, .ok)`],
      ["fence: provisória sobrevive ao relógio", `if !a.confirmed then (if a.confirmBy < now then restore s a.previous restoreOk else s)`, `if !a.confirmed then s`],
      ["fence: saúde não zera", `else if healthy then { s with fails := 0 }`, `else if healthy then s`],
      ["fence: reinício lembra simulações", `def reboot (s : State) : State := { s with sims := [], fails := 0 }`, `def reboot (s : State) : State := { s with fails := 0 }`],
      ["fence: reinício lembra falhas", `def reboot (s : State) : State := { s with sims := [], fails := 0 }`, `def reboot (s : State) : State := { s with sims := [] }`],
    ],
  },
];

const C: CodeTarget[] = [
  {
    mode: "sync", obs: "control-plane-sync-observations.json", file: "../go/cpsync/verify.go", dir: "../go", pkg: "./cpsync", test: "TestSyncFormalModel", mutants: [
      ["código sync: afrouxar com uma assinatura em paranoia", `if !local && requiresLocalApproval(len(loosened) > 0, indeterminate) {`, `if !local && requiresLocalApproval(len(loosened) > 0, indeterminate) && !underAttack {`],
      // Trocar só requiresLocalApproval não muda nada: classifyPolicyChange já põe toda mudança indeterminada na lista.
      ["código sync: indeterminado sem segunda assinatura", `if !local && requiresLocalApproval(len(loosened) > 0, indeterminate) {`, `if !local && requiresLocalApproval(len(loosened) > 0 && !indeterminate, false) {`],
      ["código sync: mesma versão reaplica", `	case b.Version == st.Version && b.Digest == st.Digest:`, `	case b.Version == st.Version:`],
      ["código sync: piso depois da segunda assinatura", `	if !b.Policy.AntiDowngrade {
		return refuse("floor.ANTI_DOWNGRADE")
	}`, ``],
    ],
  },
  {
    mode: "fence", obs: "fence-observations.json", file: "../go/sensor/internal/fence/fence.go", dir: "../go/sensor", pkg: "./internal/fence", test: "TestFenceFormalModel", mutants: [
      ["código fence: recusado depois do consumo não consome", `	f.st.LastSeq = c.Seq
	f.st.Seen[c.ID] = exp`, `	if !f.ports[c.Rule.Port] {
		return refused(rep, ReasonScope)
	}
	f.st.LastSeq = c.Seq
	f.st.Seen[c.ID] = exp`],
      ["código fence: confirm atrasado confirma", `		if now.After(a.ConfirmBy) {`, `		if false {`],
      ["código fence: falha do backend não restaura", `			rep.Ran = append(rep.Ran, f.restore(n.Port, prev)...)`, ``],
      ["código fence: rollback por tempo remove tudo", `if a := f.st.Active[port]; a != nil && reason != ReasonHealth && !a.Confirmed {`, `if a := f.st.Active[port]; a != nil && false {`],
      ["código fence: duas falhas de saúde bastam", `			if f.fails >= HealthFailures {
				out = append(out, f.rollback(port, ReasonHealth))`, `			if f.fails >= HealthFailures-1 {
				out = append(out, f.rollback(port, ReasonHealth))`],
      ["código fence: reinício mantém a provisória", `		if !a.Confirmed {
			out = append(out, f.rollback(port, ReasonNotConfirmed))
			continue
		}
		rep := Report{Event: EventStart`, `		rep := Report{Event: EventStart`],
      ["código fence: simulação reaproveitável", `		delete(f.sims, c.PlanHash)`, ``],
    ],
  },
  {
    mode: "client-cert", obs: "client-cert-observations.json", file: "../go/server/clientcert.go", dir: "../go", pkg: "./server", test: "TestClientCertFormalModel", mutants: [
      ["código cert: folha RSA aceita", `		return ca && bits >= 2048 && bits <= 4096`, `		return bits >= 2048 && bits <= 4096`],
      ["código cert: RSA 1024 na CA aceita", `		return ca && bits >= 2048 && bits <= 4096`, `		return ca && bits >= 1024 && bits <= 4096`],
      // As duas seguintes: o x509.Verify do Go recusa SHA-1 e extensão crítica desconhecida por conta própria, então
      // tirar a checagem do gate não muda a decisão (barreira dupla); o motivo, que o modelo também dá, muda.
      ["código cert: SHA-1 aceito", `	x509.ECDSAWithSHA256: true, x509.ECDSAWithSHA384: true,`, `	x509.ECDSAWithSHA256: true, x509.ECDSAWithSHA384: true, x509.SHA1WithRSA: true,`],
      ["código cert: crítica desconhecida aceita", `	if len(c.UnhandledCriticalExtensions) > 0 {`, `	if false {`],
      ["código cert: SANs um a mais", `len(c.URIs) > l.MaxSANs {`, `len(c.URIs) > l.MaxSANs+1 {`],
      ["código cert: extensões sem limite", `	if len(c.Extensions) > l.MaxExtensions {`, `	if false {`],
      ["código cert: intermediária sem forma", `		if err := shape(p.limits, c, true); err != nil {
			return nil, err
		}
		inter.AddCert(c)`, `		inter.AddCert(c)`],
      ["código cert: profundidade construída ignorada", `	if best > p.limits.MaxDepth {`, `	if false {`],
      ["código cert: soma da cadeia sem a folha", `	total := leafLen`, `	total := 0`],
    ],
  },
  {
    mode: "vpatch", obs: "vpatch-observations.json", file: "../go/waf/vpatch/vpatch.go", dir: "../go", pkg: "./waf/vpatch", test: "TestVerifyFormalModel", mutants: [
      ["código vpatch: prazo de 14 dias e um segundo", `	if life <= 0 || life > MaxLifetime {`, `	if life <= 0 || life > MaxLifetime+time.Second {`],
      ["código vpatch: prazo zero aceito", `	if life <= 0 || life > MaxLifetime {`, `	if life < 0 || life > MaxLifetime {`],
      ["código vpatch: emissão no futuro aceita", `	if p.IssuedAt.After(now.Add(ClockSkew)) {`, `	if false {`],
      ["código vpatch: vence um instante depois", `	if !now.Before(p.ExpiresAt) {`, `	if now.After(p.ExpiresAt) {`],
      ["código vpatch: rollback aceito", `		case p.Serial < l.Serial:`, `		case false:`],
      ["código vpatch: mesmo serial com outro conteúdo aceito", `		case p.Serial == l.Serial && p.Digest != l.Digest:`, `		case false:`],
      ["código vpatch: digest de outra coisa que não o payload", `	p.Digest = sha256.Sum256(pl)`, `	p.Digest = sha256.Sum256(raw)`],
      ["código vpatch: regras sem allowlist", `	if p.RuleIDs, err = CheckRules(p.Rules); err != nil {
		return nil, err
	}`, `	p.RuleIDs, _ = CheckRules(p.Rules)`],
    ],
  },
  {
    mode: "guard", obs: "guard-observations.json", file: "../go/guard/guard.go", dir: "../go", pkg: "./guard", test: "TestGuardFormalModel", mutants: [
      ["código guard: rota off desliga os patches", `	if route.Mode == Off {
		e.pathValuesOnly(t)
	} else {`, `	if route.Mode == Off {
		return allowD(nil)
	} else {`],
      ["código guard: corpo ilegível passa", `		unreadable := p.readsBody() && !e.bodyForPatches()`, `		unreadable := false && p.readsBody() && !e.bodyForPatches()`],
      ["código guard: patch em monitor recusa", `		if p.Mode == Enforce {
			return e.verdict(Enforce, pv, route.Key())`, `		if p.Mode != Off {
			return e.verdict(Enforce, pv, route.Key())`],
      ["código guard: contrato em monitor recusa", `		if route.Mode == Enforce {
			return e.verdict(Enforce, cv, route.Key())`, `		if route.Mode != Off {
			return e.verdict(Enforce, cv, route.Key())`],
      ["código guard: aplicação off ainda avalia", `	if e.set.Mode == Off {
		return allowD(nil)
	}
	t, err`, `	t, err`],
    ],
  },
  {
    mode: "app-session", obs: "app-session-observations.json", file: "../go/gate/appsession.go", dir: "../go", pkg: "./gate", test: "TestAppSessionFormalModel", mutants: [
      ["código sessão: outro usuário passa", `		} else if owner != proven {
			foreign = true
		}`, `		} else if owner != proven && proven == "" {
			foreign = true
		}`],
      ["código sessão: cookie sozinho passa", `	if foreign && proven == "" {
		return g.deny(e, "session.PROOF_REQUIRED", 401, www(wwwProof))
	}`, `	if foreign && proven == "" {
		return d
	}`],
      ["código sessão: guarda mudo passa", `		owner, err := g.owners.Owner(k, a.TTL)
		if err != nil {
			return g.unavailable(e, "unavailable.SESSION_OWNERS")
		}`, `		owner, err := g.owners.Owner(k, a.TTL)
		if err != nil {
			return d
		}`],
      ["código sessão: recusa anterior vira passagem", `	if !d.Forward || len(a.names) == 0 {
		return d
	}`, `	d.Forward = true`],
      ["código sessão: quem não provou vira dono", `e.failure != "" || e.unavailable != ""`, `e.unavailable != ""`],
      ["código sessão: prazo não renovado", `	s.m[key] = ownedSession{v.owner, now.Add(ttl)}
	return v.owner, nil`, `	return v.owner, nil`],
      ["código sessão: ninguém vira dono", `	for _, k := range unowned {`, `	for _, k := range unowned[:0] {`],
    ],
  },
  {
    mode: "deceive", obs: "deceive-observations.json", file: "../go/deceive/diversion.go", dir: "../go", pkg: "./deceive", test: "TestDeceiveFormalModel", mutants: [
      ["código deceive: sessão presa volta ao backend", `		if now.Before(s.until) {
			if d.capacity.HasRoom(e.Source) {`, `		if false && now.Before(s.until) {
			if d.capacity.HasRoom(e.Source) {`],
      ["código deceive: monitor desvia", `	if mode == Monitor {
		d.wouldDivert[e.Route]++
		return Verdict{Action: Normal}
	}`, `	if mode == Monitor {
		d.wouldDivert[e.Route]++
	}`],
      ["código deceive: zona cheia desvia", `	if !d.capacity.HasRoom(e.Source) {
		return Verdict{Action: FastRefuse}
	}
	id := randomID(18)`, `	id := randomID(18)`],
      ["código deceive: exceção ignorada", `	if d.exceptions.Contains(e.Source) {
		return Verdict{Action: Normal}
	}
	now`, `	now`],
      ["código deceive: off não esquece a sessão", `		delete(d.sticky, key)
		return Verdict{Action: Normal}`, `		return Verdict{Action: Normal}`],
      ["código deceive: prazo da sessão renovado", `			if d.capacity.HasRoom(e.Source) {
				return Verdict{Action: Divert, Session: s.id}`, `			if d.capacity.HasRoom(e.Source) {
				s.until = now.Add(d.maxSession)
				d.sticky[key] = s
				return Verdict{Action: Divert, Session: s.id}`],
      ["código deceive: sinal fraco desvia", `	if !d.classifier.HighConfidence(e) {
		return Verdict{Action: Normal}
	}`, `	d.classifier.HighConfidence(e)`],
    ],
  },
  {
    mode: "crl-number", obs: "crl-number-observations.json", file: "../go/pki/publisher.go", dir: "../go", pkg: "./pki", test: "TestCrlNumberFormalModel", mutants: [
      ["código CRL: número repetido aceito", `	if r != nil && n.Cmp(r.Number) <= 0 {`, `	if r != nil && n.Cmp(r.Number) < 0 {`],
      ["código CRL: rollback aceito", `	if r != nil && n.Cmp(r.Number) <= 0 {`, `	if false {`],
      ["código CRL: número zero aceito", `	if n == nil || n.Sign() <= 0 {`, `	if n == nil || n.Sign() < 0 {`],
      ["código CRL: próximo pula um", `	return new(big.Int).Add(r.Number, big.NewInt(1))`, `	return new(big.Int).Add(r.Number, big.NewInt(2))`],
      ["código CRL: começa do zero", `	if r == nil {
		return big.NewInt(1)
	}
	return new(big.Int).Add`, `	if r == nil {
		return big.NewInt(0)
	}
	return new(big.Int).Add`],
    ],
  },
  {
    mode: "adapter", obs: "adapter-observations.json", file: "../go/adapter/core/core.go", dir: "../go", pkg: "./adapter/core", test: "TestAdapterFormalModel", mutants: [
      ["código adaptador: identidade do cliente vai ao gate", `		case identity(h):
			drop(h)
			continue`, `		case identity(h):
			drop(h)`],
      ["código adaptador: XFCC de quem não é borda vai ao gate", `	keepCert := r.Caller.Edge && r.Cert == nil`, `	keepCert := r.Cert == nil`],
      ["código adaptador: certificado declarado não descarta o XFCC do cliente", `	keepCert := r.Caller.Edge && r.Cert == nil`, `	keepCert := r.Caller.Edge`],
      ["código adaptador: certificado de outra fonte vai ao gate (S-0062)", `			if !keepCert || !active[h] {`, `			if !keepCert {`],
      ["código adaptador: fingerprint TLS de fora vai ao gate", `		case h == challenge.HeaderTLSFingerprint && !r.Caller.Edge:`, `		case false:`],
      ["código adaptador: sem gate repassa", `	if a.Gate == nil {
		return Unavailable("unavailable.GATE", stripped)
	}`, `	if a.Gate == nil {
		return Apply(gate.Decision{Forward: true, Kind: "allow", Status: 200}, stripped)
	}`],
      ["código adaptador: erro do gate vira passagem", `		return Unavailable("unavailable.GATE", stripped)
	}
	return Apply(d, stripped)`, `	}
	return Apply(d, stripped)`],
      ["código adaptador: remoção do gate ignorada", `	for _, l := range [][]string{d.Remove, stripped} {`, `	for _, l := range [][]string{stripped} {`],
      ["código adaptador: XFCC não removido de quem não é borda", `		// sem borda não há identidade de certificado, venha de onde vier (BK-E11)
		drop(XFCC)`, `		// sem borda não há identidade de certificado, venha de onde vier (BK-E11)`],
      ["código adaptador: adaptador decide o status", `	v := Verdict{Forward: d.Forward, Kind: d.Kind, Status: d.Status,`, `	v := Verdict{Forward: d.Forward, Kind: d.Kind, Status: 200,`],
    ],
  },
  {
    mode: "audit-chain", obs: "audit-chain-observations.json", file: "../go/audit/audit.go", dir: "../go", pkg: "./audit", test: "TestAuditChainFormalModel", mutants: [
      ["código auditoria: prev não conferido", `		if !ok || !strings.HasSuffix(body, \`"prev":\`+server.Quote(prev)) || Hash(prev, body) != got {`, `		if !ok || Hash(prev, body) != got {`],
      ["código auditoria: hash não conferido", `		if !ok || !strings.HasSuffix(body, \`"prev":\`+server.Quote(prev)) || Hash(prev, body) != got {`, `		if !ok || !strings.HasSuffix(body, \`"prev":\`+server.Quote(prev)) {`],
      ["código auditoria: elo não avança", `		prev = got
	}
	return 0`, `	}
	return 0`],
      ["código auditoria: linha sem hash passa", `		if !ok || !strings.HasSuffix(body, \`"prev":\`+server.Quote(prev)) || Hash(prev, body) != got {
			return i + 1
		}`, `		if !ok {
			continue
		}
		if !strings.HasSuffix(body, \`"prev":\`+server.Quote(prev)) || Hash(prev, body) != got {
			return i + 1
		}`],
    ],
  },
];

// Como em check.ts: modelo sem motivo (reason vazio) confere só o tipo, com a comparação nativa.
function differs(m: any, code: any): boolean {
  if (!m || !Bun.deepEquals(String(m.kind), String(code.kind))) return true;
  const model = String(m.reason ?? ""), have = String(code.reason ?? "");
  if (Bun.deepEquals(model, "") && !Bun.deepEquals(have, "")) return false;
  return !Bun.deepEquals(model, have);
}

function run(cmd: string[], cwd?: string, env?: Record<string, string>): { code: number; out: string } {
  const p = Bun.spawnSync(cmd, { cwd, env: { ...process.env, ...env }, stdout: "pipe", stderr: "pipe" });
  return { code: p.exitCode ?? 1, out: p.stdout.toString() + p.stderr.toString() };
}

const only = process.argv[2];
const alive: string[] = [];
let total = 0, byTheorem = 0, byObs = 0;
for (const t of T) {
  const keep = readFileSync(t.file, "utf8");
  const cases = JSON.parse(readFileSync(`../spec/contract/${t.obs}`, "utf8")).cases;
  try {
    for (const [name, a, b] of t.mutants) {
      if (only && !name.includes(only)) continue;
      if (!keep.includes(a)) { console.log(`?  ${name}: trecho não encontrado`); alive.push(`${name} (trecho não encontrado)`); continue; }
      total++;
      writeFileSync(t.file, keep.replace(a, b));
      const build = run(["lake", "build"]);
      if (build.code !== 0) {
        if (/unsolved goals|failed|error/.test(build.out) && !/unknown (identifier|constant)|unexpected token/.test(build.out)) { byTheorem++; console.log(`✔  ${name}: um teorema deixa de valer`); }
        else { console.log(`?  ${name}: a troca não compila\n${build.out.slice(0, 400)}`); alive.push(`${name} (não compila)`); }
        continue;
      }
      const o = run(["lake", "exe", "oracle", t.mode, `../spec/contract/${t.obs}`]);
      const m = new Map(o.out.trim().split("\n").filter((l) => l.startsWith("{")).map((l) => { const x = JSON.parse(l); return [x.id, x]; }));
      const diff = cases.filter((k: any) => { const x: any = m.get(k.id); return differs(x, k.code); });
      if (diff.length) { byObs++; console.log(`✔  ${name}: ${diff.length} entradas discordam (primeira ${diff[0].id})`); }
      else { console.log(`✘  ${name}: nenhuma entrada discorda`); alive.push(name); }
    }
  } finally {
    writeFileSync(t.file, keep);
  }
}
run(["lake", "build"]);
let codeTotal = 0, codeCaught = 0;
for (const t of C) {
  const keep = readFileSync(t.file, "utf8");
  const obsPath = `../spec/contract/${t.obs}`;
  const keepObs = readFileSync(obsPath);
  try {
    for (const [name, a, b] of t.mutants) {
      if (only && !name.includes(only)) continue;
      if (!keep.includes(a)) { console.log(`?  ${name}: trecho não encontrado`); alive.push(`${name} (trecho não encontrado)`); continue; }
      codeTotal++;
      writeFileSync(t.file, keep.replace(a, b));
      const g = run(["go", "test", t.pkg, "-run", t.test, "-count=1"], t.dir, { POSSESSIO_WRITE_OBSERVATIONS: "1" });
      if (g.code !== 0) { codeCaught++; console.log(`✔  ${name}: o próprio teste Go falha`); writeFileSync(obsPath, keepObs); continue; }
      const cases = JSON.parse(readFileSync(obsPath, "utf8")).cases;
      const o = run(["lake", "exe", "oracle", t.mode, obsPath]);
      const m = new Map(o.out.trim().split("\n").filter((l) => l.startsWith("{")).map((l) => { const x = JSON.parse(l); return [x.id, x]; }));
      const diff = cases.filter((k: any) => { const x: any = m.get(k.id); return differs(x, k.code); });
      if (diff.length) { codeCaught++; console.log(`✔  ${name}: o modelo discorda do código trocado em ${diff.length} entradas`); }
      else { console.log(`✘  ${name}: o modelo concorda com o código trocado`); alive.push(name); }
      writeFileSync(obsPath, keepObs);
    }
  } finally {
    writeFileSync(t.file, keep);
    writeFileSync(obsPath, keepObs);
  }
}
console.log(`\nNo código: ${codeCaught} de ${codeTotal} trocas pegas pela ligação com o modelo.`);
console.log(`\nNo modelo: ${byTheorem + byObs} de ${total} trocas detectadas (${byObs} por entrada gravada, ${byTheorem} por teorema). Não detectadas:`);
for (const a of alive) console.log("  - " + a);
