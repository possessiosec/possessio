// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDeviceLockRanksAndValidity(t *testing.T) { // BK-O56, BK-O57, BK-O58
	off, ua, always := Policy{Kind: OneToMany}, Policy{Kind: OneToMany, DeviceLock: LockUnderAttack}, Policy{Kind: OneToMany, DeviceLock: LockAlways}
	if off.Locked(true) || ua.Locked(false) || !ua.Locked(true) || !always.Locked(false) {
		t.Fatal("Locked")
	}
	if !Loosens(always, ua) || !Loosens(ua, off) || Loosens(off, always) || Loosens(ua, always) {
		t.Fatal("ordem da regra do aparelho")
	}
	if p := (Policy{Kind: ManyToMany, DeviceLock: LockAlways}).Effective(false); p.Kind != OneToMany {
		t.Fatalf("aparelho preso deixou many_to_many: %v", p.Kind)
	}
	for _, bad := range []Policy{{Kind: "two"}, {Kind: OneToOne, DeviceLock: "sometimes"}, {Kind: OneToOne, Mode: "panic"}, {Kind: OneToOne, MaxPasskeysPerAccount: -1}} {
		if bad.Valid() {
			t.Errorf("válida: %+v", bad)
		}
		if err := CheckPolicyChange(DefaultPolicy(), bad, []Signer{control, local}); !errors.Is(err, ErrPosture) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if !DefaultPolicy().Valid() || DefaultPolicy().Locked(true) {
		t.Fatal("padrão")
	}
}

// Com o aparelho preso, o navegador sem DBSC não chega à aplicação nem abre o fluxo de cadastro (BK-O57).
// ST-850: um aparelho não percorre contas.
func TestDeviceLockRequiresDBSC(t *testing.T) {
	w := loadWorld(t)
	w.run(st("op", "policy", "kind", "one_to_many", "deviceLock", "always", "signers", []any{map[string]any{"role": "control", "kid": "k"}}, "expect", st("ok", true)),
		st("op", "request", "browser", "legacy", "method", "GET", "path", "/account", "expect", st("forwarded", false, "status", 303.0)),
		st("op", "request", "browser", "legacy", "method", "GET", "path", "/.possessio/onboard/start", "expect", st("status", 403.0)))
}

// Liga a regra com sessões abertas: a sem DBSC acaba; a chave com duas contas vai para o engano (BK-O58).
func TestLockSweepOnActivation(t *testing.T) {
	w := loadWorld(t)
	w.run(st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active")),
		st("op", "onboard", "browser", "b2", "login", "brunocosta", "authenticator", "B", "expect", st("result", "active")),
		st("op", "passkey", "browser", "b2", "authenticator", "B", "expect", st("session", true)))
	w.br["legacy"].jar = map[string]string{}
	dbscOff(t, w.eng)
	w.run(st("op", "passkey", "browser", "legacy", "authenticator", "A", "expect", st("status", 200.0, "session", true)))
	if err := w.eng.SetPolicy(Policy{Kind: OneToMany, DeviceLock: LockAlways, DBSC: DBSCOff}, []Signer{control}); err != nil {
		t.Fatal(err)
	}
	if n := len(w.eng.pk); n != 1 {
		t.Fatalf("sessões depois da varredura: %d (a sem DBSC devia acabar)", n)
	}
	links, _ := w.store.DeviceLinks(DeviceID("dbsc:jkt-b2"))
	if len(links) == 0 || links[0].Acct != "" || links[0].Cred == "" {
		t.Fatalf("o aparelho b2 não ficou associado à passkey: %+v", links)
	}
	if !strings.Contains(strings.Join(w.sink.audit, "\n"), "device_lock_on") {
		t.Fatal("sem auditoria")
	}
}

// O desvio vence em 24 h; o operador libera antes (falso positivo); nada disso encaminha antes (BK-O64, BK-O66).
// ST-852, ST-854: o dono sai do desvio; nada é encaminhado.
func TestDiversionExpiresAndOperatorReleases(t *testing.T) {
	w := loadWorld(t)
	w.run(st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active")),
		st("op", "onboard", "browser", "b2", "login", "brunocosta", "authenticator", "B", "expect", st("result", "active")),
		st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("session", true)),
		st("op", "login", "browser", "b1", "login", "brunocosta", "expect", st("divert", true)))
	id := w.lastRes.DivertID
	calls := w.app.calls
	w.run(st("op", "request", "browser", "b1", "method", "GET", "path", "/account", "expect", st("divert", true, "forwarded", false)))
	if w.app.calls != calls {
		t.Fatal("pedido desviado chegou à aplicação")
	}
	if w.eng.ReleaseDiversion("outro", "op-1") {
		t.Fatal("liberou id desconhecido")
	}
	if !w.eng.ReleaseDiversion(id, "op-1") || !strings.Contains(strings.Join(w.sink.audit, "\n"), "operator=op-1") {
		t.Fatal("liberação do operador")
	}
	w.run(st("op", "request", "browser", "b1", "method", "GET", "path", "/account", "expect", st("divert", false)))

	// vence sozinho
	w2 := loadWorld(t)
	w2.run(st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active")),
		st("op", "onboard", "browser", "b2", "login", "brunocosta", "authenticator", "B", "expect", st("result", "active")),
		st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("session", true)),
		st("op", "login", "browser", "b1", "login", "brunocosta", "expect", st("divert", true)),
		st("op", "advance", "seconds", float64((divertFor+time.Minute)/time.Second)),
		st("op", "request", "browser", "b1", "method", "GET", "path", "/account", "expect", st("divert", false)))
	if _, err := w2.eng.Purge(); err != nil || len(w2.eng.diverted) != 0 {
		t.Fatalf("purge: %v %d", err, len(w2.eng.diverted))
	}
}

// O desafio forjado depois do login (S5) leva o aparelho ao engano pela sessão de passkey e pela chave DBSC provada;
// uma chave diferente da sessão não é marcada (BK-O65).
// ST-851: o aparelho suspeito vai ao engano, não a uma recusa visível.
func TestReportSessionDeviceDiverts(t *testing.T) {
	w := loadWorld(t)
	w.run(st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active")),
		st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("session", true)),
		st("op", "login", "browser", "b1", "login", "alicemartins", "expect", st("forwarded", true)))
	h := http.Header{}
	h.Set("Cookie", CookiePK+"="+w.br["b1"].jar[CookiePK])
	w.eng.ReportSessionDevice(S5, h, "jkt-outra", "203.0.113.7")
	if w.eng.diverted[dbscKey("jkt-outra")] != nil || w.eng.diverted[dbscKey("jkt-b1")] != nil {
		t.Fatal("marcou chave que não é a da sessão")
	}
	w2 := loadWorld(t)
	w2.run(st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active")),
		st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("session", true)),
		st("op", "login", "browser", "b1", "login", "alicemartins", "expect", st("forwarded", true)))
	h.Set("Cookie", CookiePK+"="+w2.br["b1"].jar[CookiePK])
	w2.eng.ReportSessionDevice(S5, h, "jkt-b1", "203.0.113.7")
	w2.run(st("op", "request", "browser", "b1", "method", "GET", "path", "/account", "expect", st("divert", true, "forwarded", false)),
		st("op", "signals", "expect", st("includes", []any{"S5"})))
}

// dbscOff desliga o DBSC exigido por padrão, com as duas assinaturas que o afrouxamento pede (BK-O75).
func dbscOff(t *testing.T, e *Engine) {
	t.Helper()
	p := e.Policy()
	p.DBSC = DBSCOff
	if err := e.SetPolicy(p, []Signer{control}); !errors.Is(err, ErrSecondSignature) {
		t.Fatalf("desligar o DBSC com uma assinatura: %v", err)
	}
	if err := e.SetPolicy(p, []Signer{control, local}); err != nil {
		t.Fatal(err)
	}
}

// BK-O59, BK-O67, BK-O68: ligação, presunção e liberações; nova ou mais larga afrouxa, tirar aperta; valores fora
// da faixa recusados. ST-853, ST-857, ST-858, ST-859.
func TestGrantAndBindingLoosening(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	g := Grant{ID: "g1", Passkey: "cred:x", Accounts: 2, Created: now, Until: now.Add(7 * 24 * time.Hour)}
	base := Policy{Kind: OneToMany, DeviceLock: LockAlways, Binding: BindDevice, PresumeDays: 45, Grants: []Grant{g}}
	if !base.Valid() {
		t.Fatal("base inválida")
	}
	wider := g
	wider.Until = now.Add(8 * 24 * time.Hour)
	for name, next := range map[string]Policy{
		"nova":    {Kind: OneToMany, DeviceLock: LockAlways, Binding: BindDevice, PresumeDays: 45, Grants: []Grant{g, {ID: "g2", Device: "dev:y", Accounts: 1, Created: now, Until: now.Add(time.Hour)}}},
		"larga":   {Kind: OneToMany, DeviceLock: LockAlways, Binding: BindDevice, PresumeDays: 45, Grants: []Grant{wider}},
		"ligação": {Kind: OneToMany, DeviceLock: LockAlways, Binding: BindPasskey, PresumeDays: 45, Grants: []Grant{g}},
		"presume": {Kind: OneToMany, DeviceLock: LockAlways, Binding: BindDevice, PresumeDays: 30, Grants: []Grant{g}},
	} {
		if !Loosens(base, next) {
			t.Errorf("%s: não afrouxou", name)
		}
		if err := CheckPolicyChange(base, next, []Signer{control}); !errors.Is(err, ErrSecondSignature) {
			t.Errorf("%s: uma assinatura: %v", name, err)
		}
	}
	if Loosens(base, Policy{Kind: OneToMany, DeviceLock: LockAlways, Binding: BindBoth, PresumeDays: 90}) {
		t.Fatal("tirar a liberação e apertar contou como afrouxar")
	}
	for name, p := range map[string]Policy{
		"90+ dias":    {Grants: []Grant{{ID: "a", Passkey: "c", Accounts: 1, Created: now, Until: now.Add(91 * 24 * time.Hour)}}},
		"sem sujeito": {Grants: []Grant{{ID: "a", Accounts: 1, Created: now, Until: now.Add(time.Hour)}}},
		"sem contas":  {Grants: []Grant{{ID: "a", Passkey: "c", Created: now, Until: now.Add(time.Hour)}}},
		"id repetido": {Grants: []Grant{{ID: "a", Passkey: "c", Accounts: 1, Created: now, Until: now.Add(time.Hour)}, {ID: "a", Passkey: "c", Accounts: 1, Created: now, Until: now.Add(time.Hour)}}},
		"ligação":     {Binding: "x"},
		"presume":     {PresumeDays: 10},
	} {
		p.Kind = OneToMany
		if p.Valid() {
			t.Errorf("%s: aceito", name)
		}
	}
}
