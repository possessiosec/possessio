// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

var t0 = time.Unix(1_800_000_000, 0).UTC()

var (
	control = Signer{Role: RoleControl, Kid: "kid-control"}
	local   = Signer{Role: RoleLocal, Kid: "kid-local"}
)

func TestPostureDefaultsToNormal(t *testing.T) { // BK-O10, OT-01
	st, err := ApplyPosture(PostureState{}, PostureChange{Signers: []Signer{control}}, t0)
	if err != nil || st.Posture != Normal {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestEnterParanoiaOneSignatureLeaveNeedsTwo(t *testing.T) { // BK-O11, OT-03, OT-04
	in := PostureChange{Posture: Paranoia, Owner: "ops", ReviewBy: t0.Add(7 * 24 * time.Hour), Signers: []Signer{control}}
	st, err := ApplyPosture(PostureState{Posture: Normal}, in, t0)
	if err != nil || st.Posture != Paranoia {
		t.Fatalf("entrar: %+v %v", st, err)
	}
	if want := t0.Add(-14 * 24 * time.Hour); !st.EpochStart.Equal(want) {
		t.Fatalf("epoch_start %v, esperado %v (BK-O14)", st.EpochStart, want)
	}
	for _, signers := range [][]Signer{{control}, {local}, {control, control}, {control, {Role: RoleControl, Kid: "kid-2"}}} {
		if _, err := ApplyPosture(st, PostureChange{Posture: Normal, Signers: signers}, t0); !errors.Is(err, ErrSecondSignature) {
			t.Fatalf("sair com %v: %v", signers, err)
		}
	}
	// Bundle sem postura também é sair da paranoia.
	if _, err := ApplyPosture(st, PostureChange{Signers: []Signer{control}}, t0); !errors.Is(err, ErrSecondSignature) {
		t.Fatalf("bundle sem postura com uma assinatura: %v", err)
	}
	out, err := ApplyPosture(st, PostureChange{Posture: Normal, Signers: []Signer{control, local}}, t0)
	if err != nil || out.Posture != Normal {
		t.Fatalf("sair com duas: %+v %v", out, err)
	}
}

func TestParanoiaNeedsOwnerAndReviewWithin30Days(t *testing.T) { // BK-O15
	for _, c := range []PostureChange{
		{Posture: Paranoia, ReviewBy: t0.Add(time.Hour), Signers: []Signer{control}},
		{Posture: Paranoia, Owner: "ops", ReviewBy: t0.Add(31 * 24 * time.Hour), Signers: []Signer{control}},
		{Posture: Paranoia, Owner: "ops", ReviewBy: t0.Add(-time.Hour), Signers: []Signer{control}},
		{Posture: Paranoia, Owner: "ops", ReviewBy: t0.Add(time.Hour)},
		{Posture: "panic", Owner: "ops", ReviewBy: t0.Add(time.Hour), Signers: []Signer{control}},
	} {
		if _, err := ApplyPosture(PostureState{}, c, t0); err == nil {
			t.Errorf("aceitou %+v", c)
		}
	}
}

func TestParanoiaNeverExpiresAndAlarms(t *testing.T) { // BK-O15, OT-06
	st, _ := ApplyPosture(PostureState{}, PostureChange{Posture: Paranoia, Owner: "ops", ReviewBy: t0.Add(24 * time.Hour), Signers: []Signer{control}}, t0)
	later := t0.Add(40 * 24 * time.Hour)
	if st.Posture != Paranoia || len(st.Alarms(later)) != 1 || st.Alarms(later)[0] != AlarmReviewOverdue {
		t.Fatalf("%+v %v", st, st.Alarms(later))
	}
	// Renovar mantém a época e precisa de uma assinatura; baixar o nível do CRS é afrouxar.
	re, err := ApplyPosture(st, PostureChange{Posture: Paranoia, Owner: "ops", ReviewBy: later.Add(time.Hour), Signers: []Signer{control}}, later)
	if err != nil || !re.EpochStart.Equal(st.EpochStart) || len(re.Alarms(later)) != 0 {
		t.Fatalf("renovar: %+v %v", re, err)
	}
	if _, err := ApplyPosture(st, PostureChange{Posture: Paranoia, Owner: "ops", ReviewBy: t0.Add(time.Hour), CRSLevel: 1, Signers: []Signer{control}}, t0); !errors.Is(err, ErrSecondSignature) {
		t.Fatalf("CRS mais baixo: %v", err)
	}
}

func TestRouteModeUnderParanoia(t *testing.T) { // BK-O13, BK-O16, OT-05, OT-07
	p := PostureState{Posture: Paranoia}
	for _, m := range []Mode{ModeOff, ModeMonitor, ModeEnforce} {
		if p.RouteMode(m, false) != ModeEnforce {
			t.Errorf("%s em paranoia", m)
		}
	}
	if p.RouteMode(ModeOff, true) != ModeOff || (PostureState{}).RouteMode(ModeMonitor, false) != ModeMonitor {
		t.Fatal("caminho público ou postura normal mudou o modo")
	}
	ps, err := NewPathSet([]string{"/static/**", "/health"})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{"/static/a.css": true, "/health": true, "/healthz": false, "/static/../admin": false,
		"/static/%2e%2e/admin": false, "/static//x": false, "/account": false, "/static\\x": false, "": false} {
		if ps.Public(path) != want {
			t.Errorf("Public(%q) = %v", path, !want)
		}
	}
}

func TestLoginExtraction(t *testing.T) { // BK-O42, OT-21
	f := LoginField{Name: "username", Fold: true, Trim: true}
	good := map[string]string{
		"username=Carla&password=x":       "carla",
		"password=x&username=+Carla%20":   "carla",
		"username=jos%C3%A9&password=x":   "josé",
		"username=a%40example.com&pw=1&x": "a@example.com",
	}
	for body, want := range good {
		got, err := f.Extract("application/x-www-form-urlencoded", []byte(body), "")
		if err != nil || got != want {
			t.Errorf("%q: %q %v", body, got, err)
		}
	}
	bad := []struct{ ct, body, query string }{
		{"application/x-www-form-urlencoded", "username=a&username=b", ""},
		{"application/x-www-form-urlencoded", "username=a&user%6eame=b", ""},
		{"application/x-www-form-urlencoded", "username=jose%CC%81", ""},     // e + acento combinante (NFD)
		{"application/x-www-form-urlencoded", "username=%E2%84%AAarla", ""},  // sinal Kelvin vira k
		{"application/x-www-form-urlencoded", "username=car%E2%80%8Bla", ""}, // espaço de largura zero
		{"application/x-www-form-urlencoded", "username=%ZZ", ""},            // escape inválido
		{"application/x-www-form-urlencoded", "username=%FF", ""},            // UTF-8 inválido
		{"application/x-www-form-urlencoded", "password=x", ""},              // sem o campo
		{"application/x-www-form-urlencoded", "username=", ""},               // vazio
		{"application/x-www-form-urlencoded", "username=a", "username=b"},    // também na query
		{"application/json", `{"username":"a","username":"b"}`, ""},          // JSON com membro duplicado
		{"multipart/form-data; boundary=x", "--x\r\n", ""},                   // formato não declarado
		{"application/x-www-form-urlencoded", "username=" + strings.Repeat("a", 257), ""},
	}
	for _, c := range bad {
		if _, err := f.Extract(c.ct, []byte(c.body), c.query); !errors.Is(err, ErrAmbiguousLogin) {
			t.Errorf("%q %q: %v", c.body, c.query, err)
		}
	}
	jf := LoginField{Name: "user", Format: FormatJSON}
	if got, err := jf.Extract("application/json; charset=utf-8", []byte(`{"user":"Bob","pass":"x"}`), ""); err != nil || got != "Bob" {
		t.Fatalf("json: %q %v", got, err)
	}
}

func TestPseudonymIsKeyedAndStable(t *testing.T) { // BK-O81
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	a, b := Pseudonym(k1, "carla"), Pseudonym(k1, "carla")
	if a != b || a == Pseudonym(k2, "carla") || strings.Contains(a, "carla") || !strings.HasPrefix(a, "acct:") {
		t.Fatalf("%q %q", a, b)
	}
}

func TestCodes(t *testing.T) { // BK-O30, OT-16
	now := t0
	c := NewCodes(bytes.Repeat([]byte{3}, 32), func() time.Time { return now }, nil)
	code, err := c.Issue("onb-1", "jkt-1")
	if err != nil || len(code) != 8 || strings.Trim(code, "0123456789") != "" {
		t.Fatalf("%q %v", code, err)
	}
	if c.Verify("onb-1", "jkt-2", code) != CodeMismatch {
		t.Fatal("outra chave DBSC")
	}
	if c.Verify("onb-1", "jkt-1", code) != CodeOK || c.Verify("onb-1", "jkt-1", code) != CodeUsed {
		t.Fatal("uso único")
	}
	code, _ = c.Issue("onb-2", "jkt-1")
	now = now.Add(10*time.Minute + time.Second)
	if c.Verify("onb-2", "jkt-1", code) != CodeExpired {
		t.Fatal("expira em 10 min")
	}
	now = t0
	code, _ = c.Issue("onb-3", "jkt-1")
	wrong := "00000000"
	if code == wrong {
		wrong = "11111111"
	}
	for i := 0; i < 5; i++ {
		if r := c.Verify("onb-3", "jkt-1", wrong); r != CodeWrong {
			t.Fatalf("tentativa %d: %v", i+1, r)
		}
	}
	if c.Verify("onb-3", "jkt-1", wrong) != CodeEnded || c.Verify("onb-3", "jkt-1", code) != CodeEnded {
		t.Fatal("a sexta tentativa encerra, e o código certo não volta a valer")
	}
	if strings.Contains(c.dump(), code) {
		t.Fatal("código guardado em claro")
	}
}

func TestLimiter(t *testing.T) { // BK-O35
	l := NewLimiter()
	hour, day := Window{N: 3, Per: time.Hour}, Window{N: 10, Per: 24 * time.Hour}
	now := t0
	for i := 0; i < 3; i++ {
		if !l.Take("dest", now, hour, day) {
			t.Fatal(i)
		}
	}
	if l.Take("dest", now, hour, day) {
		t.Fatal("quarto na mesma hora")
	}
	sent := 3
	for h := 1; h < 24; h++ {
		if l.Take("dest", now.Add(time.Duration(h)*time.Hour+time.Second), hour, day) {
			sent++
		}
	}
	if sent != 10 {
		t.Fatalf("enviou %d no dia", sent)
	}
}

func TestCorrelationPolicy(t *testing.T) { // BK-O50..O52, OT-22, OT-23
	edges := []Edge{{Cred: "c1", Acct: "A", Status: EdgeActive}}
	p := DefaultPolicy()
	if p.Evaluate(edges, "c1", "A") != LinkAllowed || p.Evaluate(edges, "c1", "B") != LinkViolation {
		t.Fatal("one_to_many")
	}
	m := Policy{Kind: ManyToMany, MaxPasskeysPerAccount: 5, MaxAccountsPerPasskey: 3, Groups: map[string]string{"A": "g", "B": "g", "D": "g", "E": "g"}}
	if m.Evaluate(edges, "c1", "B") != LinkPending || m.Evaluate(edges, "c1", "C") != LinkViolation {
		t.Fatal("many_to_many dentro e fora do grupo")
	}
	full := append(edges, Edge{Cred: "c1", Acct: "B", Status: EdgeActive}, Edge{Cred: "c1", Acct: "D", Status: EdgeActive})
	if m.Evaluate(full, "c1", "E") != LinkViolation {
		t.Fatal("teto k")
	}
	if m.Evaluate([]Edge{{Cred: "c1", Acct: "B", Status: EdgePending}, edges[0]}, "c1", "B") != LinkPending {
		t.Fatal("aresta pendente continua pendente")
	}
	if p.Evaluate(nil, "c9", "A") != LinkViolation {
		t.Fatal("passkey sem aresta")
	}
}

func TestPolicyLooseningNeedsSecondSignature(t *testing.T) { // BK-O51, OT-24
	old := DefaultPolicy()
	looser := []Policy{
		{Kind: ManyToMany, MaxPasskeysPerAccount: 5, MaxAccountsPerPasskey: 3},
		{Kind: OneToMany, MaxPasskeysPerAccount: 6},
		{Kind: OneToMany, MaxPasskeysPerAccount: 5, Groups: map[string]string{"A": "g"}},
	}
	for _, n := range looser {
		if err := CheckPolicyChange(old, n, []Signer{control}); !errors.Is(err, ErrSecondSignature) {
			t.Errorf("%+v: %v", n, err)
		}
		if err := CheckPolicyChange(old, n, []Signer{control, local}); err != nil {
			t.Errorf("%+v com duas: %v", n, err)
		}
	}
	if err := CheckPolicyChange(old, Policy{Kind: OneToOne, MaxPasskeysPerAccount: 1}, []Signer{control}); err != nil {
		t.Fatalf("apertar com uma: %v", err)
	}
}

func TestTruncateSource(t *testing.T) { // BK-O81
	for in, want := range map[string]string{"203.0.113.77": "203.0.113.0/24", "2001:db8:1:2:3::9": "2001:db8:1::/48", "x": ""} {
		if got := TruncateSource(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
