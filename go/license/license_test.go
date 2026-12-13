// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
)

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func claims(tier string, feat ...string) Claims {
	return Claims{ID: "lic-1", Customer: "acme", Tier: tier, Issued: t0.Add(-time.Hour), NotBefore: t0.Add(-time.Hour),
		Expires: t0.Add(90 * 24 * time.Hour), MaxApps: 2, MaxDevices: 1000, Features: feat}
}

func issue(t *testing.T, k *ecdsa.PrivateKey, c Claims) string {
	t.Helper()
	s, err := Issue(k, c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func roots(t *testing.T, ks ...*ecdsa.PrivateKey) *Roots {
	t.Helper()
	var pubs []*ecdsa.PublicKey
	for _, k := range ks {
		pubs = append(pubs, &k.PublicKey)
	}
	r, err := RootsOf(pubs...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// BK-LC02..LC05; ST-551, ST-558 (token forjado, malformado ou grande demais)
func TestVerifyRoundTripAndRefusals(t *testing.T) {
	k, other := key(t), key(t)
	r := roots(t, k)
	tok := issue(t, k, claims(TierPaid, "feed", "updates"))
	l, err := Verify(tok, r)
	if err != nil || l.ID != "lic-1" || l.Customer != "acme" || !l.Has("feed") || l.Has("sla") || l.MaxDevices != 1000 {
		t.Fatalf("roundtrip: %v %+v", err, l)
	}
	p := strings.Split(tok, ".")
	forged := strings.Replace(string(mustB64(t, p[1])), `"devices":1000`, `"devices":9000000`, 1)
	cases := map[string]struct{ tok, want string }{
		"vazio":             {"", ReasonMalformed},
		"duas partes":       {p[0] + "." + p[1], ReasonMalformed},
		"payload trocado":   {p[0] + "." + b64.EncodeToString([]byte(forged)) + "." + p[2], ReasonSignature},
		"outra raiz":        {issue(t, other, claims(TierPaid)), ReasonUnknownRoot},
		"grande demais":     {strings.Repeat("a", MaxTokenBytes+1), ReasonMalformed},
		"alg none":          {b64.EncodeToString([]byte(`{"alg":"none","kid":"x","typ":"possessio-license+jwt"}`)) + "." + p[1] + "." + p[2], ReasonMalformed},
		"typ errado":        {signed(t, k, `{"alg":"ES256","kid":"%s","typ":"JWT"}`, string(mustB64(t, p[1]))), ReasonMalformed},
		"não canônico":      {signed(t, k, "", " "+string(mustB64(t, p[1]))), ReasonSchema},
		"membro a mais":     {signed(t, k, "", strings.Replace(string(mustB64(t, p[1])), `{"exp"`, `{"admin":true,"exp"`, 1)), ReasonSchema},
		"grátis com feed":   {issue(t, k, claims(TierFree, "feed")), ReasonSchema},
		"limite zero":       {issue(t, k, Claims{ID: "l", Customer: "c", Tier: TierFree, Issued: t0, NotBefore: t0, Expires: t0.Add(time.Hour), MaxApps: 0, MaxDevices: 1}), ReasonSchema},
		"exp antes de nbf":  {issue(t, k, Claims{ID: "l", Customer: "c", Tier: TierFree, Issued: t0, NotBefore: t0, Expires: t0, MaxApps: 1, MaxDevices: 1}), ReasonSchema},
		"serviço inventado": {issue(t, k, claims(TierPaid, "unlimited")), ReasonSchema},
	}
	for name, c := range cases {
		if _, err := Verify(c.tok, r); ReasonOf(err) != c.want || err == nil {
			t.Errorf("%s: %v, quero %s", name, err, c.want)
		}
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signed assina header (com %s = kid) e payload crus com k, para testar o esquema por trás de uma assinatura boa.
func signed(t *testing.T, k *ecdsa.PrivateKey, header, payload string) string {
	t.Helper()
	jwk, _ := PublicJWK(&k.PublicKey)
	r := roots(t, k)
	var kid string
	for id := range r.keys {
		kid = id
	}
	_ = jwk
	if header == "" {
		header = `{"alg":"ES256","kid":"%s","typ":"possessio-license+jwt"}`
	}
	in := b64.EncodeToString([]byte(fmt.Sprintf(header, kid))) + "." + b64.EncodeToString([]byte(payload))
	d := sha256.Sum256([]byte(in))
	rr, ss, err := ecdsa.Sign(rand.Reader, k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	rr.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return in + "." + b64.EncodeToString(sig)
}

// BK-LC10, LC11, LC23; ST-559 (folga do limite)
func TestEvaluate(t *testing.T) {
	k := key(t)
	r := roots(t, k)
	paid, _ := Verify(issue(t, k, claims(TierPaid, "feed")), r)
	free, _ := Verify(issue(t, k, claims(TierFree)), r)
	u := Usage{Devices: 100, Apps: 1}
	check := func(name string, e Evaluation, status string, entitled bool, warn string) {
		t.Helper()
		if e.Status != status || e.Entitled != entitled {
			t.Errorf("%s: %s/%v, quero %s/%v", name, e.Status, e.Entitled, status, entitled)
		}
		if warn != "" && !strings.Contains(strings.Join(e.Warnings, ","), warn) {
			t.Errorf("%s: sem aviso %s em %v", name, warn, e.Warnings)
		}
	}
	check("sem token", Evaluate(nil, "", u, t0), StatusUnregistered, false, "license.unregistered")
	check("token recusado", Evaluate(nil, ReasonSignature, u, t0), StatusInvalid, false, "license.invalid")
	check("pago válido", Evaluate(paid, "", u, t0), StatusValid, true, "")
	check("grátis válido", Evaluate(free, "", u, t0), StatusValid, false, "")
	check("antes do nbf", Evaluate(paid, "", u, t0.Add(-2*time.Hour)), StatusNotYetValid, false, "license.not_yet_valid")
	check("vencido", Evaluate(paid, "", u, paid.Expires), StatusExpired, false, "license.expired")
	check("vencendo", Evaluate(paid, "", u, paid.Expires.Add(-time.Hour)), StatusValid, true, "license.expiring")
	check("dentro da folga", Evaluate(paid, "", Usage{Devices: 1020, Apps: 2}, t0), StatusValid, true, "")
	check("aparelhos acima", Evaluate(paid, "", Usage{Devices: 1021, Apps: 2}, t0), StatusOverLimit, false, "license.over_limit")
	check("apps acima", Evaluate(paid, "", Usage{Devices: 1, Apps: 3}, t0), StatusOverLimit, false, "license.over_limit")
}

func hash(i uint64) uint64 {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], i)
	d := sha256.Sum256(b[:])
	return binary.BigEndian.Uint64(d[:8])
}

// BK-LC21, LC22; ST-559 (erro da estimativa)
func TestHLLAccuracyAndMerge(t *testing.T) {
	for _, n := range []uint64{1, 10, 1000, 10000, 50000, 160000, 400000, 1000000} {
		h := NewHLL()
		for i := uint64(0); i < n; i++ {
			h.AddHash(hash(i))
			h.AddHash(hash(i)) // repetir não conta
		}
		got := h.Estimate()
		if rel := math.Abs(float64(got)-float64(n)) / float64(n); rel > 0.02 {
			t.Errorf("n=%d: estimativa %d (erro %.2f%%)", n, got, rel*100)
		}
	}
	a, b, all := NewHLL(), NewHLL(), NewHLL()
	for i := uint64(0); i < 30000; i++ {
		all.AddHash(hash(i))
		if i%2 == 0 {
			a.AddHash(hash(i))
		}
		if i%3 == 0 || i%2 == 1 {
			b.AddHash(hash(i))
		}
	}
	a.Merge(b)
	if string(a.Bytes()) != string(all.Bytes()) {
		t.Fatal("merge de réplicas não é a união")
	}
	if _, err := HLLFromBytes(make([]byte, 10)); err == nil {
		t.Fatal("tamanho errado aceito")
	}
	bad := make([]byte, registers)
	bad[0] = 200
	if _, err := HLLFromBytes(bad); err == nil {
		t.Fatal("registrador fora da faixa aceito")
	}
}

func rec(at time.Time, decision, reason, jkt, x5t, dev, route string) gate.DecisionRecord {
	return gate.DecisionRecord{At: at, Decision: decision, Reason: reason, JKT: jkt, X5t: x5t, DeviceID: dev, Route: route}
}

func origins(id string) string {
	return map[string]string{"a": "https://api.example.test", "b": "https://api.example.test", "c": "https://web.example.test"}[id]
}

// BK-LC20, LC24; ST-557 (só conta passagem conferida)
func TestMeterCountsOnlyVerifiedPasses(t *testing.T) {
	now := t0
	m := NewMeter("lic-1", origins, func() time.Time { return now })
	m.Record(rec(now, "allow", "", "k1", "", "", "a"))
	m.Record(rec(now, "allow", "", "k1", "", "d1", "b"))       // mesma chave, outra rota da mesma origem
	m.Record(rec(now, "monitor-allow", "", "", "x1", "", "c")) // mTLS sem DPoP
	m.Record(rec(now, "allow", "", "", "", "d2", "a"))         // só aparelho registrado
	m.Record(rec(now, "deny", "proof.BAD", "k9", "", "", "a"))
	m.Record(rec(now, "monitor-allow", "token.EXPIRED", "k8", "", "", "a")) // passou em monitor com falha: não conta
	m.Record(rec(now, "challenge", "", "k7", "", "", "a"))
	m.Record(rec(now, "allow", "", "", "", "", "a")) // sem chave
	u := m.Current().Usage()
	if u.Devices != 3 || u.Apps != 2 {
		t.Fatalf("uso %+v, quero 3 aparelhos e 2 aplicações", u)
	}
	// virada do mês fecha o anterior; registro atrasado não reabre
	next := time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC)
	m.Record(rec(next, "allow", "", "k1", "", "", "a"))
	m.Record(rec(t0, "allow", "", "k5", "", "", "a"))
	closed := m.TakeClosed()
	if len(closed) != 1 || closed[0].Month != "2026-12" || closed[0].Usage().Devices != 3 {
		t.Fatalf("mês fechado: %+v", closed)
	}
	if c := m.Current(); c.Month != "2027-01" || c.Usage().Devices != 1 {
		t.Fatalf("mês novo: %+v", c.Usage())
	}
	if len(m.TakeClosed()) != 0 {
		t.Fatal("mês fechado entregue duas vezes")
	}
}

// BK-LC24; ST-554, ST-555, ST-558: o mesmo aparelho em outra licença ou outro mês cai em outro registrador com outra probabilidade; o
// estado não guarda o identificador.
func TestMeterStateHoldsNoIdentifier(t *testing.T) {
	m := NewMeter("lic-1", origins, func() time.Time { return t0 })
	m.Record(rec(t0, "allow", "", "jkt-secreto", "", "", "a"))
	s := m.Current()
	js := string(s.JSON())
	if strings.Contains(js, "jkt-secreto") || strings.Contains(js, "k1") {
		t.Fatal("identificador no estado")
	}
	back, ok := ParseSnapshot(s.JSON())
	if !ok || back.Month != s.Month || string(back.Registers) != string(s.Registers) {
		t.Fatal("estado não volta")
	}
	m2 := NewMeter("lic-1", origins, func() time.Time { return t0 })
	if !m2.Restore(back) || m2.Current().Usage().Devices != 1 {
		t.Fatal("restore do mesmo mês falhou")
	}
	m3 := NewMeter("lic-2", origins, func() time.Time { return t0 })
	if m3.Restore(back) {
		t.Fatal("restore de outra licença aceito")
	}
	for _, bad := range []string{`{}`, `{"v":2}`, strings.Replace(js, `"v":1`, `"v":1,"x":1`, 1)} {
		if _, ok := ParseSnapshot([]byte(bad)); ok {
			t.Errorf("estado fora do esquema aceito: %s", bad)
		}
	}
}

type fetcher struct{ b []byte }

func (f *fetcher) Fetch(context.Context) ([]byte, error) { return f.b, nil }

type pusher struct {
	bodies [][]byte
	fail   bool
}

func (p *pusher) Push(_ context.Context, b []byte) error {
	if p.fail {
		return errors.New("fora do ar")
	}
	p.bodies = append(p.bodies, b)
	return nil
}

type sink struct{ kinds []string }

func (s *sink) Event(kind string, _ map[string]string) { s.kinds = append(s.kinds, kind) }

// BK-LC12, LC13, LC30..LC33; ST-553 (rollback), ST-554 (relatório sem identificador), ST-560 (mês reenviado)
func TestManagerInstallRenewReport(t *testing.T) {
	k := key(t)
	r := roots(t, k)
	dir := t.TempDir()
	now := t0
	f, p, sk := &fetcher{}, &pusher{}, &sink{}
	m := NewManager(Options{Roots: r, StateDir: dir, Renew: f, Report: p, Sink: sk, Origin: origins,
		Clock: func() time.Time { return now }, Gate: "acme"})
	if e := m.Tick(context.Background()); e.Status != StatusUnregistered {
		t.Fatalf("sem token: %s", e.Status)
	}
	// ativação manual por arquivo
	tokPath := filepath.Join(t.TempDir(), "t.jws")
	if err := os.WriteFile(tokPath, []byte(issue(t, k, claims(TierPaid, "feed"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.LoadTokenFile(tokPath); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, tokenFile)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("token gravado: %v %v", err, st)
	}
	// renovação pelo canal do sync: mais nova entra; outro cliente e mais antiga não
	newer := claims(TierPaid, "feed", "updates")
	newer.Issued, newer.NotBefore, newer.Expires = t0, t0, t0.Add(400*24*time.Hour)
	f.b = []byte(issue(t, k, newer))
	m.Tick(context.Background())
	if l := m.lic; l == nil || !l.Has("updates") {
		t.Fatal("renovação não entrou")
	}
	older := claims(TierPaid)
	older.Issued, older.NotBefore = t0.Add(-48*time.Hour), t0.Add(-48*time.Hour)
	if err := m.Install(issue(t, k, older)); ReasonOf(err) != ReasonRollback {
		t.Fatalf("rollback: %v", err)
	}
	stranger := claims(TierPaid)
	stranger.Customer, stranger.Issued, stranger.NotBefore = "outro", t0.Add(time.Hour), t0.Add(time.Hour)
	if err := m.Install(issue(t, k, stranger)); ReasonOf(err) != ReasonCustomer {
		t.Fatalf("outro cliente: %v", err)
	}
	f.b = []byte("lixo")
	m.Tick(context.Background())
	if m.lic == nil || !m.lic.Has("updates") || !strings.Contains(strings.Join(sk.kinds, ","), "license.renew_refused") {
		t.Fatal("token ruim derrubou o token em vigor ou não avisou")
	}
	// uso e relatório: nada de origem nem chave em claro
	m.Meter().Record(rec(now, "allow", "", "jkt-a", "", "", "a"))
	m.Meter().Record(rec(now, "allow", "", "jkt-b", "", "", "c"))
	p.bodies = nil
	e := m.Tick(context.Background())
	if e.Status != StatusValid || !e.Entitled {
		t.Fatalf("estado: %+v", e)
	}
	last := string(p.bodies[len(p.bodies)-1])
	if !strings.Contains(last, `"devices":2`) || !strings.Contains(last, `"apps":2`) || strings.Contains(last, "example.test") ||
		strings.Contains(last, "jkt-") || !strings.Contains(last, `"final":false`) {
		t.Fatalf("relatório: %s", last)
	}
	// reinício: token e uso voltam do disco
	m2 := NewManager(Options{Roots: r, StateDir: dir, Origin: origins, Clock: func() time.Time { return now }})
	if e := m2.Evaluate(); e.Status != StatusValid || m2.Meter().Current().Usage().Devices != 2 {
		t.Fatalf("depois do reinício: %+v", e)
	}
	// mês encerrado que não saiu fica para o próximo ciclo
	now = time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	p.fail = true
	m.Tick(context.Background())
	p.fail = false
	p.bodies = nil
	m.Tick(context.Background())
	if len(p.bodies) < 2 || !strings.Contains(string(p.bodies[0]), `"final":true`) || !strings.Contains(string(p.bodies[0]), `"month":"2026-12"`) {
		t.Fatalf("mês fechado não reenviado: %d corpos", len(p.bodies))
	}
}

// BK-LC01; ST-550: a licença não alcança o gate. O pacote gate não importa este, e nenhuma função daqui recebe *gate.Gate.
func TestLicenseCannotReachTheGate(t *testing.T) {
	fs := token.NewFileSet()
	pkgs, err := filepath.Glob("../gate/*.go")
	if err != nil || len(pkgs) == 0 {
		t.Fatal("sem fontes do gate")
	}
	for _, f := range pkgs {
		af, err := parser.ParseFile(fs, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if strings.Contains(im.Path.Value, "/go/license") {
				t.Fatalf("%s importa a licença", f)
			}
		}
	}
	pkg, err := os.OpenRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pkg.Close(); err != nil {
			t.Error(err)
		}
	})
	own, _ := filepath.Glob("*.go")
	for _, f := range own {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := pkg.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "*gate.Gate") || strings.Contains(string(b), "gate.Options") {
			t.Fatalf("%s alcança o gate", f)
		}
	}
}

func TestEmbeddedRoots(t *testing.T) {
	r, err := EmbeddedRoots()
	if err != nil {
		t.Fatal(err)
	}
	// sem raiz de produção na árvore: token nenhum é aceito, e o gate fica sem registro
	if _, err := Verify(issue(t, key(t), claims(TierPaid)), r); ReasonOf(err) != ReasonUnknownRoot {
		t.Fatalf("raiz embutida aceitou token de teste: %v", err)
	}
	k := key(t)
	jwk, _ := PublicJWK(&k.PublicKey)
	text := fmt.Sprintf(`{"keys":[{"kty":"EC","crv":"P-256","x":"%s","y":"%s"}]}`, jwk["x"], jwk["y"])
	rr, err := ParseRoots(text)
	if err != nil || rr.Len() != 1 {
		t.Fatalf("raiz: %v", err)
	}
	if _, err := Verify(issue(t, k, claims(TierFree)), rr); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"keys":[{"kty":"RSA","n":"x","e":"AQAB"}]}`, `{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b","kid":"z"}]}`, `{"keys":[],"x":1}`} {
		if _, err := ParseRoots(bad); err == nil {
			t.Errorf("raiz ruim aceita: %s", bad)
		}
	}
}

// rankOf: valores conhecidos nas pontas (o clamp do G115 não muda o resultado; o máximo possível é 65).
func TestHLLRankKnownValues(t *testing.T) {
	for _, c := range []struct {
		w    uint64
		want uint8
	}{{0, 65}, {1 << 63, 1}, {1, 64}, {1 << 62, 2}} {
		if got := rankOf(c.w); got != c.want {
			t.Errorf("rankOf(%#x) = %d, esperava %d", c.w, got, c.want)
		}
	}
}
