// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ssfrecv

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

const (
	tIss  = "https://idp.example.com"
	tAud  = "https://gate.example.com/ssf"
	tTIss = "https://idp.example.com/tokens"
)

type fix struct {
	k   *ecdsa.PrivateKey
	now time.Time
	r   *Receiver
	st  *MemoryStore
	n   int
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newFix(t *testing.T) *fix {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fix{k: k, now: time.Unix(1_800_000_000, 0)}
	raw, err := k.PublicKey.Bytes() // 0x04 || X || Y, 32 bytes cada na P-256
	if err != nil {
		t.Fatal(err)
	}
	x, y := raw[1:33], raw[33:65]
	jwks := fmt.Sprintf(`{"keys":[{"kty":"EC","crv":"P-256","kid":"t1","alg":"ES256","x":"%s","y":"%s"}]}`, b64(x), b64(y))
	clock := func() time.Time { return f.now }
	keys := server.NewJwksResolver(func() (string, error) { return jwks, nil }, time.Minute, clock)
	f.st = NewMemoryStore(clock)
	f.r = NewReceiver(Config{Issuer: tIss, Audience: tAud, Keys: keys, SubjectIssuer: tTIss, Retain: time.Hour, MaxAge: time.Hour, Skew: time.Minute, Clock: clock}, f.st)
	return f
}

func (f *fix) sign(header, claims map[string]any) string {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	in := b64(hb) + "." + b64(cb)
	h := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, f.k, h[:])
	return in + "." + b64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func (f *fix) set(event string, body map[string]any, sub any, mod func(h, c map[string]any)) string {
	f.n++
	if body == nil {
		body = map[string]any{}
	}
	h := map[string]any{"alg": "ES256", "kid": "t1", "typ": "secevent+jwt"}
	c := map[string]any{"iss": tIss, "aud": tAud, "iat": f.now.Unix(), "jti": fmt.Sprintf("set-%d", f.n), "sub_id": sub, "events": map[string]any{event: body}}
	if mod != nil {
		mod(h, c)
	}
	return f.sign(h, c)
}

func user(sub string) map[string]any {
	return map[string]any{"format": "iss_sub", "iss": tTIss, "sub": sub}
}

func (f *fix) revoked(sub, sid string, iat int64) string {
	r, err := f.r.Revoked(tTIss, sub, sid, iat, true)
	if err != nil {
		panic(err)
	}
	return r
}

// BK-RV04, BK-RV10: session-revoked do CAEP sem sessão corta todo token do sujeito emitido até o evento; o
// emitido depois vale (ST-890).
func TestSessionRevokedCutsOlderTokens(t *testing.T) {
	f := newFix(t)
	ev := f.now.Unix() - 30
	if _, err := f.r.Process(f.set(CAEP+"session-revoked", map[string]any{"event_timestamp": ev}, user("alice"), nil)); err != nil {
		t.Fatal(err)
	}
	if got := f.revoked("alice", "", ev-1); got != "REVOKED" {
		t.Fatalf("token anterior: %q", got)
	}
	if got := f.revoked("alice", "", ev); got != "REVOKED" {
		t.Fatalf("token do mesmo segundo: %q", got)
	}
	if got := f.revoked("alice", "", ev+1); got != "" {
		t.Fatalf("token posterior: %q", got)
	}
	if got := f.revoked("bob", "", ev-1); got != "" {
		t.Fatalf("outro sujeito: %q", got)
	}
	if r, _ := f.r.Revoked(tTIss, "alice", "", 0, false); r != "REVOKED" {
		t.Fatalf("token sem iat diante de corte: %q", r)
	}
	if r, _ := f.r.Revoked("https://outro", "alice", "", ev-1, true); r != "" {
		t.Fatalf("mesmo sub de outro emissor: %q", r)
	}
}

// BK-RV04: sessão do sujeito complexo derruba só os tokens com aquele sid.
func TestComplexSessionRevokesOnlyThatSession(t *testing.T) {
	f := newFix(t)
	sub := map[string]any{"format": "complex", "user": user("alice"), "session": map[string]any{"format": "opaque", "id": "s-1"}}
	out, err := f.r.Process(f.set(CAEP+"session-revoked", nil, sub, nil))
	if err != nil || out.Actions[0] != "session" {
		t.Fatalf("%v %+v", err, out)
	}
	if got := f.revoked("alice", "s-1", f.now.Unix()-5); got != "SESSION" {
		t.Fatalf("sessão marcada: %q", got)
	}
	if got := f.revoked("alice", "s-2", f.now.Unix()-5); got != "" {
		t.Fatalf("outra sessão: %q", got)
	}
}

// BK-RV05, BK-RV07: account-disabled bloqueia até account-enabled; evento atrasado nunca desfaz um mais novo (ST-891).
func TestAccountDisableEnableOrder(t *testing.T) {
	f := newFix(t)
	t0 := f.now.Unix()
	enable := f.set(RISC+"account-enabled", map[string]any{"event_timestamp": t0 - 10}, user("alice"), nil)
	disable := f.set(RISC+"account-disabled", map[string]any{"event_timestamp": t0 - 20, "reason": "hijacking"}, user("alice"), nil)
	if _, err := f.r.Process(enable); err != nil {
		t.Fatal(err)
	}
	if _, err := f.r.Process(disable); err != nil {
		t.Fatal(err)
	}
	if got := f.revoked("alice", "", t0-5); got != "" {
		t.Fatalf("disable atrasado reabriu bloqueio: %q", got)
	}
	if got := f.revoked("alice", "", t0-25); got != "REVOKED" {
		t.Fatalf("token anterior ao disable continua morto: %q", got)
	}
	if _, err := f.r.Process(f.set(RISC+"account-purged", map[string]any{"event_timestamp": t0}, user("alice"), nil)); err != nil {
		t.Fatal(err)
	}
	if got := f.revoked("alice", "", t0+100); got != "BLOCKED" {
		t.Fatalf("conta removida: %q", got)
	}
}

// BK-RV05: tabela de eventos que cortam e dos que só ficam registrados.
func TestEventTable(t *testing.T) {
	cases := []struct {
		uri  string
		body map[string]any
		want string
	}{
		{CAEP + "token-claims-change", map[string]any{"claims": map[string]any{"role": "x"}}, "cut"},
		{CAEP + "credential-change", map[string]any{"credential_type": "fido2-platform", "change_type": "revoke"}, "cut"},
		{CAEP + "credential-change", map[string]any{"credential_type": "password", "change_type": "create"}, "none"},
		{CAEP + "assurance-level-change", map[string]any{"namespace": "NIST-AAL", "current_level": "nist-aal1", "change_direction": "decrease"}, "cut"},
		{CAEP + "assurance-level-change", map[string]any{"namespace": "NIST-AAL", "current_level": "nist-aal3", "change_direction": "increase"}, "none"},
		{CAEP + "device-compliance-change", map[string]any{"previous_status": "compliant", "current_status": "not-compliant"}, "cut"},
		{CAEP + "risk-level-change", map[string]any{"principal": "USER", "current_level": "HIGH"}, "none"},
		{RISC + "credential-compromise", map[string]any{"credential_type": "password"}, "cut"},
		{RISC + "account-credential-change-required", nil, "cut"},
		{RISC + "sessions-revoked", nil, "cut"},
		{RISC + "identifier-changed", nil, "none"},
		{SSF + "verification", map[string]any{"state": "abc"}, "none"},
		{"https://example.com/proprietary", nil, "none"},
	}
	for _, c := range cases {
		f := newFix(t)
		out, err := f.r.Process(f.set(c.uri, c.body, user("alice"), nil))
		if err != nil || out.Actions[0] != c.want {
			t.Errorf("%s: %v %+v", c.uri, err, out)
		}
	}
}

// BK-RV01: SET fora do perfil SSF é recusado com o código do RFC 8935, e a recusa não queima o jti. SET forjado ou de
// outro emissor nunca bloqueia conta (ST-898).
func TestRejections(t *testing.T) {
	f := newFix(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cases := []struct {
		name string
		mod  func(h, c map[string]any)
		code string
	}{
		{"typ", func(h, c map[string]any) { h["typ"] = "JWT" }, "invalid_request"},
		{"iss", func(h, c map[string]any) { c["iss"] = "https://evil" }, "invalid_issuer"},
		{"aud", func(h, c map[string]any) { c["aud"] = "https://other" }, "invalid_audience"},
		{"sub", func(h, c map[string]any) { c["sub"] = "alice" }, "invalid_request"},
		{"exp", func(h, c map[string]any) { c["exp"] = f.now.Unix() + 60 }, "invalid_request"},
		{"old", func(h, c map[string]any) { c["iat"] = f.now.Unix() - 7200 }, "invalid_request"},
		{"future", func(h, c map[string]any) { c["iat"] = f.now.Unix() + 600 }, "invalid_request"},
		{"jti", func(h, c map[string]any) { delete(c, "jti") }, "invalid_request"},
		{"kid", func(h, c map[string]any) { h["kid"] = "nope" }, "invalid_key"},
		{"alg", func(h, c map[string]any) { h["alg"] = "HS256" }, "invalid_request"},
		{"nosub", func(h, c map[string]any) { delete(c, "sub_id") }, "invalid_request"},
	}
	for _, c := range cases {
		_, err := f.r.Process(f.set(CAEP+"session-revoked", nil, user("alice"), c.mod))
		var se *Error
		if !errors.As(err, &se) || se.Code != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	good := f.set(CAEP+"session-revoked", nil, user("alice"), nil)
	parts := strings.Split(good, ".")
	k := f.k
	f.k = other
	forged := f.set(CAEP+"session-revoked", nil, user("alice"), nil)
	f.k = k
	fp := strings.Split(forged, ".")
	_, err := f.r.Process(parts[0] + "." + parts[1] + "." + fp[2])
	var se *Error
	if !errors.As(err, &se) || se.Code != "authentication_failed" {
		t.Fatalf("assinatura trocada: %v", err)
	}
	if got := f.revoked("alice", "", f.now.Unix()-1); got != "" {
		t.Fatalf("recusa aplicou marca: %q", got)
	}
}

// BK-RV06: SET repetido é aceito sem reaplicar (ST-893).
func TestDuplicateSET(t *testing.T) {
	f := newFix(t)
	s := f.set(RISC+"account-disabled", nil, user("alice"), nil)
	if _, err := f.r.Process(s); err != nil {
		t.Fatal(err)
	}
	_, _ = f.r.Process(f.set(RISC+"account-enabled", map[string]any{"event_timestamp": f.now.Unix() + 0}, user("alice"), func(h, c map[string]any) {}))
	f.now = f.now.Add(time.Second)
	out, err := f.r.Process(s)
	if err != nil || !out.Duplicate {
		t.Fatalf("%v %+v", err, out)
	}
	if got := f.revoked("alice", "", f.now.Unix()+5); got != "" {
		t.Fatalf("replay do disable reaplicou bloqueio: %q", got)
	}
}

// BK-RV04, BK-RV08: sujeito opaque usa o emissor dos tokens; e-mail é aceito e não casado; o sub nunca sai em claro.
func TestSubjectFormats(t *testing.T) {
	f := newFix(t)
	if _, err := f.r.Process(f.set(CAEP+"session-revoked", nil, map[string]any{"format": "opaque", "id": "alice"}, nil)); err != nil {
		t.Fatal(err)
	}
	if got := f.revoked("alice", "", f.now.Unix()-1); got != "REVOKED" {
		t.Fatalf("opaque: %q", got)
	}
	out, err := f.r.Process(f.set(CAEP+"session-revoked", nil, map[string]any{"format": "email", "email": "a@example.com"}, nil))
	if err != nil || out.Actions[0] != "none" || out.Note == "" {
		t.Fatalf("email: %v %+v", err, out)
	}
	if strings.Contains(fmt.Sprint(out), "alice") {
		t.Fatal("sub em claro no resultado")
	}
}

type downStore struct{ *MemoryStore }

func (downStore) FirstSET(string, time.Duration) (bool, error) { return false, errors.New("down") }

// BK-RV02: push responde 202, 400 com err/description e 503 quando o armazenamento cai.
func TestPushHandler(t *testing.T) {
	f := newFix(t)
	h := &Push{R: f.r}
	post := func(ct, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/v1/ssf/push", strings.NewReader(body))
		r.Header.Set("content-type", ct)
		h.ServeHTTP(w, r)
		return w
	}
	if w := post("application/secevent+jwt", f.set(CAEP+"session-revoked", nil, user("alice"), nil)); w.Code != 202 || w.Body.Len() != 0 {
		t.Fatalf("aceito: %d %s", w.Code, w.Body)
	}
	w := post("application/secevent+jwt", f.set(CAEP+"session-revoked", nil, user("alice"), func(h, c map[string]any) { c["iss"] = "x" }))
	var e map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	if w.Code != 400 || e["err"] != "invalid_issuer" || w.Header().Get("content-language") == "" {
		t.Fatalf("recusa: %d %s", w.Code, w.Body)
	}
	if w := post("application/json", "{}"); w.Code != 400 {
		t.Fatalf("content-type: %d", w.Code)
	}
	f.r.store = downStore{f.st}
	if w := post("application/secevent+jwt", f.set(CAEP+"session-revoked", nil, user("bob"), nil)); w.Code != 503 {
		t.Fatalf("armazenamento fora: %d", w.Code)
	}
}

// BK-RV03: poll confirma os aceitos, devolve os recusados em setErrs e manda o bearer.
func TestPoll(t *testing.T) {
	f := newFix(t)
	good := f.set(CAEP+"session-revoked", nil, user("alice"), nil)
	bad := f.set(CAEP+"session-revoked", nil, user("bob"), func(h, c map[string]any) { c["aud"] = "x" })
	var reqs []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		reqs = append(reqs, m)
		if len(reqs) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{"sets": map[string]string{"set-1": good, "set-2": bad}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sets": map[string]string{}})
	}))
	defer srv.Close()
	p := &Poll{R: f.r, Endpoint: srv.URL, Token: func() (string, error) { return "tok", nil }, Client: srv.Client(), Interval: time.Millisecond}
	ack, errs := []string{}, map[string]map[string]string{}
	more, err := p.once(context.Background(), &ack, errs)
	if err != nil || !more {
		t.Fatal(err, more)
	}
	if _, err := p.once(context.Background(), &ack, errs); err != nil {
		t.Fatal(err)
	}
	second := reqs[1]
	if fmt.Sprint(second["ack"]) != "[set-1]" {
		t.Fatalf("ack: %v", second["ack"])
	}
	se, _ := second["setErrs"].(map[string]any)
	if e, _ := se["set-2"].(map[string]any); e["err"] != "invalid_audience" {
		t.Fatalf("setErrs: %v", second["setErrs"])
	}
	if got := f.revoked("alice", "", f.now.Unix()-1); got != "REVOKED" {
		t.Fatalf("aplicado pelo poll: %q", got)
	}
}

// BK-RV01: arquivo de configuração.
func TestParseConfig(t *testing.T) {
	ok := `{"issuer":"https://idp","audience":"g","jwksUri":"https://idp/jwks","delivery":"urn:ietf:rfc:8935"}`
	if f, err := ParseConfig(ok); err != nil || f.RetainSeconds != 86400 {
		t.Fatal(err, f)
	}
	for _, bad := range []string{
		`{"audience":"g","jwksUri":"https://idp/jwks","delivery":"urn:ietf:rfc:8935"}`,
		`{"issuer":"https://idp","audience":"g","jwksUri":"http://idp/jwks","delivery":"urn:ietf:rfc:8935"}`,
		`{"issuer":"https://idp","audience":"g","delivery":"urn:ietf:rfc:8935"}`,
		`{"issuer":"https://idp","audience":"g","jwksUri":"https://idp/jwks","delivery":"urn:ietf:rfc:8936"}`,
		`{"issuer":"https://idp","audience":"g","jwksUri":"https://idp/jwks","delivery":"x"}`,
		`{"issuer":"https://idp","audience":"g","jwksUri":"https://idp/jwks","delivery":"urn:ietf:rfc:8935","retainSeconds":60}`,
		`{"issuer":"https://idp","audience":"g","jwksUri":"https://idp/jwks","delivery":"urn:ietf:rfc:8935","algs":["none"]}`,
	} {
		if _, err := ParseConfig(bad); err == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
}

// BK-RV09: event_timestamp no futuro vira o agora: o corte nunca mata token emitido depois do recebimento.
func TestFutureEventTimestampClamped(t *testing.T) {
	f := newFix(t)
	if _, err := f.r.Process(f.set(CAEP+"session-revoked", map[string]any{"event_timestamp": f.now.Unix() + 3600}, user("alice"), nil)); err != nil {
		t.Fatal(err)
	}
	if got := f.revoked("alice", "", f.now.Unix()+1); got != "" {
		t.Fatalf("token emitido depois do recebimento caiu: %q", got)
	}
}

// flakyStore falha a escrita do estado da conta uma vez, depois do corte já gravado: a falha no meio de um SET.
type flakyStore struct {
	*MemoryStore
	fails int
}

func (s *flakyStore) SetBlocked(subject string, blocked bool, at int64) error {
	if s.fails > 0 {
		s.fails--
		return errors.New("down")
	}
	return s.MemoryStore.SetBlocked(subject, blocked, at)
}

// BK-RV12, ST-894: o account-disabled que falha no meio (corte gravado, bloqueio não) não fica confirmado, e o
// reenvio do mesmo SET aplica o que faltou, em vez de ser tomado por repetido.
func TestPartialFailureResendApplies(t *testing.T) {
	f := newFix(t)
	fl := &flakyStore{MemoryStore: f.st, fails: 1}
	f.r.store = fl
	s := f.set(RISC+"account-disabled", nil, user("alice"), nil)
	if _, err := f.r.Process(s); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("falha no meio tem de ser indisponível: %v", err)
	}
	if got := f.revoked("alice", "", f.now.Unix()+5); got != "" {
		t.Fatalf("antes do reenvio: %q", got)
	}
	out, err := f.r.Process(s)
	if err != nil || out.Duplicate {
		t.Fatalf("reenvio tomado por repetido: %v %+v", err, out)
	}
	if got := f.revoked("alice", "", f.now.Unix()+5); got != "BLOCKED" {
		t.Fatalf("reenvio não bloqueou a conta: %q", got)
	}
	if out, err := f.r.Process(s); err != nil || !out.Duplicate {
		t.Fatalf("terceiro envio: %v %+v", err, out)
	}
}
