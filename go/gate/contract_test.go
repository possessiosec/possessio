// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/pcontext"
	"possessiosec.com/possessio/go/server"
)

// Casos de spec/contract/gate-cases.json (BK-X30).

func contractCases(t *testing.T, kind string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "contract", "gate-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseBig(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, c := range root["cases"].([]any) {
		m := c.(map[string]any)
		if m["kind"] == kind {
			out = append(out, m)
		}
	}
	return out
}

// parseBig lê o arquivo de contrato caso a caso: jsonstrict limita a profundidade, e o arquivo inteiro passa dela.
func parseBig(text string) (map[string]any, error) {
	i := strings.Index(text, `"cases": [`)
	if i < 0 {
		return nil, errors.New("sem cases")
	}
	body := text[i+len(`"cases": [`):]
	var cases []any
	depth, start, inStr, esc := 0, -1, false, false
	for k := 0; k < len(body); k++ {
		ch := body[k]
		if inStr {
			switch {
			case esc:
				esc = false
			case ch == '\\':
				esc = true
			case ch == '"':
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			if depth == 0 {
				start = k
			}
			depth++
		case '}':
			depth--
			if depth == 0 {
				m, err := jsonstrict.ParseObject(body[start : k+1])
				if err != nil {
					return nil, err
				}
				cases = append(cases, m)
			}
		case ']':
			if depth == 0 {
				return map[string]any{"cases": cases}, nil
			}
		}
	}
	return nil, errors.New("cases sem fim")
}

type fixtureRegistry struct {
	devices []*server.DeviceRecord
	down    bool
}

func (f *fixtureRegistry) FindByJKT(jkt string) (*server.DeviceRecord, error) {
	if f.down {
		return nil, ErrUnavailable
	}
	for _, d := range f.devices {
		for _, k := range d.RegisteredJKTs {
			if k == jkt {
				return d, nil
			}
		}
	}
	return nil, nil
}

func (f *fixtureRegistry) HasBoundDevice(sub string) (bool, error) {
	if f.down {
		return false, ErrUnavailable
	}
	for _, d := range f.devices {
		if d.Subject == sub { // BK-X3: já foi vinculado, ativo ou não
			return true, nil
		}
	}
	return false, nil
}

func (f *fixtureRegistry) Observe(Observation) {}

func devices(v any) []*server.DeviceRecord {
	var out []*server.DeviceRecord
	for _, o := range v.([]any) {
		m := o.(map[string]any)
		d := &server.DeviceRecord{DeviceID: m["deviceId"].(string), Subject: m["subject"].(string), Active: m["active"] == true}
		for _, k := range m["registeredJkts"].([]any) {
			d.RegisteredJKTs = append(d.RegisteredJKTs, k.(string))
		}
		if x, ok := m["certificateX5t"].(string); ok {
			d.CertificateX5t = &x
		}
		out = append(out, d)
	}
	return out
}

// wrapReplay, quando definido, embrulha o cache de replay do próximo harness (full_model_test.go).
var wrapReplay func(server.ReplayCache) server.ReplayCache

func privateKey(t *testing.T, jwk map[string]any) server.AssertionKey {
	t.Helper()
	dec := func(k string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(jwk[k].(string))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), dec("d"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil || !bytes.Equal(pub[1:33], dec("x")) || !bytes.Equal(pub[33:], dec("y")) {
		t.Fatal("d não corresponde a x, y do JWK")
	}
	return server.AssertionKey{Kid: jwk["kid"].(string), Priv: priv}
}

// stubModule é um módulo de prova com resposta fixa (fixture.modules).
type stubModule struct {
	input             string // motivo da recusa de forma (ValidateInput); "" aceita
	name              string
	bound             bool
	boundErr, evalErr bool
	r                 ModuleResult
}

func (m stubModule) Requirement() string { return m.name }
func (m stubModule) Bound(*Context) (bool, error) {
	if m.boundErr {
		return false, ErrUnavailable
	}
	return m.bound, nil
}
func (m stubModule) Evaluate(*Context) (ModuleResult, error) {
	if m.evalErr {
		return ModuleResult{}, ErrUnavailable
	}
	return m.r, nil
}

func (m stubModule) ValidateInput(map[string][]string) ModuleResult {
	if m.input != "" {
		return Denied(m.input, 400)
	}
	return Passed()
}

// switchReplay deixa o caso derrubar o cache de replay entre um passo e outro.
type switchReplay struct {
	inner server.ReplayCache
	down  map[string]bool
}

func (s switchReplay) FirstSeen(a, b string, ttl time.Duration) (bool, error) {
	if s.down["replay"] {
		return false, ErrUnavailable
	}
	return s.inner.FirstSeen(a, b, ttl)
}

type harness struct {
	down     map[string]bool
	flow     *stubFlow
	gate     *Gate
	cfg      *Config
	registry *fixtureRegistry
	clock    server.Clock
	jwks     string
}

func newHarness(t *testing.T, c map[string]any) (*harness, error) {
	cfgMap := c["config"].(map[string]any)
	fx := c["fixture"].(map[string]any)
	now := time.Unix(fx["now"].(int64), 0).UTC()
	clock := func() time.Time { return now }
	// fixture.session (matriz das rotas sem aparelho): liga o módulo de sessão com a resposta dada
	var mods map[string]bool
	var modules []ProofModule
	if s, ok := fx["session"].(string); ok {
		mods = map[string]bool{"dbsc": true}
		modules = []ProofModule{moduleFunc{r: Denied("dbsc.NO_SESSION", 401)}}
		if s == "passed" {
			modules = []ProofModule{moduleFunc{r: Passed()}}
		}
	}
	// fixture.modules: módulos com resposta fixa, por nome ("dbsc", "step-up"); fixture.reonboard liga o fluxo do
	// navegador com uma resposta fixa (full_model_test.go)
	if ms, ok := fx["modules"].(map[string]any); ok {
		if mods == nil {
			mods = map[string]bool{}
		}
		modules = nil
		for _, name := range []string{"dbsc", "step-up"} {
			m, ok := ms[name].(map[string]any)
			if !ok {
				continue
			}
			mods[name] = true
			in, _ := m["input"].(string)
			st := stubModule{input: in, name: name, bound: m["bound"] == true, boundErr: m["boundErr"] == true, evalErr: m["evalErr"] == true, r: Passed()}
			if m["ok"] != true {
				st.r = Denied(m["reason"].(string), 401)
				st.r.Challenge = m["challenge"] == true
			}
			modules = append(modules, st)
		}
	}
	var flow *stubFlow
	if fx["reonboard"] == true {
		if mods == nil {
			mods = map[string]bool{}
		}
		mods["reonboard"] = true
		flow = &stubFlow{answer: Decision{Forward: true, Kind: "allow", Status: 200}}
	}
	cfg, err := ParseConfig(encodeJwks(cfgMap), now, mods)
	if err != nil {
		return nil, err
	}
	down := map[string]bool{}
	for _, d := range fx["down"].([]any) {
		down[d.(string)] = true
	}
	reg := &fixtureRegistry{devices: devices(fx["devices"]), down: down["registry"]}
	var replay server.ReplayCache = switchReplay{inner: server.NewMemoryReplayCache(clock), down: down}
	if wrapReplay != nil {
		replay = wrapReplay(replay)
	}
	jwks := cfg.JwksInline
	key := privateKey(t, fx["assertionKey"].(map[string]any))
	g := NewWith(cfg, clock, replay, reg, key, Options{
		JwksFetch: func() (string, error) {
			if down["jwks"] {
				return "", errors.New("IdP fora do ar")
			}
			return jwks, nil
		},
		Observer: NewObserver(reg, 16),
		Modules:  modules,
		Browser:  browserOf(flow),
	})
	if fx["stale"] == true {
		g.stale.Store(true)
	}
	// fixture.deviceCa liga a política do certificado do aparelho (BK-EX12); sem ela, só tamanho e forma (BK-EX13)
	if ca, ok := fx["deviceCa"].(string); ok {
		pol, err := server.NewClientCertPolicy([]byte(ca), server.DefaultCertLimits, clock)
		if err != nil {
			return nil, err
		}
		g.SetClientCertPolicy(pol)
	}
	return &harness{down: down, flow: flow, gate: g, cfg: cfg, registry: reg, clock: clock, jwks: key.PublicJWKS()}, nil
}

// browserOf evita a interface não nula com ponteiro nulo dentro.
func browserOf(f *stubFlow) BrowserFlow {
	if f == nil {
		return nil
	}
	return f
}

func request(h *harness, r map[string]any) *CheckRequest {
	headers := map[string][]string{}
	for k, v := range r["headers"].(map[string]any) {
		for _, x := range v.([]any) {
			headers[k] = append(headers[k], x.(string))
		}
	}
	caller, _ := r["caller"].(string)
	body, _ := r["body"].(string)
	return &CheckRequest{RequestID: "req-test", Method: r["method"].(string), RawPath: r["path"].(string),
		Authority: r["authority"].(string), Headers: headers, EdgeCaller: caller != "" && h.cfg.Callers[caller], Caller: caller,
		Body: []byte(body), BodySeen: r["bodySeen"] == true}
}

func TestGateContract(t *testing.T) {
	cases := contractCases(t, "gate")
	if len(cases) < 57 {
		t.Fatalf("esperava ao menos 57 casos gate, li %d", len(cases))
	}
	for _, c := range cases {
		id := c["id"].(string)
		t.Run(id, func(t *testing.T) {
			h, err := newHarness(t, c)
			if err != nil {
				t.Fatalf("configuração recusada: %v", err)
			}
			steps := c["steps"].([]any)
			for i, s := range steps {
				step := s.(map[string]any)
				r := step["request"].(map[string]any)
				if d, ok := r["devices"]; ok {
					h.registry.devices = devices(d)
				}
				got := h.gate.Check(request(h, r))
				for _, f := range compare(h, r, step["expect"].(map[string]any), got) {
					t.Errorf("passo %d: %s", i+1, f)
				}
			}
		})
	}
}

func compare(h *harness, r, e map[string]any, d Decision) []string {
	var f []string
	check := func(what string, want, got any) {
		if !reflect.DeepEqual(want, got) {
			f = append(f, fmt.Sprintf("%s esperado %v, obtido %v", what, want, got))
		}
	}
	check("decision", e["decision"], d.Kind)
	check("status", e["status"], int64(d.Status))
	check("mode", e["mode"], d.Mode)
	if w, ok := e["reason"]; ok {
		check("reason", w, d.Reason)
	}
	if w, ok := e["route"]; ok {
		check("route", w, d.RouteID)
	}
	if w, ok := e["remove"].([]any); ok {
		for _, n := range w {
			found := false
			for _, x := range d.Remove {
				found = found || strings.EqualFold(x, n.(string))
			}
			if !found {
				f = append(f, fmt.Sprintf("falta remover %v em %v", n, d.Remove))
			}
		}
	}
	if w, ok := e["set"].(map[string]any); ok {
		for k, v := range w {
			check("set "+k, v, d.Set[k])
		}
	}
	if w, ok := e["responseHeaders"].(map[string]any); ok {
		for k, v := range w {
			check("response "+k, v, d.ResponseHeaders[k])
		}
	}
	ctx, has := d.Set["possessio-context"]
	if !d.Forward {
		if has {
			f = append(f, "recusa com possessio-context")
		}
		return f
	}
	if !has {
		return append(f, "repassa sem possessio-context")
	}
	claims, err := backendView(h, r, ctx)
	if err != nil {
		return append(f, "backend recusou a asserção: "+err.Error())
	}
	if w, ok := e["context"].(map[string]any); ok {
		for k, v := range w {
			check("claim "+k, v, claims[k])
		}
	}
	return f
}

// backendView verifica a asserção com o verificador do backend, para a mesma requisição.
func backendView(h *harness, r map[string]any, ctx string) (map[string]any, error) {
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(ctx, ".")[1])
	pc, _ := jsonstrict.ParseObject(string(payload))
	path := r["path"].(string)
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	method := r["method"].(string)
	v := &pcontext.Verifier{Keys: server.NewJwksResolver(func() (string, error) { return h.jwks, nil }, 30*time.Second, h.clock),
		Issuer: h.cfg.Issuer, Audience: pc["aud"].(string), Clock: h.clock, Replay: server.NewMemoryReplayCache(h.clock), AcceptFailedChecks: true}
	return v.Verify([]string{ctx}, method, h.cfg.RouteFor(path, strings.ToUpper(method)).Origin+path)
}

func TestGateConfigContract(t *testing.T) {
	cases := contractCases(t, "gate-config")
	if len(cases) < 18 {
		t.Fatalf("esperava ao menos 18 casos gate-config, li %d", len(cases))
	}
	for _, c := range cases {
		e := c["expect"].(map[string]any)
		now := time.Unix(c["fixture"].(map[string]any)["now"].(int64), 0).UTC()
		got := "ok"
		if _, err := ParseConfig(encodeJwks(c["config"]), now, nil); err != nil {
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("%s: erro sem código: %v", c["id"], err)
			}
			got = ce.Code
		}
		want := "ok"
		if e["ok"] != true {
			want = e["reason"].(string)
		}
		if got != want {
			t.Errorf("%s: esperado %s, obtido %s", c["id"], want, got)
		}
	}
}

func TestContextContract(t *testing.T) {
	cases := contractCases(t, "context")
	if len(cases) < 21 {
		t.Fatalf("esperava ao menos 21 casos context, li %d", len(cases))
	}
	for _, c := range cases {
		cfg := c["config"].(map[string]any)
		now := time.Unix(cfg["now"].(int64), 0).UTC()
		clock := func() time.Time { return now }
		jwks := encodeJwks(cfg["jwks"])
		v := &pcontext.Verifier{Keys: server.NewJwksResolver(func() (string, error) { return jwks, nil }, 30*time.Second, clock),
			Issuer: cfg["issuer"].(string), Audience: cfg["audience"].(string), Clock: clock,
			Skew: time.Duration(cfg["skew"].(int64)) * time.Second, Replay: server.NewMemoryReplayCache(clock),
			AcceptFailedChecks: true} // os vetores do contrato são anteriores ao claim checks; a recusa por CHECKS tem teste próprio
		for i, s := range c["steps"].([]any) {
			step := s.(map[string]any)
			r, e := step["request"].(map[string]any), step["expect"].(map[string]any)
			var hs []string
			for _, x := range r["headers"].([]any) {
				hs = append(hs, x.(string))
			}
			claims, err := v.Verify(hs, r["method"].(string), r["htu"].(string))
			switch {
			case e["ok"] == true && err != nil:
				t.Errorf("%s#%d: esperado ok, obtido %v", c["id"], i+1, err)
			case e["ok"] == true && claims["sub"] != e["sub"]:
				t.Errorf("%s#%d: sub %v", c["id"], i+1, claims["sub"])
			case e["ok"] != true:
				var pe *pcontext.Error
				if !errors.As(err, &pe) || pe.Reason != e["reason"] {
					t.Errorf("%s#%d: esperado %v, obtido %v", c["id"], i+1, e["reason"], err)
				}
			}
		}
	}
}

// A recusa por access token (ausente, vencido, de outra audiência, sem vínculo) leva o desafio de RFC 9449 §7.1
// byte a byte; o contrato só fixa o de proof, então este confere o de token sobre os mesmos casos.
func TestTokenRefusalWWWAuthenticate(t *testing.T) {
	const want = `DPoP error="invalid_token", algs="ES384 ES256"`
	ids := map[string]bool{"token-missing": true, "token-expired-with-proof": true, "token-wrong-audience": true, "enforce-unbound-token-with-proof": true}
	seen := 0
	for _, c := range contractCases(t, "gate") {
		if !ids[c["id"].(string)] {
			continue
		}
		h, err := newHarness(t, c)
		if err != nil {
			t.Fatal(err)
		}
		step := c["steps"].([]any)[0].(map[string]any)
		d := h.gate.Check(request(h, step["request"].(map[string]any)))
		if d.Status != 401 || d.ResponseHeaders["www-authenticate"] != want {
			t.Errorf("%s: %d %q", c["id"], d.Status, d.ResponseHeaders["www-authenticate"])
		}
		seen++
	}
	if seen != len(ids) {
		t.Fatalf("li %d dos %d casos", seen, len(ids))
	}
}
