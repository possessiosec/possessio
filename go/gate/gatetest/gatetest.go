// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package gatetest roda os casos de spec/contract/gate-cases.json (BK-X30) contra um gate real, para testes
// de fora do pacote gate (os adaptadores). Só arquivos _test.go o importam: ele não entra em binário nenhum.
package gatetest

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
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/pcontext"
	"possessiosec.com/possessio/go/server"
)

// contractFile é spec/contract/gate-cases.json, achado a partir deste arquivo e não do diretório do teste.
func contractFile(t testing.TB) string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("sem o caminho de gatetest.go")
	}
	return filepath.Join(filepath.Dir(here), "..", "..", "..", "spec", "contract", "gate-cases.json")
}

// ContractCases devolve os casos do contrato do tipo kind.
func ContractCases(t testing.TB, kind string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(contractFile(t))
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

// encodeJwks reescreve o JWKS do caso como texto (só strings, números, booleanos, null, objetos e listas).
func encodeJwks(v any) string {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = server.Quote(k) + ":" + encodeJwks(x[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = encodeJwks(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case string:
		return server.Quote(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return "null"
}

type fixtureRegistry struct {
	devices []*server.DeviceRecord
	down    bool
}

func (f *fixtureRegistry) FindByJKT(jkt string) (*server.DeviceRecord, error) {
	if f.down {
		return nil, gate.ErrUnavailable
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
		return false, gate.ErrUnavailable
	}
	for _, d := range f.devices {
		if d.Subject == sub { // BK-X3: já foi vinculado, ativo ou não
			return true, nil
		}
	}
	return false, nil
}

func (f *fixtureRegistry) Observe(gate.Observation) {}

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

type downReplay struct{}

func (downReplay) FirstSeen(string, string, time.Duration) (bool, error) {
	return false, gate.ErrUnavailable
}

func privateKey(t testing.TB, jwk map[string]any) server.AssertionKey {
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

// Harness é o gate de um caso do contrato, com o registro, o relógio e a chave da fixture.
type Harness struct {
	gate     *gate.Gate
	cfg      *gate.Config
	registry *fixtureRegistry
	clock    server.Clock
	jwks     string
}

// NewHarness monta o gate do caso c; o erro é a configuração recusada.
func NewHarness(t testing.TB, c map[string]any) (*Harness, error) {
	t.Helper()
	cfgMap := c["config"].(map[string]any)
	fx := c["fixture"].(map[string]any)
	now := time.Unix(fx["now"].(int64), 0).UTC()
	clock := func() time.Time { return now }
	cfg, err := gate.ParseConfig(encodeJwks(cfgMap), now, nil)
	if err != nil {
		return nil, err
	}
	down := map[string]bool{}
	for _, d := range fx["down"].([]any) {
		down[d.(string)] = true
	}
	reg := &fixtureRegistry{devices: devices(fx["devices"]), down: down["registry"]}
	var replay server.ReplayCache = server.NewMemoryReplayCache(clock)
	if down["replay"] {
		replay = downReplay{}
	}
	jwks := cfg.JwksInline
	key := privateKey(t, fx["assertionKey"].(map[string]any))
	g := gate.NewWith(cfg, clock, replay, reg, key, gate.Options{
		JwksFetch: func() (string, error) {
			if down["jwks"] {
				return "", errors.New("IdP fora do ar")
			}
			return jwks, nil
		},
		Observer: gate.NewObserver(reg, 16),
	})
	// fixture.deviceCa liga a política do certificado do aparelho (BK-EX12); sem ela, só tamanho e forma (BK-EX13)
	if ca, ok := fx["deviceCa"].(string); ok {
		pol, err := server.NewClientCertPolicy([]byte(ca), server.DefaultCertLimits, clock)
		if err != nil {
			return nil, err
		}
		g.SetClientCertPolicy(pol)
	}
	return &Harness{gate: g, cfg: cfg, registry: reg, clock: clock, jwks: key.PublicJWKS()}, nil
}

// Gate é o gate do caso.
func (h *Harness) Gate() *gate.Gate { return h.gate }

// Config é a configuração do caso.
func (h *Harness) Config() *gate.Config { return h.cfg }

// SetDevices troca os aparelhos do registro (request.devices de um passo).
func (h *Harness) SetDevices(v any) { h.registry.devices = devices(v) }

// Request monta a requisição do gate a partir do request de um passo.
func (h *Harness) Request(r map[string]any) *gate.CheckRequest {
	headers := map[string][]string{}
	for k, v := range r["headers"].(map[string]any) {
		for _, x := range v.([]any) {
			headers[k] = append(headers[k], x.(string))
		}
	}
	caller, _ := r["caller"].(string)
	return &gate.CheckRequest{RequestID: "req-test", Method: r["method"].(string), RawPath: r["path"].(string),
		Authority: r["authority"].(string), Headers: headers, EdgeCaller: caller != "" && h.cfg.Callers[caller], Caller: caller}
}

// Compare confere a decisão d contra o expect e do passo; devolve as diferenças.
func (h *Harness) Compare(r, e map[string]any, d gate.Decision) []string {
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
	claims, err := h.backendView(r, ctx)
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
func (h *Harness) backendView(r map[string]any, ctx string) (map[string]any, error) {
	parts := strings.Split(ctx, ".")
	if len(parts) != 3 {
		return nil, errors.New("asserção sem três partes")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	pc, err := jsonstrict.ParseObject(string(payload))
	if err != nil {
		return nil, err
	}
	aud, ok := pc["aud"].(string)
	if !ok {
		return nil, errors.New("asserção sem aud")
	}
	path := r["path"].(string)
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	method := r["method"].(string)
	v := &pcontext.Verifier{Keys: server.NewJwksResolver(func() (string, error) { return h.jwks, nil }, 30*time.Second, h.clock),
		Issuer: h.cfg.Issuer, Audience: aud, Clock: h.clock, Replay: server.NewMemoryReplayCache(h.clock),
		AcceptFailedChecks: true} // o contrato confere também a asserção dos casos em monitor
	return v.Verify([]string{ctx}, method, h.cfg.RouteFor(path, strings.ToUpper(method)).Origin+path)
}
