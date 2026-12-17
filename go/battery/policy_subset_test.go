// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/internal/seeded"
	"possessiosec.com/possessio/go/server"
)

// A regra das duas assinaturas, conferida pelo efeito e não pela classificação: se um bundle assinado só pelo plano
// de controle é aceito, todo pedido que a política nova deixa passar já passava na antiga, para o mesmo backend. Quem
// julga é o próprio gate decidindo os mesmos pedidos com as duas políticas; o teste não usa a lista de afrouxamentos.

type subsetStepUp struct{}

func (subsetStepUp) Requirement() string               { return "step-up" }
func (subsetStepUp) Bound(*gate.Context) (bool, error) { return false, nil }
func (subsetStepUp) Evaluate(c *gate.Context) (gate.ModuleResult, error) {
	if len(c.Request.Headers["x-teste-step-up"]) == 1 {
		return gate.Passed("passkey"), nil
	}
	return gate.Denied("stepup.MISSING", 401), nil
}

type subsetWorld struct {
	t   *testing.T
	g   *gate.Gate
	now time.Time
	env *gateEnv          // chaves do IdP e do aparelho cadastrado
	alt *ecdsa.PrivateKey // chave de aparelho fora do cadastro
	n   int
}

// fetch troca a busca das chaves do IdP; nil usa as da configuração.
func newSubsetWorld(t *testing.T, fetch func(jwks string) (string, error)) *subsetWorld {
	w := &subsetWorld{t: t, now: time.Unix(gateNowUnix, 0).UTC(), env: &gateEnv{}}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	w.env.idp, w.env.dev, w.alt = key(), key(), key()
	x, y := gateXY(w.env.idp)
	keys := `{"keys":[{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","kid":"idp-1","use":"sig","alg":"ES256"}]}`
	cfg, err := gate.ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com/realms/apps","audience":"api","jwks":`+keys+`},
"callers":[{"id":"edge-envoy","edge":true}],"defaultOrigin":"`+gateOrigin+`","routes":[]}`, w.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return w.now }
	reg := &gate.MemoryRegistry{Devices: []*server.DeviceRecord{{DeviceID: "device-1", Subject: "user-1", RegisteredJKTs: []string{w.jkt(w.env.dev)}, Active: true}}}
	o := gate.Options{Modules: []gate.ProofModule{subsetStepUp{}}}
	if fetch != nil {
		o.JwksFetch = func() (string, error) { return fetch(keys) }
	}
	w.g = gate.NewWith(cfg, clock, server.NewMemoryReplayCache(clock), reg, server.AssertionKey{Kid: "gate-1", Priv: key()},
		o)
	return w
}

func (w *subsetWorld) jkt(k *ecdsa.PrivateKey) string {
	x, y := gateXY(k)
	j, err := server.Thumbprint(map[string]any{"kty": "EC", "crv": "P-256", "x": x, "y": y})
	if err != nil {
		w.t.Fatal(err)
	}
	return j
}

// subsetRequest descreve um pedido; a credencial é montada de novo a cada envio, porque a prova só vale uma vez.
type subsetRequest struct {
	method, host, path string
	cred               int // 0 nada, 1 token ao portador, 2 prova de chave fora do cadastro, 3 prova do aparelho cadastrado
	sub, acr           string
	step               bool
}

func (w *subsetWorld) send(q subsetRequest) (forward bool, backend string) {
	h := map[string][]string{}
	if q.step {
		h["x-teste-step-up"] = []string{"1"}
	}
	if q.cred > 0 {
		c := map[string]any{"iss": "https://idp.example.com/realms/apps", "aud": "api", "sub": q.sub, "iat": w.now.Unix() - 10, "exp": w.now.Unix() + 300}
		if q.acr != "" {
			c["acr"] = q.acr
		}
		k := w.env.dev
		if q.cred == 2 {
			k = w.alt
		}
		if q.cred > 1 {
			c["cnf"] = map[string]any{"jkt": w.jkt(k)}
		}
		in := gateB64([]byte(`{"alg":"ES256","typ":"at+jwt","kid":"idp-1"}`)) + "." + gateB64([]byte(gateJSON(c)))
		tok := in + "." + gateSign(w.env.idp, in)
		h["authorization"] = []string{"Bearer " + tok}
		if q.cred > 1 {
			w.n++
			x, y := gateXY(k)
			ph := gateJSON(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": map[string]any{"kty": "EC", "crv": "P-256", "x": x, "y": y}})
			pp := gateJSON(map[string]any{"jti": fmt.Sprintf("subset-%08d", w.n), "htm": q.method, "htu": "https://" + q.host + q.path, "iat": w.now.Unix(), "ath": server.Ath(tok)})
			pin := gateB64([]byte(ph)) + "." + gateB64([]byte(pp))
			h["authorization"], h["dpop"] = []string{"DPoP " + tok}, []string{pin + "." + gateSign(k, pin)}
		}
	}
	d := w.g.Check(&gate.CheckRequest{RequestID: "s", Method: q.method, RawPath: q.path, Authority: q.host, EdgeCaller: true, Caller: "edge-envoy", Headers: h})
	if !d.Forward {
		return false, ""
	}
	parts := strings.Split(d.Set["possessio-context"], ".")
	if len(parts) != 3 {
		w.t.Fatalf("passagem sem asserção: %+v", d)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		w.t.Fatal(err)
	}
	var claims struct {
		Aud string `json:"aud"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		w.t.Fatal(err)
	}
	return true, claims.Aud
}

var (
	subsetPaths   = []string{"/a", "/a/b", "/a/b/c", "/d", "/d/e"}
	subsetHosts   = []string{"api.example.com", "other.example.com", "undeclared.example.com"}
	subsetMethods = []string{"GET", "POST"}
)

func pick[T any](r *seeded.Rand, v []T) T { return v[r.IntN(len(v))] }

func subsetRoute(r *seeded.Rand, id string, start time.Time) map[string]any {
	m := map[string]any{"id": id, "match": pick(r, []string{"/a/**", "/a/b/**", "/a/b", "/d/**", "/d/e", "/**"}),
		"require": pick(r, []string{"dpop", "dpop+device", "dpop+device+mtls"})}
	if r.IntN(3) == 0 {
		m["methods"] = []any{pick(r, subsetMethods)}
	}
	if r.IntN(3) == 0 {
		m["origin"] = "https://other.example.com"
	}
	if r.IntN(2) == 0 {
		m["backend"] = pick(r, []string{"default", "core"})
	}
	if r.IntN(3) == 0 {
		m["stepUp"] = []any{"passkey"}
	}
	if r.IntN(3) == 0 {
		m["acr"] = pick(r, []string{"1", "2"})
	}
	subsetMode(r, m, start)
	return m
}

func subsetMode(r *seeded.Rand, m map[string]any, start time.Time) {
	for _, k := range []string{"owner", "setAt", "expiresAt"} {
		delete(m, k)
	}
	m["mode"] = pick(r, []string{"enforce", "enforce", "monitor", "off"})
	if m["mode"] != "enforce" {
		m["owner"], m["setAt"] = "team", start.Format(time.RFC3339)
		m["expiresAt"] = start.Add(time.Duration(1+r.IntN(3)) * 24 * time.Hour).Format(time.RFC3339)
	}
}

// subsetChange faz uma ou duas mudanças pequenas: é perto da fronteira que uma classificação errada aparece.
func subsetChange(r *seeded.Rand, old []any, start time.Time) []any {
	out := make([]any, 0, len(old)+1)
	for _, o := range old {
		m := map[string]any{}
		for k, v := range o.(map[string]any) {
			m[k] = v
		}
		out = append(out, m)
	}
	for range 1 + r.IntN(2) {
		if len(out) == 0 || r.IntN(4) == 0 {
			out = append(out, subsetRoute(r, fmt.Sprintf("n%d", len(out)), start))
			continue
		}
		i := r.IntN(len(out))
		m := out[i].(map[string]any)
		switch r.IntN(8) {
		case 0:
			out = append(out[:i:i], out[i+1:]...)
		case 1:
			m["require"] = pick(r, []string{"dpop", "dpop+device", "dpop+device+mtls"})
		case 2:
			subsetMode(r, m, start)
		case 3:
			m["acr"] = pick(r, []string{"1", "2"})
		case 4:
			delete(m, "acr")
		case 5:
			m["stepUp"] = []any{"passkey"}
		case 6:
			delete(m, "stepUp")
		case 7:
			m["match"] = pick(r, []string{"/a/**", "/a/b/**", "/d/**", "/**"})
		}
	}
	return out
}

func subsetRequests() []subsetRequest {
	var out []subsetRequest
	for _, host := range subsetHosts {
		for _, path := range subsetPaths {
			for _, method := range subsetMethods {
				for _, c := range []subsetRequest{{}, {cred: 1, sub: "user-1"}, {cred: 1, sub: "user-2"}, {cred: 2, sub: "user-2"}, {cred: 2, sub: "user-2", acr: "2", step: true},
					{cred: 3, sub: "user-1"}, {cred: 3, sub: "user-1", acr: "1"}, {cred: 3, sub: "user-1", acr: "2"}, {cred: 3, sub: "user-1", step: true}, {cred: 3, sub: "user-1", acr: "2", step: true}} {
					c.method, c.host, c.path = method, host, path
					out = append(out, c)
				}
			}
		}
	}
	return out
}

func TestOneSignatureNeverLetsMoreThrough(t *testing.T) {
	f := syncLoad(t)
	w := newSubsetWorld(t, nil)
	r := seeded.New(20261217)
	requests := subsetRequests()
	start := w.now
	times := []time.Time{start, start.Add(36 * time.Hour), start.Add(96 * time.Hour)} // antes, entre e depois dos prazos
	var accepted, tightened, held, reallyLoosened, invalid int
	// O padrão cabe na suíte; POSSESSIO_SUBSET=1500 faz a busca longa, com todos os pedidos.
	want, sample := 60, 60
	if n, err := strconv.Atoi(os.Getenv("POSSESSIO_SUBSET")); err == nil && n > want {
		want, sample = n, len(requests)
	}
	for trial := 0; accepted < want && trial < 40*want; trial++ {
		var old []any
		for i := range r.IntN(4) {
			old = append(old, subsetRoute(r, fmt.Sprintf("r%d", i), start))
		}
		if old == nil {
			old = []any{}
		}
		next := subsetChange(r, old, start)
		w.now = start
		if w.g.ApplyPolicy(old, "old", start) != nil || w.g.ApplyPolicy(next, "new", start) != nil {
			invalid++ // rotas ambíguas: o gate recusa a política inteira
			continue
		}
		base, err := cpsync.StateFromJSON(map[string]any{"version": int64(0), "digest": "", "policy": map[string]any{"antiDowngrade": true, "routes": old}})
		if err != nil {
			t.Fatal(err)
		}
		payload := map[string]any{"v": int64(1), "org": f.org, "version": int64(1), "issued": start.Add(-time.Hour).Unix(),
			"nextUpdate": start.Add(24 * time.Hour).Unix(), "policy": map[string]any{"antiDowngrade": true, "routes": next}}
		d := cpsync.Verify(syncSign(t, payload, f.ctl()), base, f.floor, start)
		one := d.Kind == cpsync.KindApply
		if !one && d.Reason != "floor.SECOND_SIGNATURE" {
			t.Fatalf("recusa inesperada: %s", syncDesc(d))
		}
		if !one && held >= want {
			continue
		}
		r.Shuffle(len(requests), func(i, j int) { requests[i], requests[j] = requests[j], requests[i] })
		less, more := false, ""
		for _, at := range times {
			w.now = at
			before := make([]string, sample)
			if err := w.g.ApplyPolicy(old, "old", start); err != nil {
				t.Fatal(err)
			}
			for i, q := range requests[:sample] {
				if ok, to := w.send(q); ok {
					before[i] = "to " + to
				}
			}
			if err := w.g.ApplyPolicy(next, "new", start); err != nil {
				t.Fatal(err)
			}
			for i, q := range requests[:sample] {
				ok, to := w.send(q)
				less = less || (!ok && before[i] != "")
				if ok && before[i] != "to "+to {
					more = fmt.Sprintf("%+v em %s: antes %q, agora %q", q, at.Sub(start), before[i], "to "+to)
				}
			}
		}
		if !one {
			held++
			if more != "" {
				reallyLoosened++
			}
			continue
		}
		accepted++
		if less {
			tightened++
		}
		if more != "" {
			t.Fatalf("uma assinatura só e a política afrouxou: %s\nantiga: %s\nnova:   %s", more, gateJSON(old), gateJSON(next))
		}
	}
	t.Logf("aceitos com uma assinatura %d (apertaram de fato %d); exigiram a segunda %d (afrouxavam de fato %d); inválidos %d; %d pedidos em %d instantes",
		accepted, tightened, held, reallyLoosened, invalid, sample, len(times))
	// Sem mudança que aperte e sem mudança que afrouxe, o teste não teria provado nada.
	if accepted < want || tightened < want/10 || reallyLoosened < want/10 {
		t.Fatalf("amostra fraca: aceitos %d, apertados %d, afrouxados %d", accepted, tightened, reallyLoosened)
	}
}

// "Fora do ar" quer dizer sem dado válido dentro do prazo: com o IdP caído, as chaves já buscadas valem por até uma
// hora; depois disso, ou se nunca foram buscadas, a rota em enforce responde 503.
func TestIdentityProviderDownUsesKeysForOneHourOnly(t *testing.T) {
	down := false
	fetch := func(jwks string) (string, error) {
		if down {
			return "", errors.New("idp fora do ar")
		}
		return jwks, nil
	}
	ask := subsetRequest{method: "GET", host: "api.example.com", path: "/a", cred: 3, sub: "user-1"}
	w := newSubsetWorld(t, fetch)
	if ok, _ := w.send(ask); !ok {
		t.Fatal("com o IdP no ar o pedido tem de passar")
	}
	down = true
	start := w.now
	for after, want := range map[time.Duration]bool{time.Minute: true, time.Hour: true, time.Hour + time.Second: false, 2 * time.Hour: false} {
		w.now = start.Add(after)
		if ok, _ := w.send(ask); ok != want {
			t.Errorf("IdP fora do ar há %s: passou=%v, esperado %v", after, ok, want)
		}
	}
	never := newSubsetWorld(t, fetch)
	if ok, _ := never.send(ask); ok {
		t.Error("sem chave nenhuma o pedido passou")
	}
}
