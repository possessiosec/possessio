// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/server"
)

var b64u = base64.RawURLEncoding

func coord(v *big.Int) string { b := make([]byte, 32); v.FillBytes(b); return b64u.EncodeToString(b) }
func pubJWK(k *ecdsa.PrivateKey) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "x": coord(k.X), "y": coord(k.Y)}
}
func sign(k *ecdsa.PrivateKey, header, payload any) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	in := b64u.EncodeToString(h) + "." + b64u.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, k, sum[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64u.EncodeToString(sig)
}

type fixture struct {
	g       *Gate
	idp     *ecdsa.PrivateKey
	dev     *ecdsa.PrivateKey
	stray   *ecdsa.PrivateKey
	now     time.Time
	jti     atomic.Int64
	posture *challenge.MutablePosture
}

const chOrigin = "https://api.example.com"

func newFixture(t *testing.T, withChallenge bool, chCfg ...map[string]any) *fixture {
	t.Helper()
	f := &fixture{now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), posture: &challenge.MutablePosture{}}
	f.idp, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.dev, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.stray, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := pubJWK(f.idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "idp-1", "sig", "ES256"
	ch := map[string]any{"underAttackBits": 12, "difficultyBits": 12}
	if len(chCfg) > 0 {
		ch = chCfg[0]
	}
	raw, _ := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"defaultOrigin": chOrigin,
		"routes": []any{
			map[string]any{"id": "accounts", "match": "/v1/accounts/**", "backend": "accounts", "require": "dpop+device"},
			map[string]any{"id": "enroll", "match": "/v1/enroll", "backend": "enroll", "require": "dpop"},
		},
		"challenge": ch,
	})
	cfg, err := ParseConfig(string(raw), f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return f.now }
	jkt, _ := server.Thumbprint(pubJWK(f.dev))
	reg := &MemoryRegistry{Devices: []*server.DeviceRecord{{DeviceID: "d1", Subject: "user-1", RegisteredJKTs: []string{jkt}, Active: true}}}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	replay := server.NewMemoryReplayCache(clock)
	f.g = New(cfg, clock, replay, reg, server.AssertionKey{Kid: "k", Priv: priv})
	if withChallenge {
		e, err := challenge.New(*cfg.Challenge, challenge.Options{Key: []byte(strings.Repeat("k", 32)), Clock: clock, Replay: replay, Posture: f.posture})
		if err != nil {
			t.Fatal(err)
		}
		f.g.WithChallenge(e)
	}
	return f
}

func (f *fixture) request(key *ecdsa.PrivateKey, path, sub string, extra map[string]string) *CheckRequest {
	jkt, _ := server.Thumbprint(pubJWK(key))
	now := f.now.Unix()
	tok := sign(f.idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"},
		map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": sub, "iat": now, "exp": now + 600, "cnf": map[string]any{"jkt": jkt}})
	proof := sign(key, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(key)},
		map[string]any{"jti": fmt.Sprintf("jti-%08d", f.jti.Add(1)), "htm": "POST", "htu": chOrigin + path, "iat": now, "ath": server.Ath(tok)})
	h := map[string][]string{"authorization": {"DPoP " + tok}, "dpop": {proof}}
	for k, v := range extra {
		h[k] = []string{v}
	}
	return &CheckRequest{RequestID: "r", Method: "POST", RawPath: path, Authority: "api.example.com", Headers: h, SourceAddress: "203.0.113.7"}
}

func TestChallengeOnlyUnderAttack(t *testing.T) {
	f := newFixture(t, true)
	if d := f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", nil)); !d.Forward {
		t.Fatalf("postura normal não desafia: %+v", d)
	}
	f.posture.Set(true)
	d := f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", nil))
	if d.Forward || d.Kind != "challenge" || d.Status != 429 || d.Reason != "challenge.REQUIRED" ||
		!strings.HasPrefix(d.ResponseHeaders[challenge.HeaderChallenge], "pow v1.") || !strings.Contains(d.Body, "challenge_required") {
		t.Fatalf("sob ataque desafia: %+v", d)
	}
}

func TestChallengeSolvedThenPass(t *testing.T) {
	f := newFixture(t, true)
	f.posture.Set(true)
	d := f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", nil))
	tok := strings.TrimPrefix(d.ResponseHeaders[challenge.HeaderChallenge], "pow ")
	n, err := challenge.Solve(tok, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	d = f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", map[string]string{challenge.HeaderSolution: tok + "~" + n}))
	pass := d.ResponseHeaders[challenge.HeaderPass]
	if !d.Forward || pass == "" {
		t.Fatalf("solução passa e devolve o passe ao cliente: %+v", d)
	}
	for _, h := range challenge.Headers {
		if !contains(d.Remove, h) {
			t.Errorf("%s chega ao backend", h)
		}
	}
	if d := f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", map[string]string{challenge.HeaderPass: pass})); !d.Forward {
		t.Fatalf("passe vale nos pedidos seguintes: %+v", d)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if d := f.g.Check(f.request(other, "/v1/enroll", "new-user", map[string]string{challenge.HeaderPass: pass})); d.Forward {
		t.Fatal("passe de outra chave DPoP passou")
	}
}

func TestRegisteredDeviceIsNotChallenged(t *testing.T) {
	f := newFixture(t, true)
	f.posture.Set(true)
	if d := f.g.Check(f.request(f.dev, "/v1/accounts/1", "user-1", nil)); !d.Forward {
		t.Fatalf("aparelho cadastrado já provou posse: %+v", d)
	}
	if d := f.g.Check(f.request(f.dev, "/v1/enroll", "user-1", nil)); d.Forward {
		t.Fatal("rota sem vínculo ao aparelho não tem aparelho provado: desafia")
	}
}

func TestDenyBeatsChallenge(t *testing.T) {
	f := newFixture(t, true)
	f.posture.Set(true)
	r := f.request(f.stray, "/v1/enroll", "new-user", nil)
	r.Headers["dpop"] = []string{"lixo"}
	if d := f.g.Check(r); d.Kind != "deny" || d.Status != 401 {
		t.Fatalf("recusa vem antes do desafio: %+v", d)
	}
}

func TestNoEngineNoChallenge(t *testing.T) {
	f := newFixture(t, false)
	if d := f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", nil)); !d.Forward {
		t.Fatalf("%+v", d)
	}
}

func TestChallengeConfigDefaultsAndRefusal(t *testing.T) {
	base := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"i","audience":"a","jwks":{"keys":[]}},"defaultOrigin":"https://api.example.com"`
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	c, err := ParseConfig(base+`}`, now, nil)
	if err != nil || c.Challenge == nil || c.Challenge.Provider != "native" || c.Challenge.When != "under-attack" {
		t.Fatalf("sem bloco: nativo sob ataque: %+v %v", c, err)
	}
	_, err = ParseConfig(base+`,"challenge":{"when":"never"}}`, now, nil)
	var ce *ConfigError
	if !errors.As(err, &ce) || ce.Code != "config.CHALLENGE" || !errors.Is(err, ErrConfig) {
		t.Fatalf("desafio desligado aceito ou sem o motivo config.CHALLENGE: %v", err)
	}
	if _, err := ParseConfig(base+`,"challenge":[]}`, now, nil); !errors.Is(err, ErrConfig) {
		t.Fatal("challenge que não é objeto aceito")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
