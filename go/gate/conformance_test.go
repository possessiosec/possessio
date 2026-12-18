// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

// Modo de conformidade (S-0063): perfis FAPI 2.0 Security Profile (fapi2-sp) e Open Finance Brasil FAPI-BR
// (ofb-fapi-br) no papel de servidor de recursos, e as rotas mtls e dpop-or-mtls (RFC 8705). Regras: BK-FP01, BK-FP02,
// BK-FP03, BK-FP04, BK-FP05, BK-FP06, BK-FP07, BK-FP08, BK-FP09.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

type cfFix struct {
	g      *Gate
	now    time.Time
	es     *ecdsa.PrivateKey
	rs     *rsa.PrivateKey
	ed     ed25519.PrivateKey
	client *ecdsa.PrivateKey
	cert   *devCert
	jti    atomic.Int64
}

const cfCertHeader = "x-client-cert"

func cfRaw(t *testing.T, f *cfFix, algs []string, conformance map[string]any, routes []any) string {
	t.Helper()
	esJWK := pubJWK(f.es)
	esJWK["kid"], esJWK["alg"] = "es", "ES256"
	rsJWK := map[string]any{"kty": "RSA", "kid": "ps", "alg": "PS256", "n": b64u.EncodeToString(f.rs.N.Bytes()),
		"e": b64u.EncodeToString(big.NewInt(int64(f.rs.E)).Bytes())}
	rs256 := map[string]any{"kty": "RSA", "kid": "rs", "alg": "RS256", "n": rsJWK["n"], "e": rsJWK["e"]}
	edJWK := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": b64u.EncodeToString(f.ed.Public().(ed25519.PublicKey))}
	tok := map[string]any{"issuer": "https://idp.example.com", "audience": "api",
		"jwks": map[string]any{"keys": []any{esJWK, rsJWK, rs256, edJWK}}}
	if algs != nil {
		tok["algs"] = algs
	}
	root := map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         tok,
		"edge":          map[string]any{"certificateHeader": cfCertHeader},
		"defaultOrigin": chOrigin,
		"routes":        routes,
	}
	if conformance != nil {
		root["conformance"] = conformance
	}
	raw, _ := json.Marshal(root)
	return string(raw)
}

func cfRoute(id, match, require string) map[string]any {
	return map[string]any{"id": id, "match": match, "backend": id, "require": require}
}

func newCF(t *testing.T, algs []string, conformance map[string]any, routes ...any) *cfFix {
	t.Helper()
	f := &cfFix{now: devNow}
	f.es, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.rs, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, f.ed, _ = ed25519.GenerateKey(rand.Reader)
	f.client, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.cert = devIssue(t, "client", ec(t), nil, false)
	cfg, err := ParseConfig(cfRaw(t, f, algs, conformance, routes), f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return f.now }
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{Kid: "k", Priv: priv}, Options{})
	return f
}

// jws assina com o alg pedido (ES256, PS256, RS256, EdDSA).
func (f *cfFix) jws(alg string, payload map[string]any) string {
	kid := map[string]string{"ES256": "es", "PS256": "ps", "RS256": "rs", "EdDSA": "ed"}[alg]
	h, _ := json.Marshal(map[string]any{"alg": alg, "typ": "at+jwt", "kid": kid})
	p, _ := json.Marshal(payload)
	in := b64u.EncodeToString(h) + "." + b64u.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	var sig []byte
	switch alg {
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, f.es, sum[:])
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "PS256":
		sig, _ = rsa.SignPSS(rand.Reader, f.rs, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, f.rs, crypto.SHA256, sum[:])
	case "EdDSA":
		sig = ed25519.Sign(f.ed, []byte(in))
	}
	return in + "." + b64u.EncodeToString(sig)
}

type bind int

const (
	unbound bind = iota
	bindJKT
	bindCert
)

func (f *cfFix) token(alg string, b bind, life int64) string {
	now := f.now.Unix()
	c := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": "user-1", "iat": now, "exp": now + life}
	switch b {
	case bindJKT:
		jkt, _ := server.Thumbprint(pubJWK(f.client))
		c["cnf"] = map[string]any{"jkt": jkt}
	case bindCert:
		c["cnf"] = map[string]any{"x5t#S256": server.X5tS256(f.cert.der)}
	}
	return f.jws(alg, c)
}

// req monta o pedido: dpop põe o esquema DPoP e a prova; cert manda o certificado pela borda.
func (f *cfFix) req(path, tok string, dpop, cert bool, hdr ...string) *CheckRequest {
	r := &CheckRequest{RequestID: "r", Method: "GET", RawPath: path, Authority: "api.example.com", EdgeCaller: true,
		Headers: map[string][]string{}, SourceAddress: "203.0.113.7"}
	if tok != "" {
		r.Headers["authorization"] = []string{"Bearer " + tok}
	}
	if dpop {
		r.Headers["authorization"] = []string{"DPoP " + tok}
		r.Headers["dpop"] = []string{sign(f.client, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(f.client)},
			map[string]any{"jti": fmt.Sprintf("jti-%08d", f.jti.Add(1)), "htm": "GET", "htu": chOrigin + path, "iat": f.now.Unix(), "ath": server.Ath(tok)})}
	}
	if cert {
		r.Headers[cfCertHeader] = []string{url.QueryEscape(pemText(f.cert))}
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Headers[hdr[i]] = append(r.Headers[hdr[i]], hdr[i+1])
	}
	return r
}

var fapi2 = map[string]any{"profile": ProfileFAPI2, "paths": []any{"/fapi/**"}}
var ofb = map[string]any{"profile": ProfileOFB, "paths": []any{"/open-banking/**"}}

const iid = "3F1E9D6A-2B4C-4D8E-9A0B-1C2D3E4F5A6B"

func expect(t *testing.T, name string, d Decision, forward bool, reason string) {
	t.Helper()
	if d.Forward != forward || (!forward && d.Reason != reason) {
		t.Errorf("%s: forward=%v motivo=%q (status %d), esperado forward=%v motivo=%q", name, d.Forward, d.Reason, d.Status, forward, reason)
	}
}

// ST-886: caminho do perfil em monitor recusa o arquivo.
func TestConformanceConfigRefusals(t *testing.T) {
	f := &cfFix{now: devNow}
	f.es, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.rs, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, f.ed, _ = ed25519.GenerateKey(rand.Reader)
	monitor := cfRoute("fapi", "/fapi/accounts/**", "dpop")
	monitor["mode"], monitor["owner"], monitor["setAt"], monitor["expiresAt"] = "monitor", "team", "2026-11-28T08:00:00Z", "2026-12-10T08:00:00Z"
	cases := []struct {
		name   string
		algs   []string
		conf   map[string]any
		routes []any
		code   string
	}{
		{"perfil desconhecido", nil, map[string]any{"profile": "fapi1", "paths": []any{"/x/**"}}, nil, "config.CONFORMANCE"},
		{"sem paths", nil, map[string]any{"profile": ProfileFAPI2}, nil, "config.CONFORMANCE"},
		{"caminho com curinga no meio", nil, map[string]any{"profile": ProfileFAPI2, "paths": []any{"/a/*/b"}}, nil, "config.CONFORMANCE"},
		{"algoritmo none", []string{"none"}, nil, nil, "config.TOKEN_ALGS"},
		{"FAPI 2.0 só com RS256", []string{"RS256"}, fapi2, nil, "config.CONFORMANCE_ALGS"},
		{"FAPI-BR sem PS256", []string{"ES256", "EdDSA"}, ofb, nil, "config.CONFORMANCE_ALGS"},
		{"rota dbsc no caminho FAPI", []string{"ES256"}, fapi2, []any{cfRoute("w", "/fapi/web/**", "dbsc")}, "config.MODULE_MISSING"},
		{"rota DPoP no caminho FAPI-BR", []string{"PS256"}, ofb, []any{cfRoute("o", "/open-banking/accounts/**", "dpop")}, "config.CONFORMANCE_REQUIRE"},
		{"rota dpop-or-mtls no FAPI-BR", []string{"PS256"}, ofb, []any{cfRoute("o", "/open-banking/**", "dpop-or-mtls")}, "config.CONFORMANCE_REQUIRE"},
		{"rota em monitor no caminho FAPI", []string{"ES256"}, fapi2, []any{monitor}, "config.CONFORMANCE_MODE"},
	}
	for _, c := range cases {
		_, err := ParseConfig(cfRaw(t, f, c.algs, c.conf, c.routes), f.now, nil)
		var ce *ConfigError
		if !errors.As(err, &ce) || ce.Code != c.code {
			t.Errorf("%s: erro %v, esperado %s", c.name, err, c.code)
		}
	}
	// a mesma rota em monitor fora do caminho do perfil carrega
	out := cfRoute("legado", "/legado/**", "dpop")
	out["mode"], out["owner"], out["setAt"], out["expiresAt"] = "monitor", "team", "2026-11-28T08:00:00Z", "2026-12-10T08:00:00Z"
	if _, err := ParseConfig(cfRaw(t, f, []string{"ES256"}, fapi2, []any{out}), f.now, nil); err != nil {
		t.Errorf("rota relaxada fora do perfil recusada: %v", err)
	}
}

// O bundle do sync troca as rotas, mas não tira um caminho do perfil nem o relaxa (ST-880).
func TestConformanceSyncBundleCannotLeaveProfile(t *testing.T) {
	f := newCF(t, []string{"PS256"}, ofb, cfRoute("ob", "/open-banking/**", "mtls"))
	for _, rt := range []map[string]any{
		cfRoute("ob", "/open-banking/**", "dpop"),
		cfRoute("ob", "/open-banking/accounts/**", "dpop+device"),
	} {
		if err := f.g.ApplyPolicy([]any{rt}, "v2", f.now); err == nil {
			t.Errorf("bundle com %v aceito", rt["require"])
		}
	}
	if err := f.g.ApplyPolicy([]any{cfRoute("ob", "/open-banking/**", "dpop+device+mtls")}, "v3", f.now); err != nil {
		t.Errorf("bundle conforme recusado: %v", err)
	}
}

// ST-881 (algoritmo fora do perfil), ST-882 (ao portador), ST-884 (id de interação).
func TestConformanceFAPI2DpopRoute(t *testing.T) {
	f := newCF(t, []string{"ES256", "PS256", "EdDSA", "RS256"}, fapi2, cfRoute("fapi", "/fapi/**", "dpop"))
	p := "/fapi/accounts"
	for _, alg := range []string{"ES256", "PS256", "EdDSA"} {
		d := f.g.Check(f.req(p, f.token(alg, bindJKT, 600), true, false))
		expect(t, alg+" vinculado", d, true, "")
		if !uuidRe.MatchString(d.ResponseHeaders[InteractionHeader]) || d.Set[InteractionHeader] != d.ResponseHeaders[InteractionHeader] {
			t.Errorf("%s: x-fapi-interaction-id gerado %q / %q", alg, d.ResponseHeaders[InteractionHeader], d.Set[InteractionHeader])
		}
	}
	expect(t, "RS256 fora do perfil", f.g.Check(f.req(p, f.token("RS256", bindJKT, 600), true, false)), false, "token.ALG_PROFILE")
	expect(t, "ao portador", f.g.Check(f.req(p, f.token("ES256", unbound, 600), false, false)), false, "proof.MISSING")
	expect(t, "ao portador com prova", f.g.Check(f.req(p, f.token("ES256", unbound, 600), true, false)), false, "binding.UNBOUND_TOKEN")
	q := f.req(p+"?access_token="+f.token("ES256", bindJKT, 600), "", false, false)
	if d := f.g.Check(q); d.Forward {
		t.Error("token na query passou")
	}
	d := f.g.Check(f.req(p, f.token("ES256", bindJKT, 600), true, false, InteractionHeader, iid))
	expect(t, "eco do id", d, true, "")
	if d.ResponseHeaders[InteractionHeader] != strings.ToLower(iid) {
		t.Errorf("eco %q", d.ResponseHeaders[InteractionHeader])
	}
	d = f.g.Check(f.req(p, f.token("ES256", bindJKT, 600), true, false, InteractionHeader, "abc"))
	expect(t, "id inválido", d, false, "fapi.INTERACTION_ID_INVALID")
	if d.Status != 400 || !uuidRe.MatchString(d.ResponseHeaders[InteractionHeader]) {
		t.Errorf("id inválido: status %d, id %q", d.Status, d.ResponseHeaders[InteractionHeader])
	}
	expect(t, "id repetido", f.g.Check(f.req(p, f.token("ES256", bindJKT, 600), true, false, InteractionHeader, iid, InteractionHeader, iid)),
		false, "fapi.INTERACTION_ID_INVALID")
	// fora do caminho do perfil o RS256 segue aceito e não há id
	d = f.g.Check(f.req("/outra", f.token("RS256", bindJKT, 600), true, false))
	expect(t, "RS256 fora do perfil de caminho", d, true, "")
	if _, has := d.ResponseHeaders[InteractionHeader]; has {
		t.Error("id fora do perfil")
	}
}

// FAPI 2.0 §5.3.4 item 5: DPoP ou mTLS. A rota dpop-or-mtls aceita os dois e nunca o token ao portador (ST-882, ST-883).
func TestConformanceFAPI2DpopOrMtls(t *testing.T) {
	f := newCF(t, []string{"ES256"}, fapi2, cfRoute("fapi", "/fapi/**", "dpop-or-mtls"))
	p := "/fapi/payments"
	expect(t, "mTLS", f.g.Check(f.req(p, f.token("ES256", bindCert, 600), false, true)), true, "")
	expect(t, "DPoP", f.g.Check(f.req(p, f.token("ES256", bindJKT, 600), true, false)), true, "")
	expect(t, "cert-bound com prova DPoP e certificado", f.g.Check(f.req(p, f.token("ES256", bindCert, 600), true, true)), true, "")
	expect(t, "cert-bound sem certificado", f.g.Check(f.req(p, f.token("ES256", bindCert, 600), false, false)), false, "binding.MISSING_CERTIFICATE")
	expect(t, "ao portador com certificado", f.g.Check(f.req(p, f.token("ES256", unbound, 600), false, true)), false, "binding.UNBOUND_TOKEN")
	expect(t, "ao portador com prova DPoP", f.g.Check(f.req(p, f.token("ES256", unbound, 600), true, false)), false, "binding.UNBOUND_TOKEN")
	expect(t, "jkt-bound sem prova", f.g.Check(f.req(p, f.token("ES256", bindJKT, 600), false, false)), false, "binding.DOWNGRADE")
	expect(t, "sem token", f.g.Check(f.req(p, "", false, true)), false, "token.MISSING")
	other := devIssue(t, "outro", ec(t), nil, false)
	r := f.req(p, f.token("ES256", bindCert, 600), false, false)
	r.Headers[cfCertHeader] = []string{url.QueryEscape(pemText(other))}
	expect(t, "certificado de outro cliente", f.g.Check(r), false, "binding.CERTIFICATE_MISMATCH")
}

// FAPI-BR: mTLS (RFC 8705), PS256, x-fapi-interaction-id obrigatório e vida do token até 900 s (ST-881, ST-884, ST-885).
func TestConformanceOFB(t *testing.T) {
	f := newCF(t, []string{"PS256", "ES256"}, ofb, cfRoute("ob", "/open-banking/**", "mtls"))
	p := "/open-banking/accounts/v2/accounts"
	ok := f.req(p, f.token("PS256", bindCert, 900), false, true, InteractionHeader, iid)
	d := f.g.Check(ok)
	expect(t, "conforme", d, true, "")
	if d.Set[InteractionHeader] != strings.ToLower(iid) || d.ResponseHeaders[InteractionHeader] != strings.ToLower(iid) {
		t.Errorf("id %q / %q", d.Set[InteractionHeader], d.ResponseHeaders[InteractionHeader])
	}
	d = f.g.Check(f.req(p, f.token("PS256", bindCert, 600), false, true))
	expect(t, "sem id", d, false, "fapi.INTERACTION_ID_MISSING")
	if d.Status != 400 || !uuidRe.MatchString(d.ResponseHeaders[InteractionHeader]) {
		t.Errorf("sem id: status %d, id %q", d.Status, d.ResponseHeaders[InteractionHeader])
	}
	expect(t, "ES256", f.g.Check(f.req(p, f.token("ES256", bindCert, 600), false, true, InteractionHeader, iid)), false, "token.ALG_PROFILE")
	expect(t, "vida 1200 s", f.g.Check(f.req(p, f.token("PS256", bindCert, 1200), false, true, InteractionHeader, iid)), false, "token.LIFETIME_PROFILE")
	expect(t, "sem certificado", f.g.Check(f.req(p, f.token("PS256", bindCert, 600), false, false, InteractionHeader, iid)), false, "cert.MISSING")
	d = f.g.Check(f.req(p, f.token("PS256", unbound, 600), false, true, InteractionHeader, iid))
	expect(t, "ao portador", d, false, "binding.UNBOUND_TOKEN")
	if h := d.ResponseHeaders["www-authenticate"]; !strings.HasPrefix(h, "Bearer ") || !strings.Contains(h, `error="invalid_token"`) {
		t.Errorf("desafio %q", d.ResponseHeaders["www-authenticate"])
	}
	// rota larga (a padrão, dpop) servindo caminho do perfil: recusa fechada
	g := newCF(t, []string{"PS256"}, ofb, cfRoute("ob", "/open-banking/accounts/**", "mtls"))
	expect(t, "rota padrão no perfil", g.g.Check(g.req("/open-banking/payments", g.token("PS256", bindCert, 600), false, true, InteractionHeader, iid)),
		false, "fapi.ROUTE_REQUIRE")
}

// Rota mtls sem perfil: o mesmo RFC 8705, para o legado que já tem o certificado do cliente e não fala DPoP.
func TestMtlsRouteWithoutProfile(t *testing.T) {
	f := newCF(t, nil, nil, cfRoute("m", "/m/**", "mtls"))
	expect(t, "cert-bound", f.g.Check(f.req("/m/x", f.token("ES256", bindCert, 600), false, true)), true, "")
	expect(t, "ao portador", f.g.Check(f.req("/m/x", f.token("ES256", unbound, 600), false, true)), false, "binding.UNBOUND_TOKEN")
	expect(t, "jkt-bound", f.g.Check(f.req("/m/x", f.token("ES256", bindJKT, 600), true, true)), false, "binding.MISSING_PROOF")
	if !f.g.Config().HasMutualTLSRoute() {
		t.Error("rota mtls não pede certificado à borda")
	}
	// PS256 e EdDSA ficam fora do padrão (RS256, ES256) até token.algs os pôr
	expect(t, "PS256 sem token.algs", f.g.Check(f.req("/m/x", f.token("PS256", bindCert, 600), false, true)), false, "token.ALG")
}

// Dois hosts no mesmo caminho, perfil só num deles: o perfil segue a mesma regra de host do RouteForHost. O app de
// outro host declarado não herda o perfil (nem para recusar a carga), e o host que nenhuma rota declara continua no
// perfil (falha fechada).
func TestConformanceTwoHostsSamePath(t *testing.T) {
	a := map[string]any{"id": "a", "match": "/fapi/**", "backend": "a", "require": "mtls", "origin": "https://a.example.com"}
	b := map[string]any{"id": "b", "match": "/fapi/**", "backend": "b", "require": "dpop", "mode": "monitor", "owner": "team", "setAt": "2026-11-28T00:00:00Z", "expiresAt": "2026-12-10T00:00:00Z", "origin": "https://b.example.com"}
	prof := map[string]any{"profile": ProfileOFB, "paths": []any{"/fapi/**"}, "origin": "https://a.example.com"}
	f := newCF(t, []string{"PS256"}, prof, a, b)
	at := func(host string, r *CheckRequest) *CheckRequest { r.Authority = host; return r }
	p := "/fapi/accounts"
	expect(t, "a sem id", f.g.Check(at("a.example.com", f.req(p, f.token("PS256", bindCert, 600), false, true))), false, "fapi.INTERACTION_ID_MISSING")
	expect(t, "a conforme", f.g.Check(at("A.example.com:443", f.req(p, f.token("PS256", bindCert, 600), false, true, InteractionHeader, iid))), true, "")
	d := f.g.Check(at("b.example.com", f.req(p, f.token("PS256", unbound, 600), false, false)))
	if d.ResponseHeaders[InteractionHeader] != "" || d.Mode != "monitor" {
		t.Errorf("b herdou o perfil: modo %q, id %q, motivo %q", d.Mode, d.ResponseHeaders[InteractionHeader], d.Reason)
	}
	expect(t, "host não declarado", f.g.Check(at("c.example.com", f.req(p, f.token("PS256", bindCert, 600), false, true))), false, "fapi.INTERACTION_ID_MISSING")
	expect(t, "sem host", f.g.Check(at("", f.req(p, f.token("PS256", bindCert, 600), false, true))), false, "fapi.INTERACTION_ID_MISSING")
	// a rota do host do perfil continua obrigada a cumprir o perfil na carga
	bad := map[string]any{"id": "a", "match": "/fapi/**", "backend": "a", "require": "dpop", "mode": "monitor", "owner": "team", "setAt": "2026-11-28T00:00:00Z", "expiresAt": "2026-12-10T00:00:00Z", "origin": "https://a.example.com"}
	g := &cfFix{now: devNow}
	g.es, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.rs, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, g.ed, _ = ed25519.GenerateKey(rand.Reader)
	if _, err := ParseConfig(cfRaw(t, g, []string{"PS256"}, prof, []any{bad, b}), devNow, nil); err == nil || !strings.Contains(err.Error(), "CONFORMANCE") {
		t.Errorf("rota do host do perfil fora do perfil carregou: %v", err)
	}
	// sem origin no bloco, o perfil vale em todo host: a rota de b no mesmo caminho tem de cumprir o perfil
	noOrigin := map[string]any{"profile": ProfileOFB, "paths": []any{"/fapi/**"}}
	if _, err := ParseConfig(cfRaw(t, g, []string{"PS256"}, noOrigin, []any{a, b}), devNow, nil); err == nil || !strings.Contains(err.Error(), "CONFORMANCE_REQUIRE") {
		t.Errorf("perfil sem origin deixou b fora: %v", err)
	}
	// sem origin, o host declarado continua no perfil na hora do pedido
	h := newCF(t, []string{"PS256"}, noOrigin, a)
	expect(t, "sem origin, host declarado", h.g.Check(at("a.example.com", h.req(p, h.token("PS256", bindCert, 600), false, true))), false, "fapi.INTERACTION_ID_MISSING")
	// origin que nenhuma rota declara (erro de digitação) tiraria o host real do perfil: recusa na carga
	typo := map[string]any{"profile": ProfileOFB, "paths": []any{"/fapi/**"}, "origin": "https://a.exmple.com"}
	if _, err := ParseConfig(cfRaw(t, g, []string{"PS256"}, typo, []any{a, b}), devNow, nil); err == nil || !strings.Contains(err.Error(), "CONFORMANCE_ORIGIN") {
		t.Errorf("origin sem rota carregou: %v", err)
	}
}
