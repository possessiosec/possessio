// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package conformance

// Cláusulas do FAPI 2.0 Security Profile (final, fev. 2025) e do perfil FAPI-BR do Open Finance Brasil (v2.2.1) que
// cabem ao servidor de recursos, conferidas pelo gate no modo de conformidade (S-0063). Cada check monta o gate
// pela API pública (ParseConfig, NewWith) e decide pedidos como a borda os entrega.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
	"possessiosec.com/possessio/go/ssfrecv"
)

type fapiFix struct {
	g      *gate.Gate
	es     *ecdsa.PrivateKey
	rs     *rsa.PrivateKey
	ed     ed25519.PrivateKey
	client *signer
	der    []byte
}

const fapiOrigin = "https://api.example.com"

func newFapi(t *testing.T, profile, require string, algs []string, rsaBits int) *fapiFix {
	t.Helper()
	f := &fapiFix{client: newSigner(t), der: selfSigned(t)}
	f.es, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.rs, _ = rsa.GenerateKey(rand.Reader, rsaBits)
	_, f.ed, _ = ed25519.GenerateKey(rand.Reader)
	pt, _ := f.es.PublicKey.Bytes()
	n, e := b64(f.rs.N.Bytes()), b64(big.NewInt(int64(f.rs.E)).Bytes())
	keys := []any{
		map[string]any{"kty": "EC", "crv": "P-256", "kid": "ES256", "x": b64(pt[1:33]), "y": b64(pt[33:])},
		map[string]any{"kty": "RSA", "kid": "PS256", "n": n, "e": e},
		map[string]any{"kty": "RSA", "kid": "RS256", "n": n, "e": e},
		map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "EdDSA", "x": b64(f.ed.Public().(ed25519.PublicKey))},
	}
	cfg := map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "algs": algs, "jwks": map[string]any{"keys": keys}},
		"edge":          map[string]any{"certificateHeader": "x-client-cert"},
		"defaultOrigin": fapiOrigin,
		"routes":        []any{map[string]any{"id": "rs", "match": "/rs/**", "backend": "rs", "require": require}},
	}
	if profile != "" {
		cfg["conformance"] = map[string]any{"profile": profile, "paths": []any{"/rs/**"}}
	}
	raw, _ := json.Marshal(cfg)
	c, err := gate.ParseConfig(string(raw), now, nil)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = gate.NewWith(c, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "k", Priv: priv}, gate.Options{})
	return f
}

// at emite um access token; bind "jkt" prende à chave DPoP do cliente, "x5t" ao certificado.
func (f *fapiFix) at(t *testing.T, alg, bind string, life int64) string {
	t.Helper()
	c := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": "alice", "iat": now.Unix(), "exp": now.Unix() + life}
	switch bind {
	case "jkt":
		jkt, _ := server.Thumbprint(f.client.jwk)
		c["cnf"] = map[string]any{"jkt": jkt}
	case "x5t":
		c["cnf"] = map[string]any{"x5t#S256": server.X5tS256(f.der)}
	}
	hb, _ := json.Marshal(map[string]any{"alg": alg, "kid": alg, "typ": "at+jwt"})
	cb, _ := json.Marshal(c)
	in := b64(hb) + "." + b64(cb)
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
	return in + "." + b64(sig)
}

// do decide um GET em /rs/x: dpop manda a prova do cliente, cert o certificado; hdr são cabeçalhos extras.
func (f *fapiFix) do(t *testing.T, rawPath, tok string, dpop, cert bool, hdr ...string) gate.Decision {
	t.Helper()
	h := map[string][]string{}
	if tok != "" {
		h["authorization"] = []string{"Bearer " + tok}
	}
	if dpop {
		h["authorization"] = []string{"DPoP " + tok}
		h["dpop"] = []string{f.client.sign(t, f.client.header(), claims("htu", fapiOrigin+"/rs/x", "ath", server.Ath(tok)))}
	}
	if cert {
		h["x-client-cert"] = []string{url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.der})))}
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		h[hdr[i]] = append(h[hdr[i]], hdr[i+1])
	}
	return f.g.Check(&gate.CheckRequest{RequestID: "r", Method: "GET", RawPath: rawPath, Authority: "api.example.com", EdgeCaller: true,
		Headers: h, SourceAddress: "203.0.113.7"})
}

func want(t *testing.T, d gate.Decision, forward bool, reason string) {
	t.Helper()
	if d.Forward != forward || (!forward && d.Reason != reason) {
		t.Fatalf("forward=%v reason=%q, want forward=%v reason=%q", d.Forward, d.Reason, forward, reason)
	}
}

const interactionID = "c2b5a7a0-6a4f-4b0e-9a1d-3f2e1d0c9b8a"

func init() {
	all := []string{"PS256", "ES256", "EdDSA", "RS256"}
	for id, fn := range map[string]func(t *testing.T){
		"FAPI2SP-5.3.4-1-header": func(t *testing.T) {
			f := newFapi(t, gate.ProfileFAPI2, "dpop", all, 2048)
			want(t, f.do(t, "/rs/x", f.at(t, "ES256", "jkt", 300), true, false), true, "")
		},
		"FAPI2SP-5.3.4-2-no-query": func(t *testing.T) {
			f := newFapi(t, gate.ProfileFAPI2, "dpop-or-mtls", all, 2048)
			want(t, f.do(t, "/rs/x?access_token="+f.at(t, "ES256", "x5t", 300), "", false, true), false, "token.OUTSIDE_AUTHORIZATION")
		},
		"FAPI2SP-5.3.4-3-validity": func(t *testing.T) {
			f := newFapi(t, gate.ProfileFAPI2, "dpop", all, 2048)
			want(t, f.do(t, "/rs/x", f.at(t, "ES256", "jkt", -120), true, false), false, "token.EXPIRED")
			tok := f.at(t, "ES256", "jkt", 300)
			want(t, f.do(t, "/rs/x", tok[:len(tok)-4]+"AAAA", true, false), false, "token.SIGNATURE")
		},
		"FAPI2SP-5.3.4-3-revocation": func(t *testing.T) {
			// o provedor revoga a sessão de alice por SET (CAEP session-revoked, push RFC 8935); o token emitido antes
			// cai na próxima requisição, ainda dentro da validade
			f := newFapi(t, gate.ProfileFAPI2, "dpop", all, 2048)
			pt, _ := f.es.PublicKey.Bytes()
			jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "ES256", "alg": "ES256", "x": b64(pt[1:33]), "y": b64(pt[33:])}}})
			recv := ssfrecv.NewReceiver(ssfrecv.Config{Issuer: "https://idp.example.com", Audience: "https://gate.example.com",
				Keys:          server.NewJwksResolver(func() (string, error) { return string(jwks), nil }, time.Minute, clock),
				SubjectIssuer: "https://idp.example.com", Clock: clock}, ssfrecv.NewMemoryStore(clock))
			priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			f.g = gate.NewWith(f.g.Config(), clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "k", Priv: priv}, gate.Options{Revocations: recv})
			tok := f.at(t, "ES256", "jkt", 300)
			want(t, f.do(t, "/rs/x", tok, true, false), true, "")
			hb, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "ES256", "typ": "secevent+jwt"})
			cb, _ := json.Marshal(map[string]any{"iss": "https://idp.example.com", "aud": "https://gate.example.com", "iat": now.Unix(), "jti": "set-1",
				"sub_id": map[string]any{"format": "iss_sub", "iss": "https://idp.example.com", "sub": "alice"},
				"events": map[string]any{ssfrecv.CAEP + "session-revoked": map[string]any{"event_timestamp": now.Unix()}}})
			in := b64(hb) + "." + b64(cb)
			sum := sha256.Sum256([]byte(in))
			r, s, _ := ecdsa.Sign(rand.Reader, f.es, sum[:])
			sig := make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
			w := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/v1/ssf/push", strings.NewReader(in+"."+b64(sig)))
			req.Header.Set("content-type", "application/secevent+jwt")
			(&ssfrecv.Push{R: recv}).ServeHTTP(w, req)
			if w.Code != 202 {
				t.Fatalf("push: %d %s", w.Code, w.Body)
			}
			want(t, f.do(t, "/rs/x", tok, true, false), false, "token.REVOKED")
		},
		"FAPI2SP-5.3.4-5-sender-constrained": func(t *testing.T) {
			f := newFapi(t, gate.ProfileFAPI2, "dpop-or-mtls", all, 2048)
			want(t, f.do(t, "/rs/x", f.at(t, "ES256", "jkt", 300), true, false), true, "")
			want(t, f.do(t, "/rs/x", f.at(t, "ES256", "x5t", 300), false, true), true, "")
			want(t, f.do(t, "/rs/x", f.at(t, "ES256", "", 300), false, true), false, "binding.UNBOUND_TOKEN")
			want(t, f.do(t, "/rs/x", f.at(t, "ES256", "", 300), true, false), false, "binding.UNBOUND_TOKEN")
		},
		"FAPI2SP-5.4.1-algs": func(t *testing.T) {
			f := newFapi(t, gate.ProfileFAPI2, "dpop", all, 2048)
			for _, alg := range []string{"PS256", "ES256", "EdDSA"} {
				want(t, f.do(t, "/rs/x", f.at(t, alg, "jkt", 300), true, false), true, "")
			}
			want(t, f.do(t, "/rs/x", f.at(t, "RS256", "jkt", 300), true, false), false, "token.ALG_PROFILE")
		},
		"FAPI2SP-5.4.1-rsa-2048": func(t *testing.T) {
			f := newFapi(t, gate.ProfileFAPI2, "dpop", all, 1024)
			want(t, f.do(t, "/rs/x", f.at(t, "PS256", "jkt", 300), true, false), false, "token.UNKNOWN_KEY")
		},
		"FAPIBR-6.2-ps256": func(t *testing.T) {
			f := newFapi(t, gate.ProfileOFB, "mtls", all, 2048)
			want(t, f.do(t, "/rs/x", f.at(t, "PS256", "x5t", 300), false, true, gate.InteractionHeader, interactionID), true, "")
			want(t, f.do(t, "/rs/x", f.at(t, "ES256", "x5t", 300), false, true, gate.InteractionHeader, interactionID), false, "token.ALG_PROFILE")
		},
		"FAPIBR-5.2.9-interaction-id": func(t *testing.T) {
			f := newFapi(t, gate.ProfileOFB, "mtls", all, 2048)
			d := f.do(t, "/rs/x", f.at(t, "PS256", "x5t", 300), false, true, gate.InteractionHeader, interactionID)
			want(t, d, true, "")
			if d.ResponseHeaders[gate.InteractionHeader] != interactionID || d.Set[gate.InteractionHeader] != interactionID {
				t.Fatalf("interaction id not echoed: %v %v", d.ResponseHeaders, d.Set)
			}
			want(t, f.do(t, "/rs/x", f.at(t, "PS256", "x5t", 300), false, true), false, "fapi.INTERACTION_ID_MISSING")
		},
		"FAPIBR-5.1.11-token-lifetime": func(t *testing.T) {
			f := newFapi(t, gate.ProfileOFB, "mtls", all, 2048)
			want(t, f.do(t, "/rs/x", f.at(t, "PS256", "x5t", 900), false, true, gate.InteractionHeader, interactionID), true, "")
			want(t, f.do(t, "/rs/x", f.at(t, "PS256", "x5t", 901), false, true, gate.InteractionHeader, interactionID), false, "token.LIFETIME_PROFILE")
		},
		"FAPI1ADV-6.2.1-certificate-bound": func(t *testing.T) {
			f := newFapi(t, gate.ProfileOFB, "mtls", all, 2048)
			want(t, f.do(t, "/rs/x", f.at(t, "PS256", "x5t", 300), false, false, gate.InteractionHeader, interactionID), false, "cert.MISSING")
			want(t, f.do(t, "/rs/x", f.at(t, "PS256", "", 300), false, true, gate.InteractionHeader, interactionID), false, "binding.UNBOUND_TOKEN")
			other := selfSigned(t)
			f.der, other = other, f.der
			tok := f.at(t, "PS256", "x5t", 300)
			f.der = other
			want(t, f.do(t, "/rs/x", tok, false, true, gate.InteractionHeader, interactionID), false, "binding.CERTIFICATE_MISMATCH")
		},
	} {
		checks[id] = fn
	}
}
