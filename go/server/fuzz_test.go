// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Fuzzing nativo dos parsers que veem entrada da rede antes de qualquer autenticação (BK-EX40..EX44).
// O corpus semente fica em testdata/fuzz/<Alvo>; todo `go test` roda o corpus como regressão, e a lane
// `fuzz` da CI roda cada alvo por um tempo curto. Qualquer pânico é achado bloqueante.
//
//	go test -run '^$' -fuzz '^FuzzXfcc$' -fuzztime 30s ./server/

// Chave fixa só de teste: as sementes do JWS e do DPoP precisam continuar válidas entre execuções.
func fuzzKey(tb testing.TB) *ecdsa.PrivateKey {
	d := sha256.Sum256([]byte("possessio fuzz key (somente teste)"))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

func fuzzJwks(k *ecdsa.PrivateKey) string {
	pub, _ := k.PublicKey.Bytes() // 0x04 || X || Y
	return `{"keys":[{"kty":"EC","crv":"P-256","kid":"fuzz","alg":"ES256","use":"sig","x":"` +
		b64(pub[1:33]) + `","y":"` + b64(pub[33:65]) + `"}]}`
}

const fuzzNow = 1_800_000_000

func es256(k *ecdsa.PrivateKey, header, payload string) string {
	in := b64([]byte(header)) + "." + b64([]byte(payload))
	h := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64(sig)
}

func fuzzVerifier(k *ecdsa.PrivateKey) *TokenVerifier {
	clock := func() time.Time { return time.Unix(fuzzNow, 0) }
	jwks := fuzzJwks(k)
	return &TokenVerifier{Keys: NewJwksResolver(func() (string, error) { return jwks, nil }, time.Minute, clock),
		Issuer: "https://idp.example.com", Audience: "api", Clock: clock, Skew: time.Minute}
}

func validToken(k *ecdsa.PrivateKey) string {
	return es256(k, `{"alg":"ES256","kid":"fuzz","typ":"JWT"}`,
		`{"iss":"https://idp.example.com","aud":"api","sub":"s1","iat":`+strconv.Itoa(fuzzNow)+`,"exp":`+strconv.Itoa(fuzzNow+300)+
			`,"cnf":{"jkt":"G9ol8e9mtK3hkxTRXx85tzx5jag3GduPbyBk7I8g62c"}}`)
}

// FuzzJWS: access token compacto (cabeçalho, claims e assinatura) e o JWKS.
func FuzzJWS(f *testing.F) {
	k := fuzzKey(f)
	f.Add(validToken(k))
	f.Add("a.b.c")
	f.Add(`eyJhbGciOiJub25lIn0.e30.`)
	v := fuzzVerifier(k)
	f.Fuzz(func(t *testing.T, jwt string) {
		claims, err := v.Verify(jwt)
		if err == nil && claims == nil {
			t.Fatal("token aceito sem claims")
		}
		if err == nil && claims["sub"] == nil {
			t.Fatal("token aceito sem sub")
		}
		_, _ = parseJwks(jwt) // o mesmo texto como JWKS: o parser do JWKS também vê entrada externa
	})
}

// vectorProof é o proof do vetor da spec (spec/vectors/vectors.json), lido de lá para não duplicar o JWT.
func vectorProof(tb testing.TB) (jwt, tok, method, url, nonce string) {
	p := loadVectors(tb)["proof"].(map[string]any)
	return p["jwt"].(string), p["accessToken"].(string), p["method"].(string), p["url"].(string), p["nonce"].(string)
}

// FuzzDPoP: o proof DPoP inteiro (RFC 9449 §4.3), com o vetor da spec como semente válida.
func FuzzDPoP(f *testing.F) {
	jwt, tok, method, url, nonce := vectorProof(f)
	f.Add(jwt)
	f.Add(strings.Replace(jwt, ".", "..", 1))
	f.Add("eyJ0eXAiOiJkcG9wK2p3dCJ9.e30.")
	now := time.Unix(fuzzNow, 0)
	f.Fuzz(func(t *testing.T, proof string) {
		// Validador novo a cada entrada: o replay da semente não pode mascarar o resto.
		v := NewValidator(ValidatorConfig{Clock: func() time.Time { return now }, Nonces: setOf{nonce: true}, RequireNonce: true})
		p, err := v.Check(DPoPRequest{DPoP: []string{proof}, Method: method, HTU: url, AccessToken: &tok})
		if err == nil && (p == nil || len(p.JKT) != 43 || p.JTI == "") {
			t.Fatalf("proof aceito com jkt/jti inválido: %+v", p)
		}
		if err == nil && proof != jwt {
			// Só duas diferenças podem ser aceitas: OWS em volta do valor (SP e HTAB, RFC 9110 §5.5) e a
			// maleabilidade do ES256, (r, n-s). Qualquer outra mudança aceita é bug.
			if !sameExceptSignature(strings.Trim(proof, " \t"), jwt) {
				t.Fatalf("proof alterado aceito: %q", proof)
			}
		}
	})
}

func sameExceptSignature(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	return len(pa) == 3 && len(pb) == 3 && pa[0] == pb[0] && pa[1] == pb[1]
}

// FuzzXfcc: o cabeçalho x-forwarded-client-cert e os campos Cert e Chain.
func FuzzXfcc(f *testing.F) {
	f.Add(`By=spiffe://example.org/gate;Hash=c6c611fe868b3e17d09e927a17d73fa56b146a9de5b5bb9500effd4c521714ed;Cert="-----BEGIN%20CERTIFICATE-----%0AMIIB%0A-----END%20CERTIFICATE-----%0A";URI=urn:possessio:device:1`)
	f.Add(`Hash=00;Subject="CN=a,O=\"b\"";DNS=a;DNS=b,Hash=11`)
	f.Add(`Cert="%ZZ"`)
	f.Fuzz(func(t *testing.T, h string) {
		els, err := ParseXfccLimited(h)
		if err != nil {
			return
		}
		if len(h) > MaxXfccBytes {
			t.Fatal("XFCC acima do teto foi dividido")
		}
		for _, el := range els {
			_, _ = el.X5t()
			der, _, err := el.CertificateDERLimited(DefaultCertLimits.MaxCertDER)
			if err == nil && len(der) > DefaultCertLimits.MaxCertDER {
				t.Fatal("DER acima do teto saiu do XFCC")
			}
			chain, err := el.ChainDERLimited(DefaultCertLimits.MaxDepth + 1)
			if err == nil && len(chain) > DefaultCertLimits.MaxDepth+1 {
				t.Fatal("Chain com certificados demais")
			}
		}
	})
}

// fuzzPKI: CA de aparelhos fixa no arquivo de sementes para o alvo do certificado.
func fuzzPolicy(tb testing.TB, caPEM []byte) *ClientCertPolicy {
	p, err := NewClientCertPolicy(caPEM, DefaultCertLimits, func() time.Time { return certNow })
	if err != nil {
		tb.Fatal(err)
	}
	return p
}

// FuzzClientCert: DER do certificado do aparelho pela política inteira (pré-parse, forma, cadeia).
func FuzzClientCert(f *testing.F) {
	caPEM, err := os.ReadFile(filepath.Join("testdata", "fuzz-device-ca.pem"))
	if err != nil {
		f.Fatal(err)
	}
	pol := fuzzPolicy(f, caPEM)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		c, err := pol.Check(der, nil)
		if err == nil {
			if len(der) > DefaultCertLimits.MaxCertDER || !keyAllowed(c, false) || !allowedSignatures[c.SignatureAlgorithm] {
				t.Fatal("certificado fora da política aceito")
			}
		}
		if _, err := CheckCertShape(DefaultCertLimits, der); err == nil && len(der) > DefaultCertLimits.MaxCertDER {
			t.Fatal("forma aceita acima do teto")
		}
	})
}

// FuzzHTU: normalização do htu (RFC 9449 §4.3 item 9, RFC 3986 §6.2.2/6.2.3). Idempotente e estável.
func FuzzHTU(f *testing.F) {
	for _, s := range []string{"https://api.example.com/v1/transfers", "HTTPS://API.Example.COM:443/a/%7e/b?q#f",
		"http://[::1]:8080/x", "https://a.example/%2F..%2f", "https://user@a.example/", "https://a.example:0443/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := NormalizeHTU(s)
		if err != nil {
			return
		}
		n2, err := NormalizeHTU(n)
		if err != nil || n2 != n {
			t.Fatalf("normalização não idempotente: %q → %q → %q (%v)", s, n, n2, err)
		}
		if strings.ContainsAny(n, "?#") {
			t.Fatalf("htu normalizado com query ou fragmento: %q", n)
		}
	})
}

// TestWriteFuzzSeeds regenera testdata/fuzz e a CA de aparelhos do alvo do certificado. Só com
// POSSESSIO_WRITE_FUZZ_SEEDS=1; as sementes ficam versionadas.
func TestWriteFuzzSeeds(t *testing.T) {
	if os.Getenv("POSSESSIO_WRITE_FUZZ_SEEDS") != "1" {
		t.Skip("POSSESSIO_WRITE_FUZZ_SEEDS=1 para regenerar o corpus semente")
	}
	write := func(target, name, typ string, v any) {
		dir := filepath.Join("testdata", "fuzz", target)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		var lit string
		switch x := v.(type) {
		case string:
			lit = "string(" + strconv.Quote(x) + ")"
		case []byte:
			lit = "[]byte(" + strconv.Quote(string(x)) + ")"
		}
		_ = typ
		if err := os.WriteFile(filepath.Join(dir, name), []byte("go test fuzz v1\n"+lit+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	k := fuzzKey(t)
	write("FuzzJWS", "valid-es256", "string", validToken(k))
	write("FuzzJWS", "crit-header", "string", es256(k, `{"alg":"ES256","kid":"fuzz","crit":["x"]}`, `{"sub":"s"}`))
	write("FuzzJWS", "alg-none", "string", b64([]byte(`{"alg":"none"}`))+"."+b64([]byte(`{"sub":"s"}`))+".")
	write("FuzzJWS", "deep-json", "string", b64([]byte(strings.Repeat("[", 4000)))+".e30.c2ln")
	jwt, _, _, _, _ := vectorProof(t)
	write("FuzzDPoP", "vector", "string", jwt)
	parts := strings.Split(jwt, ".")
	write("FuzzDPoP", "high-s", "string", parts[0]+"."+parts[1]+"."+highS(parts[2]))
	write("FuzzDPoP", "two-dots", "string", jwt+".")

	p := newPKI(t)
	leaf := issue(t, "fuzz-device", p256(t), p.inter, false)
	if err := os.WriteFile(filepath.Join("testdata", "fuzz-device-ca.pem"), pemOf(p.root, p.inter), 0o600); err != nil {
		t.Fatal(err)
	}
	write("FuzzClientCert", "valid-leaf", "[]byte", leaf.der)
	write("FuzzClientCert", "intermediate", "[]byte", p.inter.der)
	write("FuzzClientCert", "truncated", "[]byte", leaf.der[:len(leaf.der)/2])
	xfcc := `By=spiffe://example.org/gate;Hash=` + fmt.Sprintf("%x", sha256.Sum256(leaf.der)) + `;Cert="` +
		strings.ReplaceAll(string(pemOf(leaf)), "\n", "%0A") + `";URI=urn:possessio:device:fuzz`
	write("FuzzXfcc", "envoy-sanitize-set", "string", xfcc)
	write("FuzzXfcc", "with-chain", "string", xfcc+`;Chain="`+strings.ReplaceAll(string(pemOf(leaf, p.inter)), "\n", "%0A")+`"`)
	write("FuzzXfcc", "two-hops", "string", xfcc+","+xfcc)
	write("FuzzHTU", "ipv6-zone", "string", "https://[fe80::1%25en0]/x")
	write("FuzzHTU", "dot-segments", "string", "https://a.example/a/./b/../c")
}

// highS troca s por n-s: a mesma assinatura ECDSA na outra forma (maleabilidade).
func highS(sig string) string {
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || len(raw) != 64 {
		return sig
	}
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(raw[32:])
	s.Sub(n, s)
	out := append([]byte{}, raw[:32]...)
	out = append(out, s.FillBytes(make([]byte, 32))...)
	return base64.RawURLEncoding.EncodeToString(out)
}

// As sementes válidas precisam passar: senão o fuzzer nunca chega ao fim do caminho de aceitação.
func TestFuzzSeedsReachAcceptance(t *testing.T) {
	k := fuzzKey(t)
	if _, err := fuzzVerifier(k).Verify(validToken(k)); err != nil {
		t.Fatalf("semente do JWS recusada: %v", err)
	}
	jwt, tok, method, url, nonce := vectorProof(t)
	now := time.Unix(fuzzNow, 0)
	v := NewValidator(ValidatorConfig{Clock: func() time.Time { return now }, Nonces: setOf{nonce: true}, RequireNonce: true})
	if _, err := v.Check(DPoPRequest{DPoP: []string{jwt}, Method: method, HTU: url, AccessToken: &tok}); err != nil {
		t.Fatalf("semente do DPoP recusada: %v", err)
	}
	caPEM, _ := os.ReadFile(filepath.Join("testdata", "fuzz-device-ca.pem"))
	raw, _ := os.ReadFile(filepath.Join("testdata", "fuzz", "FuzzClientCert", "valid-leaf"))
	lit := strings.TrimSuffix(strings.SplitN(string(raw), "\n", 2)[1], "\n")
	der, err := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(lit, "[]byte("), ")"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fuzzPolicy(t, caPEM).Check([]byte(der), nil); err != nil {
		t.Fatalf("semente do certificado recusada: %v", err)
	}
}
