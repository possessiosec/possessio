// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package bsig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

const kid = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" // 43 caracteres, forma de thumbprint

func p1363(t *testing.T, k *ecdsa.PrivateKey, msg string) []byte {
	t.Helper()
	h := sha256.Sum256([]byte(msg))
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

func input(comps, extra string) string {
	return `bs=(` + comps + `);created=1764590400;nonce="AAAAAAAAAAAAAAAAAAAAAAAA";keyid="` + kid +
		`";alg="ecdsa-p256-sha256";tag="possessio-bs"` + extra
}

// BK-BS13: a base é a da RFC 9421 §2.5, com @signature-params re-serializado na forma canônica.
func TestBaseGolden(t *testing.T) {
	body := []byte(`a=1&b=2`)
	d := sha256.Sum256(body)
	cd := "sha-256=:" + base64.StdEncoding.EncodeToString(d[:]) + ":"
	r := &Signed{Method: "post", TargetURI: "https://app.example.com/vulnerabilities/exec/?x=1", Body: body, BodySeen: true,
		Headers: map[string][]string{
			"signature-input": {input(`"@method" "@target-uri" "content-digest"`, "")},
			"signature":       {"bs=:" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + ":"},
			"content-digest":  {cd},
		}}
	p, _, err := Parse(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Base(r, p)
	if err != nil {
		t.Fatal(err)
	}
	want := `"@method": POST
"@target-uri": https://app.example.com/vulnerabilities/exec/?x=1
"content-digest": ` + cd + `
"@signature-params": ("@method" "@target-uri" "content-digest");created=1764590400;nonce="AAAAAAAAAAAAAAAAAAAAAAAA";keyid="` + kid + `";alg="ecdsa-p256-sha256";tag="possessio-bs"`
	if got != want {
		t.Fatalf("base:\n%s\nquero:\n%s", got, want)
	}
	if err := CheckDigest(r); err != nil {
		t.Fatal(err)
	}
	r.Body = []byte(`a=1&b=3`)
	if Reason(CheckDigest(r)) != RDigest {
		t.Fatal("corpo trocado passou no Content-Digest")
	}
}

// BK-BS11: a assinatura cobre método, alvo e corpo; qualquer troca invalida.
func TestSignatureCoversRequest(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mk := func(method, target string) (*Signed, *Params) {
		r := &Signed{Method: method, TargetURI: target, Headers: map[string][]string{
			"signature-input": {input(`"@method" "@target-uri"`, "")},
			"signature":       {"bs=:" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + ":"},
		}}
		p, _, err := Parse(r)
		if err != nil {
			t.Fatal(err)
		}
		return r, p
	}
	r, p := mk("GET", "https://app.example.com/a?b=1")
	base, _ := Base(r, p)
	sig := p1363(t, k, base)
	if !VerifySignature(&k.PublicKey, base, sig) {
		t.Fatal("assinatura válida recusada")
	}
	for _, alt := range [][2]string{{"POST", "https://app.example.com/a?b=1"}, {"GET", "https://app.example.com/a?b=2"}, {"GET", "https://evil.example.com/a?b=1"}} {
		r2, p2 := mk(alt[0], alt[1])
		b2, _ := Base(r2, p2)
		if VerifySignature(&k.PublicKey, b2, sig) {
			t.Fatalf("assinatura valeu para %v", alt)
		}
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if VerifySignature(&other.PublicKey, base, sig) {
		t.Fatal("assinatura valeu com outra chave")
	}
}

// BK-BS12: só a forma canônica; o resto é recusado com motivo.
func TestParseRejects(t *testing.T) {
	sig := "bs=:" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + ":"
	cases := []struct {
		name   string
		in     []string
		sig    []string
		body   bool
		reason string
	}{
		{"sem cabeçalhos", nil, nil, false, RMissing},
		{"só input", []string{input(`"@method" "@target-uri"`, "")}, nil, false, RMissing},
		{"input repetido", []string{input(`"@method" "@target-uri"`, ""), input(`"@method" "@target-uri"`, "")}, []string{sig}, false, RMultiple},
		{"rótulo errado", []string{strings.Replace(input(`"@method" "@target-uri"`, ""), "bs=", "x=", 1)}, []string{sig}, false, RMalformed},
		{"dois membros", []string{input(`"@method" "@target-uri"`, "") + `, y=("@method")`}, []string{sig}, false, RMalformed},
		{"alg errado", []string{strings.Replace(input(`"@method" "@target-uri"`, ""), "ecdsa-p256-sha256", "hmac-sha256", 1)}, []string{sig}, false, RAlg},
		{"param desconhecido", []string{input(`"@method" "@target-uri"`, `;foo="1"`)}, []string{sig}, false, RMalformed},
		{"param repetido", []string{input(`"@method" "@target-uri"`, `;created=1`)}, []string{sig}, false, RMalformed},
		{"sem @target-uri", []string{input(`"@method"`, "")}, []string{sig}, false, RComponents},
		{"componente estranho", []string{input(`"@method" "@target-uri" "cookie"`, "")}, []string{sig}, false, RComponents},
		{"componente repetido", []string{input(`"@method" "@target-uri" "@method"`, "")}, []string{sig}, false, RMalformed},
		{"componente com parâmetro", []string{input(`"@method";req "@target-uri"`, "")}, []string{sig}, false, RMalformed},
		{"corpo sem digest", []string{input(`"@method" "@target-uri"`, "")}, []string{sig}, true, RComponents},
		{"assinatura curta", []string{input(`"@method" "@target-uri"`, "")}, []string{"bs=:AAAA:"}, false, RMalformed},
		{"nonce curto", []string{strings.Replace(input(`"@method" "@target-uri"`, ""), "AAAAAAAAAAAAAAAAAAAAAAAA", "abc", 1)}, []string{sig}, false, RNonce},
		{"tag errada", []string{strings.Replace(input(`"@method" "@target-uri"`, ""), `tag="possessio-bs"`, `tag="x"`, 1)}, []string{sig}, false, RMalformed},
	}
	for _, c := range cases {
		h := map[string][]string{}
		if c.in != nil {
			h["signature-input"] = c.in
		}
		if c.sig != nil {
			h["signature"] = c.sig
		}
		r := &Signed{Method: "POST", TargetURI: "https://app.example.com/", Headers: h}
		if c.body {
			r.Body, r.BodySeen = []byte("x"), true
		}
		_, _, err := Parse(r)
		if Reason(err) != c.reason {
			t.Errorf("%s: motivo %q, quero %q", c.name, Reason(err), c.reason)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(input(`"@method" "@target-uri"`, ""), "bs=:"+base64.StdEncoding.EncodeToString(make([]byte, 64))+":")
	f.Fuzz(func(t *testing.T, in, sig string) {
		r := &Signed{Method: "GET", TargetURI: "https://app.example.com/", Headers: map[string][]string{"signature-input": {in}, "signature": {sig}}}
		p, _, err := Parse(r)
		if err != nil {
			return
		}
		if _, err := Base(r, p); err != nil && Reason(err) == "" {
			t.Fatal("erro sem motivo")
		}
	})
}
