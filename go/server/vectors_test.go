// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/base64"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Vetores compartilhados (spec/vectors/vectors.json), lidos com o próprio parser estrito.
func loadVectors(t testing.TB) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../../spec/vectors/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestThumbprintVectors(t *testing.T) {
	v := loadVectors(t)
	for _, o := range v["thumbprints"].([]any) {
		c := o.(map[string]any)
		got, err := Thumbprint(c["jwk"].(map[string]any))
		if err != nil || got != c["jkt"] {
			t.Errorf("%v: got %q (%v), want %v", c["key"], got, err, c["jkt"])
		}
		if _, err := P256PublicKey(c["jwk"]); err != nil {
			t.Errorf("%v: P256PublicKey: %v", c["key"], err)
		}
	}
	r := v["rfc7638"].(map[string]any)
	if got, _ := Thumbprint(r["jwk"].(map[string]any)); got != r["jkt"] {
		t.Errorf("RFC 7638: got %q", got)
	}
}

func TestAthVectors(t *testing.T) {
	for _, o := range loadVectors(t)["ath"].([]any) {
		c := o.(map[string]any)
		if got := Ath(c["accessToken"].(string)); got != c["ath"] {
			t.Errorf("ath(%v) = %q, want %v", c["accessToken"], got, c["ath"])
		}
	}
}

func TestHTUVectors(t *testing.T) {
	v := loadVectors(t)
	for _, o := range v["htu"].([]any) {
		c := o.(map[string]any)
		got, err := NormalizeHTU(c["url"].(string))
		if err != nil || got != c["htu"] {
			t.Errorf("%v: got %q (%v), want %v", c["url"], got, err, c["htu"])
		}
	}
	for _, o := range v["htuInvalid"].([]any) {
		if got, err := NormalizeHTU(o.(string)); err == nil {
			t.Errorf("%v: aceito como %q", o, got)
		}
	}
}

func TestCertificateVectors(t *testing.T) {
	c := loadVectors(t)["certificate"].(map[string]any)
	der, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(c["der"].(string), "="))
	if got := X5tS256(der); got != c["x5tS256"] {
		t.Errorf("x5t#S256 do DER: %q", got)
	}
	enc := strings.ReplaceAll(url.QueryEscape(c["pem"].(string)), "+", "%20")
	els, err := ParseXfcc("Hash=" + c["sha256Hex"].(string) + `;Cert="` + enc + `"`)
	if err != nil || len(els) != 1 {
		t.Fatal(err)
	}
	fromHash, _ := els[0].X5t()
	d, _, err := els[0].CertificateDER()
	if err != nil || fromHash != c["x5tS256"] || X5tS256(d) != fromHash {
		t.Errorf("XFCC: hash %q, cert %v", fromHash, err)
	}
}

func TestProofVector(t *testing.T) {
	p := loadVectors(t)["proof"].(map[string]any)
	now := time.Unix(p["iat"].(int64), 0)
	nonce := p["nonce"]
	cfg := ValidatorConfig{Clock: func() time.Time { return now }}
	if n, ok := nonce.(string); ok {
		cfg.Nonces = setOf{n: true}
		cfg.RequireNonce = true
	}
	tok := p["accessToken"].(string)
	got, err := NewValidator(cfg).Validate(DPoPRequest{DPoP: []string{p["jwt"].(string)}, Method: p["method"].(string),
		HTU: p["url"].(string), AccessToken: &tok})
	if err != nil || got.JKT != p["jkt"] {
		t.Fatalf("proof do vetor: %v %v", got, err)
	}
}

// S-0064: o proof ES384 do vetor (chave P-384) passa com o mesmo validador padrão e dá o jkt do vetor.
func TestProofVectorES384(t *testing.T) {
	v := loadVectors(t)["p384"].(map[string]any)
	p := v["proof"].(map[string]any)
	now := time.Unix(p["iat"].(int64), 0)
	cfg := ValidatorConfig{Clock: func() time.Time { return now }, Nonces: setOf{p["nonce"].(string): true}, RequireNonce: true}
	tok := p["accessToken"].(string)
	got, err := NewValidator(cfg).Validate(DPoPRequest{DPoP: []string{p["jwt"].(string)}, Method: p["method"].(string),
		HTU: p["url"].(string), AccessToken: &tok})
	if err != nil || got.JKT != v["jkt"] || got.Alg != AlgES384 {
		t.Fatalf("proof ES384 do vetor: %v %v", got, err)
	}
	k := v["key"].(map[string]any)
	if _, err := P384PublicKey(map[string]any{"kty": k["kty"], "crv": k["crv"], "x": k["x"], "y": k["y"]}); err != nil {
		t.Fatal(err)
	}
}

type setOf map[string]bool

func (s setOf) IsValid(n string) bool { return s[n] }
