// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/server"
)

func vpKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func vpJWK(k *ecdsa.PrivateKey) map[string]any {
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(x), "y": b64.EncodeToString(y)}
}

func vpCanon(t *testing.T, v map[string]any) string {
	t.Helper()
	s, err := cpsync.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func vpPayload(now time.Time, version int64, org string) map[string]any {
	return map[string]any{"v": int64(1), "org": org, "version": version, "issued": now.Add(-time.Hour).Unix(),
		"nextUpdate": now.Add(24 * time.Hour).Unix(), "policy": map[string]any{"antiDowngrade": true,
			"routes": []any{map[string]any{"id": "a", "match": "/a/**", "require": "dpop"}}}}
}

// vpSign builds the JWS JSON envelope the control plane publishes, signed ES256 with role control by each key.
func vpSign(t *testing.T, payload map[string]any, keys ...*ecdsa.PrivateKey) string {
	t.Helper()
	p := b64.EncodeToString([]byte(vpCanon(t, payload)))
	sigs := []string{}
	for _, k := range keys {
		jwk := vpJWK(k)
		kid, err := server.Thumbprint(jwk)
		if err != nil {
			t.Fatal(err)
		}
		ph := b64.EncodeToString([]byte(vpCanon(t, map[string]any{"alg": "ES256", "typ": "possessio-cp+jws", "role": "control", "kid": kid, "jwk": jwk})))
		h := sha256.Sum256([]byte(ph + "." + p))
		r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		sigs = append(sigs, `{"protected":"`+ph+`","signature":"`+b64.EncodeToString(sig)+`"}`)
	}
	return `{"payload":"` + p + `","signatures":[` + strings.Join(sigs, ",") + `]}`
}

// BK-CO39: the console says "verified" only when the applied bundle's signatures match the public trust file, with
// cpsync's verifier; every other case is "not verified" with the reason.
func TestBundleVerifiedByConsole(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	dir := t.TempDir()
	put := func(name, text string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	root, other := vpKey(t), vpKey(t)
	jwk := vpCanon(t, vpJWK(root))
	trust := put("trust.json", `{"org":"acme","roots":[`+jwk+`]}`)
	good := vpSign(t, vpPayload(now, 7, "acme"), root)
	tampered := strings.Replace(good, b64.EncodeToString([]byte(vpCanon(t, vpPayload(now, 7, "acme")))),
		b64.EncodeToString([]byte(vpCanon(t, vpPayload(now, 8, "acme")))), 1)
	if tampered == good {
		t.Fatal("tampering did not change the envelope")
	}
	noSigs := `{"payload":"` + b64.EncodeToString([]byte(vpCanon(t, vpPayload(now, 7, "acme")))) + `","signatures":[]}`
	noMember := `{"payload":"` + b64.EncodeToString([]byte(vpCanon(t, vpPayload(now, 7, "acme")))) + `"}`
	for _, c := range []struct {
		name, bundle, trust, reason string
	}{
		{"good signature", good, trust, ""},
		{"payload changed after signing", tampered, trust, "bad_signature"},
		{"empty signatures", noSigs, trust, "no_signature"},
		{"no signatures member", noMember, trust, "no_signature"},
		{"key of another root", vpSign(t, vpPayload(now, 7, "acme"), other), trust, "untrusted_key"},
		{"good and foreign signature", vpSign(t, vpPayload(now, 7, "acme"), root, other), trust, "untrusted_key"},
		{"another organization", vpSign(t, vpPayload(now, 7, "other"), root), trust, "org_mismatch"},
		{"no trust flag", good, "", "no_trust"},
		{"trust file missing", good, filepath.Join(dir, "absent.json"), "no_trust"},
		{"trust file with d", good, put("trust-d.json", `{"org":"acme","roots":[`+strings.TrimSuffix(jwk, "}")+`,"d":"AAAA"}]}`), "bad_trust"},
		{"trust file unreadable", good, dir, "bad_trust"},
		{"trust file malformed", good, put("trust-bad.json", `{"org":"acme"`), "bad_trust"},
		{"trust file with url", good, put("trust-url.json", `{"org":"acme","roots":[`+jwk+`],"url":"https://cp.example.com"}`), "bad_trust"},
	} {
		b := readBundleStatus(put("bundle.json", c.bundle), c.trust, now)
		if !b.Readable || b.Version == 0 {
			t.Fatalf("%s: not readable: %+v", c.name, b)
		}
		if b.Verified != (c.reason == "") || b.VerifyReason != c.reason {
			t.Errorf("%s: verified=%v reason=%q, want reason %q", c.name, b.Verified, b.VerifyReason, c.reason)
		}
	}
	// past nextUpdate the signature still checks: expiry is shown on its own
	if b := readBundleStatus(put("bundle.json", good), trust, now.Add(72*time.Hour)); !b.Verified || !b.Expired {
		t.Errorf("expired bundle: %+v", b)
	}

	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	rnow := r.srv.cfg.Now()
	applied := vpSign(t, vpPayload(rnow, 7, "acme"), root)
	r.srv.cfg.SyncBundle, r.srv.cfg.SyncTrust = put("applied.json", applied), trust
	get := func() map[string]any {
		t.Helper()
		res := r.do("GET", "/api/policy/status", nil, c, nil)
		var v struct {
			Bundle map[string]any `json:"bundle"`
		}
		if res.code != 200 || json.Unmarshal(res.body, &v) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		return v.Bundle
	}
	if b := get(); b["verified"] != true || b["verify_reason"] != nil {
		t.Fatalf("api, good: %v", b)
	}
	put("applied.json", strings.Replace(applied, b64.EncodeToString([]byte(vpCanon(t, vpPayload(rnow, 7, "acme")))),
		b64.EncodeToString([]byte(vpCanon(t, vpPayload(rnow, 8, "acme")))), 1))
	if b := get(); b["verified"] != false || b["verify_reason"] != "bad_signature" {
		t.Fatalf("api, tampered: %v", b)
	}
}
