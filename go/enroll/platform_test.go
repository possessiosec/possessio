// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	platform "possessiosec.com/possessio/go/attest"
)

// A matrícula usa os verificadores de plataforma com os vetores compartilhados (raízes de teste injetadas).

type platformVectors struct {
	Binding   struct{ Challenge, JKT, SPKI string }
	VerifyAt  int64 `json:"verifyAt"`
	AppAttest struct {
		TeamID, BundleID, Root string
		Cases                  []struct{ AttestationObject, KeyID string }
	} `json:"appAttest"`
	KeyAttestation struct {
		Root  string
		Cases []struct {
			Chain         []string
			PublicKeySpki string
		}
	} `json:"keyAttestation"`
}

func platformFixture(t *testing.T) (*platformVectors, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v platformVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	// o hash da matrícula e o do verificador são o mesmo vínculo (BK-B15)
	h, err := ClientDataHash(v.Binding.Challenge, v.Binding.JKT, v.Binding.SPKI)
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := platform.ClientDataHash(v.Binding.Challenge, v.Binding.JKT, v.Binding.SPKI)
	if !bytes.Equal(h, h2) {
		t.Fatal("clientDataHash da matrícula difere do verificador")
	}
	return &v, h
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustCert(t *testing.T, s string) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(mustB64(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPlatformAttestationVerifiesBothFormats(t *testing.T) {
	v, hash := platformFixture(t)
	at := time.Unix(v.VerifyAt, 0)
	app, err := platform.NewAppAttestVerifier(platform.AppAttestConfig{TeamID: v.AppAttest.TeamID, BundleID: v.AppAttest.BundleID,
		Roots: []*x509.Certificate{mustCert(t, v.AppAttest.Root)}})
	if err != nil {
		t.Fatal(err)
	}
	android, err := platform.NewAndroidKeyVerifier(platform.AndroidKeyConfig{Roots: []*x509.Certificate{mustCert(t, v.KeyAttestation.Root)}})
	if err != nil {
		t.Fatal(err)
	}
	p := PlatformAttestation{AppAttest: app, AndroidKey: android}

	r, err := p.VerifyInstalledKey(InstalledKeyEvidence{Format: "apple-appattest", Evidence: [][]byte{mustB64(t, v.AppAttest.Cases[0].AttestationObject)},
		KeyID: v.AppAttest.Cases[0].KeyID}, hash, at)
	if err != nil || r.Level != Attested || r.AttestedSPKI != nil {
		t.Fatal(r, err)
	}

	tee := v.KeyAttestation.Cases[0]
	var chain [][]byte
	for _, c := range tee.Chain {
		chain = append(chain, mustB64(t, c))
	}
	r, err = p.VerifyInstalledKey(InstalledKeyEvidence{Format: "android-key", Evidence: chain}, hash, at)
	if err != nil || r.Level != Attested || !bytes.Equal(r.AttestedSPKI, mustB64(t, tee.PublicKeySpki)) {
		t.Fatal(r, err)
	}

	if _, err := (PlatformAttestation{AppAttest: app}).VerifyInstalledKey(InstalledKeyEvidence{Format: "android-key", Evidence: chain}, hash, at); platform.ReasonOf(err) != platform.Format {
		t.Fatal("formato sem verificador aceito", err)
	}
	if _, err := (PlatformAttestation{}).VerifyInstalledKey(InstalledKeyEvidence{Format: "android-key", Evidence: chain}, hash, at); err == nil {
		t.Fatal("sem verificador aceito")
	}
	other, _ := ClientDataHash("b3RoZXI", v.Binding.JKT, "-")
	if _, err := p.VerifyInstalledKey(InstalledKeyEvidence{Format: "android-key", Evidence: chain}, other, at); platform.ReasonOf(err) != platform.Nonce {
		t.Fatal(err)
	}
}
