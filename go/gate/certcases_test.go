// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Casos device-cert-* de spec/contract/gate-cases.json (BK-EX10..EX16), a política do certificado do
// aparelho. Estes passam pelo Check inteiro: proof, token, certificado, vínculo ao aparelho e asserção.

type contractRegistry struct{ devices []*server.DeviceRecord }

func (r *contractRegistry) FindByJKT(jkt string) (*server.DeviceRecord, error) {
	for _, d := range r.devices {
		for _, k := range d.RegisteredJKTs {
			if k == jkt {
				return d, nil
			}
		}
	}
	return nil, nil
}

func (r *contractRegistry) HasBoundDevice(sub string) (bool, error) {
	for _, d := range r.devices {
		if d.Subject == sub {
			return true, nil
		}
	}
	return false, nil
}

func (r *contractRegistry) Observe(Observation) {}

type contractCase struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Config  json.RawMessage `json:"config"`
	Fixture struct {
		Now          int64             `json:"now"`
		DeviceCA     *string           `json:"deviceCa"`
		AssertionKey map[string]string `json:"assertionKey"`
		Devices      []struct {
			DeviceID       string   `json:"deviceId"`
			Subject        string   `json:"subject"`
			RegisteredJKTs []string `json:"registeredJkts"`
			CertificateX5t *string  `json:"certificateX5t"`
			Active         bool     `json:"active"`
		} `json:"devices"`
	} `json:"fixture"`
	RawSteps json.RawMessage `json:"steps"`
}

type contractStep = struct {
	Request struct {
		Caller  *string             `json:"caller"`
		Method  string              `json:"method"`
		Path    string              `json:"path"`
		Headers map[string][]string `json:"headers"`
	} `json:"request"`
	Expect struct {
		Decision string         `json:"decision"`
		Status   int            `json:"status"`
		Reason   *string        `json:"reason"`
		Context  map[string]any `json:"context"`
	} `json:"expect"`
}

func assertionKeyOf(t *testing.T, jwk map[string]string) server.AssertionKey {
	t.Helper()
	b := func(k string) *big.Int {
		v, err := base64.RawURLEncoding.DecodeString(jwk[k])
		if err != nil {
			t.Fatal(err)
		}
		return new(big.Int).SetBytes(v)
	}
	d := b("d").FillBytes(make([]byte, 32))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		t.Fatal(err)
	}
	if priv.X.Cmp(b("x")) != 0 || priv.Y.Cmp(b("y")) != 0 {
		t.Fatal("chave da asserção do fixture com x/y que não batem com d")
	}
	return server.AssertionKey{Kid: jwk["kid"], Priv: priv}
}

// claimsOf lê as claims da asserção sem verificar: a verificação pelo backend fica no GateContractTest.
func claimsOf(t *testing.T, jws string) map[string]any {
	t.Helper()
	p := strings.Split(jws, ".")
	if len(p) != 3 {
		t.Fatalf("asserção %q", jws)
	}
	raw, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestContractDeviceCertificateCases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "contract", "gate-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []contractCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, c := range file.Cases {
		if c.Kind != "gate" || !strings.HasPrefix(c.ID, "device-cert-") {
			continue
		}
		ran++
		t.Run(c.ID, func(t *testing.T) {
			cfg, err := ParseConfig(string(c.Config), time.Unix(c.Fixture.Now, 0).UTC(), nil)
			if err != nil {
				t.Fatalf("configuração recusada: %v", err)
			}
			now := time.Unix(c.Fixture.Now, 0).UTC()
			clock := func() time.Time { return now }
			reg := &contractRegistry{}
			for _, d := range c.Fixture.Devices {
				reg.devices = append(reg.devices, &server.DeviceRecord{DeviceID: d.DeviceID, Subject: d.Subject,
					RegisteredJKTs: d.RegisteredJKTs, CertificateX5t: d.CertificateX5t, Active: d.Active})
			}
			g := New(cfg, clock, server.NewMemoryReplayCache(clock), reg, assertionKeyOf(t, c.Fixture.AssertionKey))
			if c.Fixture.DeviceCA != nil {
				pol, err := server.NewClientCertPolicy([]byte(*c.Fixture.DeviceCA), server.DefaultCertLimits, clock)
				if err != nil {
					t.Fatalf("CA de aparelhos: %v", err)
				}
				g.SetClientCertPolicy(pol)
			}
			var steps []contractStep
			if err := json.Unmarshal(c.RawSteps, &steps); err != nil {
				t.Fatal(err)
			}
			for i, s := range steps {
				r := s.Request
				edge := r.Caller != nil && cfg.Callers[*r.Caller]
				d := g.Check(&CheckRequest{RequestID: "req-test", Method: r.Method, RawPath: r.Path, Authority: "api.example.com",
					Headers: r.Headers, EdgeCaller: edge})
				e := s.Expect
				if d.Kind != e.Decision || d.Status != e.Status {
					t.Fatalf("passo %d: %s %d (%s), esperado %s %d", i+1, d.Kind, d.Status, d.Reason, e.Decision, e.Status)
				}
				if e.Reason != nil && d.Reason != *e.Reason {
					t.Fatalf("passo %d: motivo %q, esperado %q", i+1, d.Reason, *e.Reason)
				}
				if d.Forward {
					claims := claimsOf(t, d.Set["possessio-context"])
					for k, want := range e.Context {
						if claims[k] != want {
							t.Fatalf("passo %d: claim %s = %v, esperado %v", i+1, k, claims[k], want)
						}
					}
				} else if _, ok := d.Set["possessio-context"]; ok {
					t.Fatalf("passo %d: recusa com possessio-context", i+1)
				}
			}
		})
	}
	if ran != 32 {
		t.Fatalf("%d casos device-cert-*, esperado 32", ran)
	}
}
