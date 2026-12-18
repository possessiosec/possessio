// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

// Sinais SSF/CAEP/RISC no gate (S-0063): todo access token verificado é conferido contra corte, bloqueio e sessão.
// Regras: BK-RV10, BK-RV11. Ameaças: ST-890, ST-894.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
	"possessiosec.com/possessio/go/ssfrecv"
)

type downCheck struct{}

func (downCheck) Revoked(string, string, string, int64, bool) (string, error) {
	return "", errors.New("redis fora")
}

func newRevFix(t *testing.T, rev RevocationCheck) *cfFix {
	t.Helper()
	f := newCF(t, []string{"ES256"}, nil, cfRoute("api", "/api/**", "dpop"), cfRoute("cert", "/cert/**", "mtls"))
	cfg := f.g.Config()
	clock := func() time.Time { return f.now }
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{Kid: "k", Priv: priv}, Options{Revocations: rev})
	return f
}

func TestRevocationSignals(t *testing.T) {
	clock := func() time.Time { return devNow }
	store := ssfrecv.NewMemoryStore(clock)
	recv := ssfrecv.NewReceiver(ssfrecv.Config{Issuer: "https://idp.example.com", Clock: clock}, store)
	f := newRevFix(t, recv)
	sk := ssfrecv.SubjectKey("https://idp.example.com", "user-1")

	expect(t, "sem sinal", f.g.Check(f.req("/api/a", f.token("ES256", bindJKT, 600), true, false)), true, "")
	// ST-890: corte posterior ao iat derruba o token roubado mesmo dentro da validade
	_ = store.Cut(sk, devNow.Unix(), time.Hour)
	d := f.g.Check(f.req("/api/a", f.token("ES256", bindJKT, 600), true, false))
	expect(t, "token anterior ao corte", d, false, "token.REVOKED")
	if d.Status != 401 || d.ResponseHeaders["www-authenticate"] == "" {
		t.Errorf("status %d, www %q", d.Status, d.ResponseHeaders["www-authenticate"])
	}
	f.now = f.now.Add(2 * time.Second)
	expect(t, "token novo depois do corte", f.g.Check(f.req("/api/a", f.token("ES256", bindJKT, 600), true, false)), true, "")
	_ = store.SetBlocked(sk, true, f.now.Unix())
	expect(t, "conta desativada", f.g.Check(f.req("/api/a", f.token("ES256", bindJKT, 600), true, false)), false, "token.ACCOUNT_DISABLED")
	_ = store.SetBlocked(sk, false, f.now.Unix()+1)
	expect(t, "conta reativada", f.g.Check(f.req("/api/a", f.token("ES256", bindJKT, 600), true, false)), true, "")
}

// ST-894: armazenamento de revogação fora do ar nunca vale como "não revogado".
func TestRevocationStoreDown(t *testing.T) {
	f := newRevFix(t, downCheck{})
	d := f.g.Check(f.req("/api/a", f.token("ES256", bindJKT, 600), true, false))
	if d.Forward || d.Reason != "unavailable.REVOCATION" {
		t.Fatalf("forward=%v motivo=%q", d.Forward, d.Reason)
	}
}
