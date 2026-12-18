// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/console/internal/softauthn"
)

// S-0061, BK-O59, BK-O67: a tela de aparelhos, passkeys e contas monta o conjunto de cada passkey só com a trilha
// do gate, em pseudônimo; sem trilha, diz que não há.
func TestDevicesView(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	if res := r.do("GET", "/api/reonboard/devices", nil, c, nil); strings.TrimSpace(string(res.body)) != `{"configured":false}` {
		t.Fatalf("sem trilha: %s", res.body)
	}
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(nil)
	tr, err := audit.Open(dir, audit.Options{ID: "gate", Signer: audit.NewEd25519Signer("k", priv), Clock: r.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	f := func(kv ...string) []audit.Field {
		var out []audit.Field
		for i := 0; i+1 < len(kv); i += 2 {
			out = append(out, audit.Field{K: kv[i], V: kv[i+1]})
		}
		return out
	}
	for _, e := range []struct {
		typ string
		f   []audit.Field
	}{
		{"device_linked", f("cred", "cred:A", "device", "dev:iphone")},
		{"device_linked", f("cred", "cred:A", "device", "dev:browser")},
		{"account_linked", f("cred", "cred:A", "device", "dev:browser", "acct", "acct:dep1", "grant", "g1")},
		{"account_confirmed", f("cred", "cred:A", "acct", "acct:dep2")},
		{"account_refused", f("cred", "cred:A", "device", "dev:browser", "reason", "outside")},
		{"other_event", f("cred", "cred:B")},
	} {
		if _, err := tr.Append("reonboard."+e.typ, e.f); err != nil {
			t.Fatal(err)
		}
	}
	_ = tr.Close()
	r.srv.cfg.AuditDirs = []string{dir}
	res := r.do("GET", "/api/reonboard/devices", nil, c, nil)
	var out struct {
		Configured bool          `json:"configured"`
		Passkeys   []passkeyView `json:"passkeys"`
	}
	if err := json.Unmarshal(res.body, &out); err != nil || !out.Configured || len(out.Passkeys) != 1 {
		t.Fatalf("%v %s", err, res.body)
	}
	p := out.Passkeys[0]
	if p.Passkey != "cred:A" || len(p.Devices) != 2 || p.Accounts["acct:dep1"] != "g1" || p.Accounts["acct:dep2"] != "code" || p.Refused != 1 {
		t.Fatalf("%+v", p)
	}
}
