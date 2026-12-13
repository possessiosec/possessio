// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vault

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"possessiosec.com/possessio/go/history"
)

// Casos do cofre e das concessões em spec/contract/device-history-cases.json (BK-EV02..EV04), gerados com o
// node:crypto, sem esta implementação.
type vcases struct {
	Keys struct {
		Vault struct{ Kid, Key string }
	}
	Vault []struct {
		Name    string
		Header  string
		Records []string
		Expect  struct {
			Ok         bool
			Plaintexts []string
			Reason     string
		}
	}
	Grants []struct {
		Name  string
		Grant struct {
			ID, To, By, Session string
			From, Until         time.Time
		}
		Reader, Session string
		Now             time.Time
		Expect          string
	}
	Redaction []struct {
		Name    string
		Headers [][2]string
		Expect  [][2]string
	}
}

func load(t *testing.T) *vcases {
	t.Helper()
	b, err := os.ReadFile("../../../spec/contract/device-history-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c vcases
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

// ST-410, ST-412, BK-EV02, BK-EV03.
func TestContractVault(t *testing.T) {
	c := load(t)
	key, _ := base64.RawURLEncoding.DecodeString(c.Keys.Vault.Key)
	ring, err := history.NewKeyring(map[string][]byte{c.Keys.Vault.Kid: key}, c.Keys.Vault.Kid)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range c.Vault {
		pts, got := Open(k.Header, k.Records, ring)
		if k.Expect.Ok {
			if got != "ok" || len(pts) != len(k.Expect.Plaintexts) {
				t.Fatalf("%s: %s, %d textos", k.Name, got, len(pts))
			}
			for i := range pts {
				if string(pts[i]) != k.Expect.Plaintexts[i] {
					t.Errorf("%s: texto %d %q", k.Name, i, pts[i])
				}
			}
			continue
		}
		if got != k.Expect.Reason {
			t.Errorf("%s: %s, esperado %s", k.Name, got, k.Expect.Reason)
		}
	}
}

// ST-411, BK-EV04.
func TestContractGrants(t *testing.T) {
	for _, k := range load(t).Grants {
		g := Grant{ID: k.Grant.ID, To: k.Grant.To, By: k.Grant.By, Session: k.Grant.Session, From: k.Grant.From, Until: k.Grant.Until}
		if got := g.Check(k.Reader, k.Session, k.Now); got != k.Expect {
			t.Errorf("%s: %s, esperado %s", k.Name, got, k.Expect)
		}
	}
}

// ST-418, BK-EV09: valor de cabeçalho de credencial vira Redacted e o nome fica; o resto não muda.
func TestContractRedaction(t *testing.T) {
	cs := load(t).Redaction
	if len(cs) == 0 {
		t.Fatal("sem casos de máscara")
	}
	for _, k := range cs {
		got := Redact(Record{Method: "GET", Target: "/", ReqHeaders: k.Headers}).ReqHeaders
		if len(got) != len(k.Expect) {
			t.Fatalf("%s: %v", k.Name, got)
		}
		for i := range got {
			if got[i] != k.Expect[i] {
				t.Errorf("%s: %v, esperado %v", k.Name, got[i], k.Expect[i])
			}
		}
	}
}
