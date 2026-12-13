// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Casos de spec/contract/control-plane-sync-cases.json: os mesmos que a CLI roda.

type contractFile struct {
	now     int64
	org     string
	floor   map[string]any
	initial map[string]any
	keys    map[string]any
	dlg     string
	cases   []map[string]any
}

func loadContract(t testing.TB) contractFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "contract", "control-plane-sync-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	cf := contractFile{now: root["now"].(int64), org: root["org"].(string), floor: root["floor"].(map[string]any),
		initial: root["initialState"].(map[string]any), keys: root["keys"].(map[string]any), dlg: root["delegation"].(string)}
	for _, c := range root["cases"].([]any) {
		cf.cases = append(cf.cases, c.(map[string]any))
	}
	return cf
}

func TestContract(t *testing.T) {
	cf := loadContract(t)
	if len(cf.cases) < 60 {
		t.Fatalf("poucos casos: %d", len(cf.cases))
	}
	fl, err := FloorFromJSON(cf.floor, cf.org)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cf.cases {
		c := c
		t.Run(c["id"].(string), func(t *testing.T) {
			stJSON := cf.initial
			if s, ok := c["state"].(map[string]any); ok {
				stJSON = s
			}
			st, err := StateFromJSON(stJSON)
			if err != nil {
				t.Fatalf("estado: %v", err)
			}
			now := cf.now
			if n, ok := c["now"].(int64); ok {
				now = n
			}
			d := Verify([]byte(c["bundle"].(string)), st, fl, time.Unix(now, 0))
			exp := c["expect"].(map[string]any)
			if d.Kind != exp["decision"] {
				t.Fatalf("decisão %s (%s), esperava %v (%v)", d.Kind, d.Reason, exp["decision"], exp["reason"])
			}
			if r, ok := exp["reason"].(string); ok && d.Reason != r {
				t.Fatalf("motivo %s, esperava %s", d.Reason, r)
			}
			if l, ok := exp["loosening"].(bool); ok && d.Loosening != l {
				t.Fatalf("afrouxamento %v, esperava %v (%v)", d.Loosening, l, d.Loosened)
			}
			if d.Kind == KindRefuse && d.Bundle != nil {
				t.Fatal("recusa não devolve bundle")
			}
			if d.Kind == KindApply && (d.Bundle == nil || d.Bundle.Digest == "") {
				t.Fatal("aplicação sem bundle")
			}
		})
	}
}

// O estado tirado de um bundle aplicado torna o mesmo bundle idempotente e o anterior um rollback.
func TestStateFromAppliedBundle(t *testing.T) {
	cf := loadContract(t)
	fl, _ := FloorFromJSON(cf.floor, cf.org)
	st, _ := StateFromJSON(cf.initial)
	now := time.Unix(cf.now, 0)
	var applied []byte
	for _, c := range cf.cases {
		if c["id"] == "apply-newer-version" {
			applied = []byte(c["bundle"].(string))
		}
	}
	d := Verify(applied, st, fl, now)
	if d.Kind != KindApply {
		t.Fatalf("%s %s", d.Kind, d.Reason)
	}
	next := d.Bundle.State()
	if again := Verify(applied, next, fl, now); again.Kind != KindUnchanged {
		t.Fatalf("reenvio: %s %s", again.Kind, again.Reason)
	}
	for _, c := range cf.cases {
		if c["id"] == "apply-delegated" {
			if old := Verify([]byte(c["bundle"].(string)), next, fl, now); old.Reason != "bundle.ROLLBACK" {
				t.Fatalf("versão 1 depois da 6: %s %s", old.Kind, old.Reason)
			}
		}
	}
}

func TestCanonical(t *testing.T) {
	m, err := jsonstrict.ParseObject(`{"b":[1,-2,true,null,"x\u0001\n\"\\é\u2028"],"a":{"z":"","A":9007199254740991}}`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":{\"A\":9007199254740991,\"z\":\"\"},\"b\":[1,-2,true,null,\"x\\u0001\\n\\\"\\\\é\u2028\"]}"
	if got != want {
		t.Fatalf("\n%s\n%s", got, want)
	}
	for _, bad := range []string{`{"a":1.5}`, `{"a":9007199254740992}`, `{"é":1}`} {
		m, err := jsonstrict.ParseObject(bad)
		if err != nil {
			continue
		}
		if _, err := Canonical(m); err == nil {
			t.Fatalf("aceitou %s", bad)
		}
	}
}

func TestFloorRejectsOverlapAndCap(t *testing.T) {
	cf := loadContract(t)
	f := map[string]any{"roots": cf.floor["roots"], "secondSigners": cf.floor["roots"]}
	if _, err := FloorFromJSON(f, "acme"); err == nil {
		t.Fatal("aceitou a mesma chave como raiz e segundo signatário")
	}
	f = map[string]any{"roots": cf.floor["roots"], "secondSigners": cf.floor["secondSigners"], "maxGraceSeconds": int64(31 * 86400)}
	if _, err := FloorFromJSON(f, "acme"); err == nil {
		t.Fatal("aceitou teto acima de 30 dias")
	}
	f = map[string]any{"roots": []any{}, "secondSigners": cf.floor["secondSigners"]}
	if _, err := FloorFromJSON(f, "acme"); err == nil {
		t.Fatal("aceitou piso sem raiz")
	}
	if _, err := FloorFromJSON(cf.floor, "Acme Corp"); err == nil {
		t.Fatal("aceitou org fora da regra")
	}
}
