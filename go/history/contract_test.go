// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"possessiosec.com/possessio/go/audit"
	"reflect"
	"testing"
	"time"
)

// Casos de spec/contract/device-history-cases.json, gerados por tools/contract/generate-history.ts sem a
// implementação Go (BK-DH01..DH15). O cofre e as concessões ficam em vault/contract_test.go.

type cases struct {
	Keys struct {
		Pseudonym, PseudonymOld struct{ Kid, Key string }
		Signing                 struct{ Kid, Seed, Public string }
	}
	Pseudonyms []struct{ Kid, Key, Kind, Value, Expect string }
	Paths      []struct {
		Path   string
		Params []string
		Expect string
	}
	Bands []struct {
		Bytes  int64
		Expect string
	}
	Entries []struct {
		Name   string
		Fields map[string]any
		Expect string
	}
	Triggers []struct {
		Entry  map[string]any
		Expect []string
	}
	Retention []struct {
		Name           string
		Now            time.Time
		RetentionHours int `json:"retention_hours"`
		Entries        []time.Time
		ExpectKept     []time.Time `json:"expect_kept"`
	}
	Segments struct {
		Now            time.Time
		RetentionHours int `json:"retention_hours"`
		Segments       []struct{ First, Last time.Time }
		ExpectRemoved  []int `json:"expect_removed"`
	}
	Holds []struct {
		Name       string
		Now        time.Time
		Holds      []time.Time
		Purge      string
		ExpectKept []int `json:"expect_kept"`
	}
	Evidence []struct {
		Name    string
		Package json.RawMessage
		Expect  string
	}
}

func loadCases(t *testing.T) *cases {
	t.Helper()
	b, err := os.ReadFile("../../spec/contract/device-history-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c cases
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// BK-DH03: o pseudônimo é o da spec, com o id da chave, para a chave ativa e para a antiga.
func TestContractPseudonyms(t *testing.T) {
	c := loadCases(t)
	for _, k := range c.Pseudonyms {
		if got := Pseudonym(b64(t, k.Key), k.Kid, k.Kind, k.Value); got != k.Expect {
			t.Errorf("%s %s %q: %s, esperado %s", k.Kid, k.Kind, k.Value, got, k.Expect)
		}
		if !IsPseudonym(k.Expect) {
			t.Errorf("%s não passa na gramática do pseudônimo", k.Expect)
		}
	}
	ring, err := NewKeyring(map[string][]byte{c.Keys.Pseudonym.Kid: b64(t, c.Keys.Pseudonym.Key), c.Keys.PseudonymOld.Kid: b64(t, c.Keys.PseudonymOld.Key)}, c.Keys.Pseudonym.Kid)
	if err != nil {
		t.Fatal(err)
	}
	// ST-416: a consulta por valor cru tenta todas as chaves, então a rotação não esconde entradas antigas
	cand := ring.Candidates("device", "dev-0001")
	want := []string{Pseudonym(b64(t, c.Keys.Pseudonym.Key), c.Keys.Pseudonym.Kid, "device", "dev-0001"),
		Pseudonym(b64(t, c.Keys.PseudonymOld.Key), c.Keys.PseudonymOld.Kid, "device", "dev-0001")}
	if !reflect.DeepEqual(cand, want) {
		t.Fatalf("candidatos %v, esperado %v (ativa primeiro)", cand, want)
	}
}

// BK-DH02: normalização do caminho, idempotente.
func TestContractPaths(t *testing.T) {
	for _, k := range loadCases(t).Paths {
		got := NormalizePath(k.Path, k.Params)
		if got != k.Expect {
			t.Errorf("%q %v: %q, esperado %q", k.Path, k.Params, got, k.Expect)
		}
		p, names := SplitNormalized(got)
		if again := NormalizePath(p, names); again != got {
			t.Errorf("não idempotente: %q → %q", got, again)
		}
	}
}

func TestContractBands(t *testing.T) {
	for _, k := range loadCases(t).Bands {
		if got := Band(k.Bytes); got != k.Expect {
			t.Errorf("%d: %q, esperado %q", k.Bytes, got, k.Expect)
		}
	}
}

// BK-DH01, BK-DH02, ST-400: corpo, valor de cabeçalho, identificador cru ou valor fora da gramática nunca entram.
func TestContractEntries(t *testing.T) {
	for _, k := range loadCases(t).Entries {
		got := "ok"
		if err := ValidateFields(k.Fields); err != nil {
			got = err.Error()
		}
		if got != k.Expect {
			t.Errorf("%s: %s, esperado %s", k.Name, got, k.Expect)
		}
	}
}

// BK-DH12.
func TestContractTriggers(t *testing.T) {
	for _, k := range loadCases(t).Triggers {
		e := Entry{}
		e.FlowLevel, _ = k.Entry["flow_level"].(string)
		e.WAFBlock, _ = k.Entry["waf_block"].(bool)
		e.WAFMode, _ = k.Entry["waf_mode"].(string)
		e.Divert, _ = k.Entry["divert"].(bool)
		got := e.Triggers()
		if len(got) == 0 && len(k.Expect) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, k.Expect) {
			t.Errorf("%v: %v, esperado %v", k.Entry, got, k.Expect)
		}
	}
}

// BK-DH08, BK-DH15, ST-402.
func TestContractRetention(t *testing.T) {
	c := loadCases(t)
	for _, k := range c.Retention {
		var kept []time.Time
		for _, at := range k.Entries {
			if !Expired(at, k.Now, time.Duration(k.RetentionHours)*time.Hour) {
				kept = append(kept, at)
			}
		}
		if len(kept) != len(k.ExpectKept) {
			t.Fatalf("%s: ficaram %v, esperado %v", k.Name, kept, k.ExpectKept)
		}
		for i := range kept {
			if !kept[i].Equal(k.ExpectKept[i]) {
				t.Errorf("%s: %v, esperado %v", k.Name, kept[i], k.ExpectKept[i])
			}
		}
	}
	var removed []int
	for i, s := range c.Segments.Segments {
		if SegmentExpired(s.Last, c.Segments.Now, time.Duration(c.Segments.RetentionHours)*time.Hour) {
			removed = append(removed, i)
		}
		// nenhuma linha de segmento que fica tem 24 horas
		if !SegmentExpired(s.Last, c.Segments.Now, 24*time.Hour) && c.Segments.Now.Sub(s.First) >= 24*time.Hour {
			t.Errorf("segmento %d fica com linha de 24 h", i)
		}
	}
	if !reflect.DeepEqual(removed, c.Segments.ExpectRemoved) {
		t.Errorf("segmentos removidos %v, esperado %v", removed, c.Segments.ExpectRemoved)
	}
	for _, k := range c.Holds {
		var kept []int
		for i, h := range k.Holds {
			if k.Purge == "rolling" || !HoldExpired(h, k.Now) {
				kept = append(kept, i)
			}
		}
		if !reflect.DeepEqual(kept, k.ExpectKept) {
			t.Errorf("%s: %v, esperado %v", k.Name, kept, k.ExpectKept)
		}
	}
}

// BK-DH13, BK-DH14, ST-404.
func TestContractEvidence(t *testing.T) {
	c := loadCases(t)
	keys := map[string]ed25519.PublicKey{c.Keys.Signing.Kid: ed25519.PublicKey(b64(t, c.Keys.Signing.Public))}
	if pub := ed25519.NewKeyFromSeed(b64(t, c.Keys.Signing.Seed)).Public().(ed25519.PublicKey); !pub.Equal(keys[c.Keys.Signing.Kid]) {
		t.Fatal("semente e chave pública do caso não batem")
	}
	for _, k := range c.Evidence {
		p, err := ParsePackage(k.Package)
		got := "format"
		if err == nil {
			got = VerifyPackage(p, audit.ClassicKeys(keys)) // vetores do contrato ainda são Ed25519 (pacotes antigos)
		}
		if got != k.Expect {
			t.Errorf("%s: %s, esperado %s", k.Name, got, k.Expect)
		}
	}
}
