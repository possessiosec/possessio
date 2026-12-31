// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// realBcrypt é o formato que o bcrypt produz: 60 caracteres; o último do sal carrega 2 bits e o último do resumo, 4.
var realBcrypt = regexp.MustCompile(`^\$2b\$12\$[./A-Za-z0-9]{21}[.Oeu][./A-Za-z0-9]{30}[.CGKOSWaeimquy26]$`)

func checkHashes(t *testing.T, hashes []string) {
	t.Helper()
	seen, tails := map[string]bool{}, map[string]bool{}
	for _, h := range hashes {
		if len(h) != 60 || !realBcrypt.MatchString(h) {
			t.Fatalf("not a bcrypt hash (%d characters): %s", len(h), h)
		}
		seen[h], tails[h[40:]] = true, true
	}
	if len(seen) != len(hashes) || len(tails) != len(hashes) {
		t.Fatalf("%d hashes, %d distinct, %d distinct endings", len(hashes), len(seen), len(tails))
	}
}

// BK-TRAP27, ST-1367: every password_hash of the fake rows has the shape of a real bcrypt hash, no two rows end alike,
// and the hash sent back still leads to the session that got it.
func TestDumpHashesLookReal(t *testing.T) {
	tc := fastTactics()
	z := newTestZone(t, &fixedClock{t0}, nil, &tc)
	h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET",
		PathAndQuery: "/v1/customers?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20"})
	var out struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(h.Response.Body, &out); err != nil || len(out.Rows) < 100 {
		t.Fatalf("%v, %d rows", err, len(out.Rows))
	}
	var hashes []string
	for _, r := range out.Rows {
		hashes = append(hashes, r["password_hash"].(string))
	}
	checkHashes(t, hashes)
	if s, ok := mint.FindBcrypt(hashes[7]); !ok || s != sessA {
		t.Errorf("attributed to %q, %v", s, ok)
	}
}

// BK-TRAP27: the same for the fake SQL dump, whose first rows keep their crackable hash (BK-TRAP23).
func TestSQLDumpHashesLookReal(t *testing.T) {
	x := NewSecrets(DefaultSecretConfig(), DefaultReservedRanges(), mint)
	resp, _ := x.Serve(sessA, "/dump.sql", SecretSQL, 1, 1<<20)
	hashes := regexp.MustCompile(`\$2b\$[^\t]*`).FindAllString(string(resp.Body), -1)
	if len(hashes) < 50 {
		t.Fatalf("%d hashes", len(hashes))
	}
	checkHashes(t, hashes[:len(hashes)-1]) // the file may be cut at its cap
	for _, v := range []string{hashes[3], "Basic " + hashes[3], "hash=" + url.QueryEscape(hashes[3]), strings.TrimPrefix(hashes[3], bcryptPrefix)} {
		if s, ok := x.UsedCanary(v); !ok || s != sessA {
			t.Errorf("%q: attributed to %q, %v", v, s, ok)
		}
	}
	other := []byte(hashes[3])
	other[30] ^= 1
	if _, ok := x.UsedCanary(string(other)); ok {
		t.Error("an altered hash was attributed")
	}
	if _, ok := x.UsedCanary("$2b$12$" + strings.Repeat("abcdefghij", 6)[:53]); ok {
		t.Error("someone else's hash was attributed")
	}
}
