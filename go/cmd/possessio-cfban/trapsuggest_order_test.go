// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BK-CD92: trap suggest reads applications of two and three digits in apps.env order (APP_2 before APP_10), not in
// text order, and skips an index above the ceiling; it still reads at most suggestApps of them.
func TestReadAppsTwoAndThreeDigits(t *testing.T) {
	var b strings.Builder
	b.WriteString("POSSESSIO_APPS=128\n")
	for _, i := range []int{128, 100, 10, 2, 1, 99, 3, 4, 5, 6, 7, 8, 9} {
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_NAME=app%d\nPOSSESSIO_APP_%d_HOST=App%d.example.com\n", i, i, i, i)
	}
	b.WriteString("POSSESSIO_APP_129_NAME=over\nPOSSESSIO_APP_129_HOST=over.example.com\nPOSSESSIO_APP_010_HOST=zero.example.com\n")
	p := filepath.Join(t.TempDir(), "apps.env")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := readApps(p)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range list {
		got = append(got, a.name)
	}
	if want := "app1 app2 app3 app4 app5 app6 app7 app8"; strings.Join(got, " ") != want || len(list) != suggestApps {
		t.Fatalf("order %q, want %q", got, want)
	}
	if list[1].host != "app2.example.com" {
		t.Fatalf("host %q", list[1].host)
	}
}
