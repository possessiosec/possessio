// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/handover"
	"possessiosec.com/possessio/go/waf"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadPatchDirTakesOnlyPackagesAndRefusesBigFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "vp-1.vpatch.json", "{}")
	write(t, dir, "notes.txt", "x")
	write(t, dir, "big.vpatch.json", strings.Repeat(" ", 300<<10))
	if err := os.Mkdir(filepath.Join(dir, "sub.vpatch.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := readPatchDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || string(files["vp-1.vpatch.json"]) != "{}" {
		t.Fatalf("%v", len(files))
	}
	// Arquivo grande não é lido inteiro: entra truncado logo acima do limite e o Verify recusa com TOO_LARGE.
	if b := files["big.vpatch.json"]; len(b) != (256<<10)+1 {
		t.Fatalf("lido %d bytes", len(b))
	}
	if files, err := readPatchDir(""); err != nil || files != nil {
		t.Fatalf("sem diretório: %v %v", files, err)
	}
}

func TestReadPatchModes(t *testing.T) {
	dir := t.TempDir()
	m, err := readPatchModes(write(t, dir, "m.json", `{"vp-1":"enforce","vp-2":"monitor"}`))
	if err != nil || m["vp-1"] != waf.ModeEnforce || m["vp-2"] != waf.ModeMonitor {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{`{"vp-1":"off"}`, `{"vp-1":1}`, `[]`, `{"vp-1":"enforce","vp-1":"monitor"}`} {
		if _, err := readPatchModes(write(t, dir, "bad.json", bad)); err == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
	if m, err := readPatchModes(""); err != nil || len(m) != 0 {
		t.Fatalf("sem arquivo de modos: %v %v", m, err)
	}
}

// BK-OP64, ST-1222: /readyz only comes up once the ext_proc port is open and its certificate loaded. Before that the
// edge, which takes one good answer as healthy, would pick an instance that cannot answer or dies in the next step.
func TestReadyOnlyAfterTheServerCanAnswer(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	body = body[strings.Index(body, "\nfunc serve("):]
	body = body[:strings.Index(body, "\n}\n")]
	ready := strings.Index(body, "readyMux(leave")
	for _, before := range []string{`net.Listen("tcp", listen)`, "gate.ServerTLS("} {
		if i := strings.Index(body, before); i < 0 || ready < 0 || i > ready {
			t.Errorf("serve: /readyz starts before %s", before)
		}
	}
}

// BK-OP61: /readyz says ok while requests may come and 503 from the moment the process leaves.
func TestReadyzSaysWhenLeaving(t *testing.T) {
	d := handover.New(time.Second, time.Second)
	mux := readyMux(d, func() []any { return []any{"ok", 1} }, log.New(io.Discard, "", 0))
	get := func() (int, string) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return w.Code, w.Body.String()
	}
	if c, b := get(); c != http.StatusOK || b != "ok 1\n" {
		t.Fatalf("before: %d %q", c, b)
	}
	d.Stop()
	if c, _ := get(); c != http.StatusServiceUnavailable {
		t.Fatalf("leaving: %d", c)
	}
}
