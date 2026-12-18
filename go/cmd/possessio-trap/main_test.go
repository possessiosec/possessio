// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/deceive/zone"
)

func newTest(t *testing.T) (http.Handler, []byte) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	// chave fixa de teste: a sessão, e com ela a tática sorteada (labirinto, tarpit e o 503 ocasional dele), sai da
	// chave; com chave aleatória o resultado variava de uma rodada para outra (cerca de 1 em 9), com carga ou sem
	fixed := sha256.Sum256([]byte("possessio-trap test key"))
	if err := root.WriteFile(keyFile, fixed[:keyLen], 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := loadOrCreateKey(root)
	if err != nil || !bytes.Equal(key, fixed[:keyLen]) {
		t.Fatalf("chave de teste: %v", err)
	}
	sc, err := loadSchema("")
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHandler(key, sc, nil, zone.SinkFunc(func(zone.Indicator) {}), zone.NewCapacityLimiter(8, 4), func(time.Duration) {}, 0, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	return h, key
}

func get(h http.Handler, path, client string, extra map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Accept", "text/html")
	if client != "" {
		r.Header.Set(TrapClientHeader, client)
	}
	for k, v := range extra {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var mazeLink = regexp.MustCompile(`href="(/kb/[a-z0-9-]+)"`)

// BK-TRAP08: a decoy request gets the deception zone: a plausible not-found page with a hidden way into the
// labyrinth, and the labyrinth answers the same client.
func TestTrapServesTheZone(t *testing.T) {
	h, _ := newTest(t)
	w := get(h, "/admin", "198.51.100.7", nil)
	if w.Code != 404 || !strings.Contains(w.Body.String(), "<html") {
		t.Fatalf("first page: %d %s", w.Code, w.Body.String())
	}
	m := mazeLink.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("no labyrinth entry: %s", w.Body.String())
	}
	// the zone may answer a retryable 429/503 on purpose (tarpit); a few tries reach a labyrinth page
	got := 0
	for i := 0; i < 8 && got == 0; i++ {
		w = get(h, m[1], "198.51.100.7", nil)
		switch {
		case w.Code == 200 && len(w.Body.Bytes()) >= 200:
			got = w.Code
		case w.Code != 429 && w.Code != 503:
			t.Fatalf("labyrinth page: %d %q", w.Code, w.Body.String())
		}
	}
	if got == 0 {
		t.Fatal("labyrinth never answered")
	}
}

// BK-TRAP09: without the edge's header the zone says nothing; a client cannot choose its session.
func TestTrapSessions(t *testing.T) {
	h, _ := newTest(t)
	if w := get(h, "/", "", nil); w.Code != 404 || strings.Contains(w.Body.String(), "/kb/") {
		t.Fatalf("no client header: %d %s", w.Code, w.Body.String())
	}
	if w := get(h, "/", "not-an-ip", nil); w.Code != 404 || strings.Contains(w.Body.String(), "/kb/") {
		t.Fatalf("bad client header: %d", w.Code)
	}
	// Compare the labyrinth entry (derived from the session, independent of the request number and of the tarpit's
	// occasional 503), not the whole body: the zone may answer a retryable error on one request and a page on the next.
	entry := func(ip string, extra map[string]string) string {
		t.Helper()
		for i := 0; i < 16; i++ {
			if m := mazeLink.FindStringSubmatch(get(h, "/", ip, extra).Body.String()); m != nil {
				return m[1]
			}
		}
		t.Fatalf("no labyrinth entry for %s", ip)
		return ""
	}
	a := entry("198.51.100.7", nil)
	forged := entry("198.51.100.7", map[string]string{zone.SessionHeader: "chosen-by-the-attacker-0001", zone.SourceHeader: "x"})
	if a != forged {
		t.Fatal("a client-sent session header changed the session the zone used")
	}
	if a == entry("198.51.100.8", nil) {
		t.Fatal("two clients share a labyrinth")
	}
}

// BK-TRAP10 (ST-966): the install key is created once, 0600, and reused; a loose or wrong-size key stops the service.
func TestTrapKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, keyFile)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	k1, err := loadOrCreateKey(root)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	k2, err := loadOrCreateKey(root)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("key not reused: %v", err)
	}
	// a chave legível por grupo e outros (0644) tem de ser recusada; o modo vem do atual, como em ban_test
	if err := os.Chmod(p, fi.Mode().Perm()|0o044); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(root); err == nil {
		t.Fatal("world-readable key accepted")
	}
	if err := os.Chmod(p, fi.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(p, []byte("short"), 0o600)
	if _, err := loadOrCreateKey(root); err == nil {
		t.Fatal("short key accepted")
	}
	if code := run([]string{"-state", filepath.Join(dir, "missing"), "-listen", "127.0.0.1:0"}, io.Discard); code != 1 {
		t.Fatalf("missing state dir: %d", code)
	}
}

// BK-TRAP10 (ST-972): the indicators file rotates once instead of growing without end.
func TestCappedFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, indicatorsFile)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	c := &cappedFile{root: root, name: indicatorsFile, max: 100}
	line := []byte(strings.Repeat("x", 39) + "\n")
	for i := 0; i < 10; i++ {
		_, _ = c.Write(line)
	}
	a, _ := os.Stat(p)
	b, err2 := os.Stat(p + ".1")
	if err2 != nil || a.Size() > 100 || b.Size() > 100 {
		t.Fatalf("sizes: %v %v %v", a.Size(), b, err2)
	}
}

// TestTrapSqueezeFlag (BK-TRAP22): off by default; with -squeeze-mib the zone answers gzip to a gzip client, bounded.
func TestTrapSqueezeFlag(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	key, _ := loadOrCreateKey(root)
	sc, _ := loadSchema("")
	off, err := newHandler(key, sc, nil, zone.SinkFunc(func(zone.Indicator) {}), zone.NewCapacityLimiter(8, 4), func(time.Duration) {}, 0, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	w := get(off, "/.env", "198.51.100.9", map[string]string{"Accept-Encoding": "gzip"})
	if w.Result().Header.Get("Content-Encoding") == "gzip" {
		t.Fatal("squeeze desligado deveria ser o padrão")
	}
	on, err := newHandler(key, sc, nil, zone.SinkFunc(func(zone.Indicator) {}), zone.NewCapacityLimiter(8, 4), func(time.Duration) {}, 2, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	w = get(on, "/.env", "198.51.100.9", map[string]string{"Accept-Encoding": "gzip, deflate"})
	if w.Result().Header.Get("Content-Encoding") != "gzip" || len(w.Body.Bytes()) > 1<<20 {
		t.Fatalf("squeeze ligado: %v corpo=%d", w.Result().Header, len(w.Body.Bytes()))
	}
	if clampMiB(0) != 1 || clampMiB(999) != 64 || clampMiB(8) != 8 {
		t.Fatal("clampMiB")
	}
	if envInt("POSSESSIO_NOPE_X", 7) != 7 {
		t.Fatal("envInt default")
	}
}

// TestCrackLedgerFile (BK-TRAP23, ST-997): o registro de senhas crackáveis grava uma linha por senha no diretório de
// estado (0600), recarrega depois de reiniciar, descarta linha estragada, compacta e para no teto de bytes.
func TestCrackLedgerFile(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	at := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	c := &crackLedgerFile{root: root, name: crackLedgerName, max: maxCrackLedgerBytes}
	if got, err := c.Load(); err != nil || len(got) != 0 {
		t.Fatalf("registro ausente: %v %v", got, err)
	}
	for _, e := range []zone.CrackEntry{{Plaintext: "dragon1234567", Session: "s1", At: at}, {Plaintext: "monkey7654321", Session: "s2", At: at}} {
		if err := c.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Stat(filepath.Join(dir, crackLedgerName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("permissão do registro: %v %v", fi, err)
	}
	f, err := root.OpenFile(crackLedgerName, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{estragada\n")
	_ = f.Close()
	reopened := &crackLedgerFile{root: root, name: crackLedgerName, max: maxCrackLedgerBytes}
	got, err := reopened.Load()
	if err != nil || len(got) != 2 || got[0].Session != "s1" || got[1].Plaintext != "monkey7654321" || !got[0].At.Equal(at) {
		t.Fatalf("recarga: %+v %v", got, err)
	}
	if err := reopened.Replace(got[1:]); err != nil {
		t.Fatal(err)
	}
	if got, _ := reopened.Load(); len(got) != 1 || got[0].Session != "s2" {
		t.Fatalf("compactação: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, crackLedgerName+".tmp")); !os.IsNotExist(err) {
		t.Fatalf("sobrou o temporário: %v", err)
	}
	tiny := &crackLedgerFile{root: root, name: "tiny.jsonl", max: 64}
	if err := tiny.Append(zone.CrackEntry{Plaintext: strings.Repeat("x", 80), Session: "s3", At: at}); err == nil {
		t.Fatal("o teto de bytes devia barrar a gravação")
	}
}

// TestTrapCrackLedgerSurvivesRestart (BK-TRAP23, ST-997): a senha crackável servida no dump continua atribuída à
// sessão depois de o serviço reiniciar com o mesmo diretório de estado.
func TestTrapCrackLedgerSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	key, _ := loadOrCreateKey(root)
	sc, _ := loadSchema("")
	build := func() http.Handler {
		h, err := newHandler(key, sc, nil, zone.SinkFunc(func(zone.Indicator) {}), zone.NewCapacityLimiter(8, 4), func(time.Duration) {}, 0,
			&crackLedgerFile{root: root, name: crackLedgerName, max: maxCrackLedgerBytes}, zone.DefaultCrackTTL)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if w := get(build(), "/backup/db.sql", "198.51.100.20", nil); w.Code != 200 {
		t.Fatalf("dump: %d", w.Code)
	}
	b, err := root.ReadFile(crackLedgerName)
	if err != nil || !bytes.Contains(b, []byte(`"session"`)) {
		t.Fatalf("o dump devia gravar a senha crackável no registro: %q %v", b, err)
	}
	_ = build() // reinício: carrega e compacta o registro
	again := &crackLedgerFile{root: root, name: crackLedgerName, max: maxCrackLedgerBytes}
	entries, _ := again.Load()
	if len(entries) == 0 {
		t.Fatal("registro vazio depois de reiniciar")
	}
}
