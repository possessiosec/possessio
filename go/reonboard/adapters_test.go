// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestHTTPDirectory(t *testing.T) {
	var gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		switch {
		case strings.Contains(gotBody, `"alice"`):
			_, _ = w.Write([]byte(`{"found":true,"email":"alice@example.com","changedAt":"2026-12-01T10:00:00Z","highValue":true}`))
		case strings.Contains(gotBody, `"ghost"`):
			_, _ = w.Write([]byte(`{"found":false}`))
		case strings.Contains(gotBody, `"gone"`):
			w.WriteHeader(404)
		case strings.Contains(gotBody, `"extra"`):
			_, _ = w.Write([]byte(`{"found":true,"email":"x@example.com","role":"admin"}`))
		case strings.Contains(gotBody, `"redir"`):
			http.Redirect(w, r, "https://evil.example/", http.StatusFound)
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	d, err := NewHTTPDirectory(srv.URL+"/lookup", "tok", time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	e, found, err := d.Lookup(ctx, `alice`)
	if err != nil || !found || e.Email != "alice@example.com" || !e.HighValue || e.ChangedAt.IsZero() || gotAuth != "Bearer tok" || gotBody != `{"login":"alice"}` {
		t.Fatalf("%+v %v %v %q %q", e, found, err, gotAuth, gotBody)
	}
	for _, login := range []string{"ghost", "gone"} {
		if _, found, err := d.Lookup(ctx, login); found || err != nil {
			t.Errorf("%s: %v %v", login, found, err)
		}
	}
	for _, login := range []string{"extra", "redir", "boom"} {
		if _, found, err := d.Lookup(ctx, login); found || !errors.Is(err, ErrDirectory) {
			t.Errorf("%s: %v %v", login, found, err)
		}
	}
	if _, _, _ = d.Lookup(ctx, "a\"b"); gotBody != `{"login":"a\"b"}` {
		t.Errorf("login sem escape: %s", gotBody)
	}
	for _, bad := range []string{"http://dir.example/x", "ftp://x/y", "https://u:p@dir.example/", "https://", "https://dir.example/#f"} {
		if _, err := NewHTTPDirectory(bad, "", time.Second, nil); err == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
	if _, err := NewHTTPDirectory("https://dir.example/x", "a\nb", time.Second, nil); err == nil {
		t.Error("token com quebra de linha")
	}
}

func TestFileStoreSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reonboard.json")
	s, err := OpenFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	rec := CredentialRecord{Hash: "h1", Acct: "a1", Status: CredActive, Created: now}
	rec.Key.ID = []byte("segredo-do-id")
	rec.Key.PublicKey = []byte{1, 2, 3}
	if err := s.PutCredential(rec); err != nil {
		t.Fatal(err)
	}
	_ = s.PutEdge(Edge{Cred: "h1", Acct: "a1", Status: EdgeActive, First: now, LastSeen: now})
	_ = s.PutDeviceLink(DeviceLink{Device: "d1", Cred: "h1", First: now, LastSeen: now})
	_ = s.PutDeviceLink(DeviceLink{Device: "d1", Acct: "a1", First: now, LastSeen: now})
	_ = s.PutReview(ReviewItem{ID: "r1", Cred: "h1", Acct: "a1", Reason: "cap", Created: now})
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("arquivo: %v %v", fi, err)
	}
	raw, _ := os.ReadFile(filepath.Clean(path)) // arquivo do próprio teste em t.TempDir()
	if strings.Contains(string(raw), "segredo-do-id") {
		t.Fatal("id da credencial gravado")
	}
	s2, err := OpenFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	sorted := func(d string) string { l := strings.Split(d, "\n"); sort.Strings(l); return strings.Join(l, "\n") }
	if sorted(s.MemoryStore.Dump()) != sorted(s2.MemoryStore.Dump()) {
		t.Fatalf("reabriu diferente:\n%s\n---\n%s", s.MemoryStore.Dump(), s2.MemoryStore.Dump())
	}
	if c, ok, _ := s2.Credential("h1"); !ok || c.Key.Alg != rec.Key.Alg || string(c.Key.PublicKey) != "\x01\x02\x03" {
		t.Fatalf("%+v", c)
	}
	if _, ok, err := s2.TakeReview("r1"); !ok || err != nil {
		t.Fatal("revisão perdida")
	}
	if s3, _ := OpenFileStore(path); len(s3.Reviews()) != 0 {
		t.Fatal("revisão tomada voltou")
	}
	_ = os.WriteFile(path, []byte(`{"version":9}`), 0o600)
	if _, err := OpenFileStore(path); !errors.Is(err, ErrStoreFile) {
		t.Fatalf("versão errada: %v", err)
	}
}
