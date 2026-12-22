// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/backup"
	"possessiosec.com/possessio/go/console/internal/softauthn"
)

func putBackupStatus(t *testing.T, dir string, st backup.Status) {
	t.Helper()
	st.V = 1
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, backup.StatusFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The screen and the banner say when nothing is being copied: no folder, no
// copy yet, a failed run, a timer that stopped, an unreadable status
// (BK-BKP19, BK-BKP20).
func TestBackupHealth(t *testing.T) {
	r := newRig(t, "")
	key := softauthn.New("localhost", origin)
	c := r.enroll(key, "operador")
	health := func() (string, string) {
		return field(t, r.do("GET", "/api/backup", nil, c, nil).body, "health"), field(t, r.do("GET", "/api/session", nil, c, nil).body, "backup")
	}
	want := func(step, w string) {
		t.Helper()
		if a, b := health(); a != w || b != w {
			t.Fatalf("%s: screen %q, banner %q, want %q", step, a, b, w)
		}
	}
	if res := r.do("GET", "/api/backup", nil, nil, nil); res.code != 401 {
		t.Fatalf("without a session: %d", res.code)
	}
	want("not configured", "")
	dir := t.TempDir()
	r.srv.cfg.BackupDir = dir
	want("no status", backup.HealthNever)
	if b := string(r.do("GET", "/api/backup", nil, c, nil).body); !strings.Contains(b, `"items":[]`) {
		t.Fatalf("no copies must list as an empty list: %s", b)
	}
	now := r.clk.now()
	good := backup.Status{Checked: now, Items: []backup.Item{{Name: backup.FileName(now), Created: now}}}
	putBackupStatus(t, dir, good)
	want("good", backup.HealthOK)
	failed := good
	failed.Failed, failed.Error = now, "read"
	putBackupStatus(t, dir, failed)
	want("failed", backup.HealthFailed)
	partial := good
	partial.Parts = []backup.PartStatus{{Name: backup.PartDB, On: true, Error: "database"}}
	putBackupStatus(t, dir, partial)
	want("without the database", backup.HealthPart)
	putBackupStatus(t, dir, good)
	r.clk.add(4 * time.Hour)
	c = r.login(key).cookie
	want("timer stopped", backup.HealthStale)
	if err := os.WriteFile(filepath.Join(dir, backup.StatusFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	want("unreadable", backup.HealthFailed)
}

// Only an administrator takes a copy off the server, only by a name the
// backup gives, and the trail says so (BK-BKP21, ST-1139).
func TestBackupDownload(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	dir := t.TempDir()
	r.srv.cfg.BackupDir = dir
	name := backup.FileName(r.clk.now())
	if err := os.WriteFile(filepath.Join(dir, name), []byte("cifrado"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := backup.FileName(r.clk.now().Add(time.Hour))
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, link)); err != nil {
		t.Fatal(err)
	}
	// A link inside the folder that points at a real copy is still a link, and a regular file there that is not a copy
	// (the status, a note) is not served either.
	inner := backup.FileName(r.clk.now().Add(3 * time.Hour))
	if err := os.Symlink(name, filepath.Join(dir, inner)); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{backup.StatusFile, "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	post := func(body any) resp { return r.do("POST", "/api/backup/file", body, c, nil) }
	if res := r.do("POST", "/api/backup/file", map[string]string{"name": name}, nil, nil); res.code != 401 {
		t.Fatalf("without a session: %d", res.code)
	}
	if res := r.do("GET", "/api/backup/file", nil, c, nil); res.code != 405 {
		t.Fatalf("GET: %d", res.code)
	}
	for _, n := range []string{"", backup.StatusFile, "notes.txt", "../" + name, link, inner, backup.FileName(r.clk.now().Add(2 * time.Hour))} {
		if res := post(map[string]string{"name": n}); res.code != 404 {
			t.Fatalf("%q: %d", n, res.code)
		}
	}
	if res := post(map[string]string{"name": name, "path": "/etc"}); res.code != 400 {
		t.Fatalf("unknown member: %d", res.code)
	}
	res := post(map[string]string{"name": name})
	sha := res.header.Get("X-Possessio-Backup-SHA256")
	if res.code != 200 || string(res.body) != "cifrado" || len(sha) != 64 || res.header.Get("Cache-Control") != "no-store" ||
		res.header.Get("Content-Disposition") != `attachment; filename="`+name+`"` {
		t.Fatalf("%d %v", res.code, res.header)
	}
	if !strings.Contains(r.log.String(), `"event":"backup.download"`) || !strings.Contains(r.log.String(), "sha256="+sha) {
		t.Fatalf("not in the trail: %s", r.log.String())
	}
	r.srv.ops.mu.Lock()
	r.srv.ops.list[0].Role = RoleApprover
	r.srv.ops.mu.Unlock()
	if res := post(map[string]string{"name": name}); res.code != 403 || !strings.Contains(r.log.String(), `"reason":"role"`) {
		t.Fatalf("approver: %d", res.code)
	}
}
