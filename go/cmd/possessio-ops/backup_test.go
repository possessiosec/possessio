// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The command from the first key to a restore on another machine (BK-BKP01,
// BK-BKP08, BK-BKP10, BK-BKP12, ST-1134).
func TestBackupCommand(t *testing.T) {
	d := t.TempDir()
	fakeDocker(t, "")
	p := func(s ...string) string { return filepath.Join(append([]string{d}, s...)...) }
	put := func(name, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := writeIn(name, s); err != nil {
			t.Fatal(err)
		}
	}
	put(p("a", "etc", "apps.env"), "POSSESSIO_APPS=1\n")
	put(p("a", "etc", "host.env"), "POSSESSIO_LSM=apparmor\n")
	put(p("a", "srv", "console", "operators.json"), "[]\n")
	put(p("a", "id"), "maquina-a\n")
	put(p("b", "etc", "host.env"), "POSSESSIO_LSM=selinux\n")
	put(p("b", "id"), "maquina-b\n")

	cmd := func(host, sub, stdin string, more ...string) (int, string) {
		var out, errb bytes.Buffer
		args := append([]string{sub, "-config-dir", p(host, "etc"), "-data-dir", p(host, "srv"), "-install-dir", p(host, "inst"),
			"-recovery-out", p(host, "rec.key"), "-machine-id", p(host, "id"), "-version", "1.2.3", "-group", "-1", "-no-chown"}, more...)
		rc := backupCmd(args, strings.NewReader(stdin), &out, &errb)
		return rc, out.String() + errb.String()
	}
	ok := func(rc int, out string) string {
		t.Helper()
		if rc != 0 {
			t.Fatalf("code %d: %s", rc, out)
		}
		return out
	}
	if rc, _ := cmd("a", "run", "", "-scheduled"); rc != 1 {
		t.Fatalf("run without keys: %d", rc)
	}
	ok(cmd("a", "init", ""))
	key, err := os.ReadFile(p("a", "rec.key"))
	if err != nil {
		t.Fatal(err)
	}
	if out := ok(cmd("a", "run", "", "-scheduled")); !strings.Contains(out, "nada mudou") {
		t.Fatal(out)
	}
	if out := ok(cmd("a", "status", "")); !strings.Contains(out, "key_on_server") {
		t.Fatal(out)
	}
	if rc, _ := cmd("a", "key-saved", "nada"); rc != 1 {
		t.Fatalf("a wrong key was taken: %d", rc)
	}
	ok(cmd("a", "key-saved", string(key)))
	if _, err := os.Stat(p("a", "rec.key")); !os.IsNotExist(err) {
		t.Fatal("the recovery key is still on the server")
	}
	if out := ok(cmd("a", "status", "")); !strings.Contains(out, "situação: ok") {
		t.Fatal(out)
	}

	copies, _ := filepath.Glob(p("a", "srv", "backup", "*.pbk"))
	if len(copies) == 0 {
		t.Fatal("no copy")
	}
	put(p("cofre.key"), string(key))
	ok(cmd("b", "verify", "", "-key", p("cofre.key"), copies[0]))
	out := ok(cmd("b", "restore", string(key), "-key", "-", copies[0]))
	if _, err := os.Stat(p("b", "etc", "apps.env")); !os.IsNotExist(err) {
		t.Fatal("the plan wrote")
	}
	if !strings.Contains(out, "descreve esta máquina") || !strings.Contains(out, "apps.env") {
		t.Fatal(out)
	}
	ok(cmd("b", "restore", "", "-key", p("cofre.key"), "-apply", copies[0]))
	if b, _ := os.ReadFile(p("b", "etc", "apps.env")); string(b) != "POSSESSIO_APPS=1\n" {
		t.Fatalf("apps.env: %q", b)
	}
	if b, _ := os.ReadFile(p("b", "etc", "host.env")); string(b) != "POSSESSIO_LSM=selinux\n" {
		t.Fatalf("host.env of this machine was replaced: %q", b)
	}
	if rc, _ := cmd("b", "restore", "", "-key", p("cofre.key"), "-version", "2.0.0", copies[0]); rc != 1 {
		t.Fatalf("another version was accepted: %d", rc)
	}
	for _, a := range [][]string{{}, {"outra"}, {"verify"}, {"run", "-nada"}} {
		if rc := backupCmd(a, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); rc != 2 {
			t.Errorf("%v: %d", a, rc)
		}
	}
}

// writeIn writes a test file inside its folder (os.Root), as readIn reads it.
func writeIn(name, s string) error {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() // pasta temporária do teste
	return root.WriteFile(filepath.Base(name), []byte(s), 0o600)
}

// fakeDocker puts a docker in the PATH that answers like a running database;
// down answers as if there were none. It returns the log of the calls.
func fakeDocker(t *testing.T, mode string) string {
	t.Helper()
	d := t.TempDir()
	log := filepath.Join(d, "calls")
	script := `#!/bin/sh
echo "$*" >>"` + log + `"
case "$1" in
  ps) [ "` + mode + `" = down ] || echo 0123456789abcdef0123456789abcdef ;;
  exec) case "$*" in
    *"SELECT datname"*) echo possessio ;;
    *query_to_xml*) [ "` + mode + `" = empty ] && echo 0 || echo 1 ;;
    *"SELECT count"*) echo 1 ;;
    *pg_dumpall*) printf '%s\n' 'CREATE ROLE possessio_gate;' "ALTER ROLE possessio_gate WITH LOGIN PASSWORD 'SCRAM-x';" ;;
    *pg_dump*) printf '%s\n' '\restrict '$$ 'CREATE TABLE possessio_devices (id text);' 'COPY possessio_devices (id) FROM stdin;' d1 '\.' '\unrestrict '$$ ;;
    *" -1 "*) cat >>"` + d + `/loaded"; [ "` + mode + `" != refuse ] || { echo "ERROR: x 'SCRAM-SHA-256\$4096:abc'" >&2; exit 3; } ;;
  esac ;;
esac
`
	root, err := os.OpenRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile("docker", []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

// The database goes in the copy, comes back only where it should, and a
// database that does not answer is said out loud without losing the
// configuration (BK-BKP22, BK-BKP23, BK-BKP25, ST-1140, ST-1141).
func TestBackupDatabase(t *testing.T) {
	d := t.TempDir()
	put := func(name, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(d, name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("etc/apps.env", "A=1\n")
	put("id-a", "a\n")
	put("id-b", "b\n")
	put("srv/console/audit/1.jsonl", "linha 1\n")
	put("srv/waf-log/waf.log", "waf 1\n")
	cmd := func(id, sub string, more ...string) (int, string) {
		var out, errb bytes.Buffer
		rc := backupCmd(append([]string{sub, "-config-dir", d + "/etc", "-data-dir", d + "/srv", "-install-dir", d + "/inst", "-recovery-out", d + "/rec.key",
			"-machine-id", d + "/" + id, "-version", "1", "-group", "-1", "-no-chown"}, more...), strings.NewReader(""), &out, &errb)
		return rc, out.String() + errb.String()
	}
	fakeDocker(t, "down")
	if rc, out := cmd("id-a", "init"); rc != 0 {
		t.Fatalf("keys must be created before the database exists: %s", out)
	}
	if rc, out := cmd("id-a", "run", "-scheduled"); rc != 3 || !strings.Contains(out, "db NÃO foi copiado (database)") {
		t.Fatalf("%d %s", rc, out)
	}
	if rc, _ := cmd("id-a", "run", "-before-restore", "-need-db"); rc != 1 {
		t.Fatal("a copy without the database was accepted before replacing it")
	}
	log := fakeDocker(t, "")
	if rc, out := cmd("id-a", "run", "-scheduled"); rc != 0 || !strings.Contains(out, "backup possessio-config-") {
		t.Fatalf("the database came back and no copy was made: %d %s", rc, out)
	}
	if rc, out := cmd("id-a", "run", "-scheduled"); rc != 0 || !strings.Contains(out, "nada mudou") {
		t.Fatalf("a random token of the dump counted as a change: %d %s", rc, out)
	}
	if _, out := cmd("id-a", "status"); !strings.Contains(out, "db     em dia") || !strings.Contains(out, "vault  não existe") {
		t.Fatal(out)
	}
	c, _ := filepath.Glob(d + "/srv/backup/possessio-config-*.pbk")
	last := c[len(c)-1]
	if _, out := cmd("id-a", "restore", "-key", d+"/rec.key", last); !strings.Contains(out, "--with-data") || !strings.Contains(out, "-data restore") {
		t.Fatalf("same machine: %s", out)
	}
	if _, out := cmd("id-b", "restore", "-key", d+"/rec.key", last); !strings.Contains(out, "O BANCO E O VAULT VOLTAM") {
		t.Fatalf("another machine: %s", out)
	}
	if rc, out := cmd("id-a", "restore", "-key", d+"/rec.key", "-apply", last); rc != 0 || strings.Contains(out, "carregado") {
		t.Fatalf("the live database was replaced without being asked: %d %s", rc, out)
	}
	if rc, out := cmd("id-a", "restore", "-key", d+"/rec.key", "-data", "restore", "-apply", last); rc != 0 || !strings.Contains(out, "banco possessio carregado") {
		t.Fatalf("%d %s", rc, out)
	}
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(log), "loaded"))
	if roles, load := bytes.LastIndex(b, []byte("ALTER ROLE")), bytes.LastIndex(b, []byte("CREATE TABLE")); roles < load {
		t.Fatalf("the passwords changed before the database was in: %s", b)
	}
	if s := string(b); !strings.Contains(s, "WHEN duplicate_object") || !strings.Contains(s, "ALTER ROLE possessio_gate") || !strings.Contains(s, "CREATE TABLE") {
		t.Fatalf("loaded: %s", s)
	}
	fakeDocker(t, "refuse")
	if rc, out := cmd("id-b", "restore", "-key", d+"/rec.key", "-apply", last); rc != 1 || !strings.Contains(out, "ficaram como estavam") || strings.Contains(out, "4096") {
		t.Fatalf("%d %s", rc, out)
	}
	fakeDocker(t, "down")
	if rc, out := cmd("id-b", "restore", "-key", d+"/rec.key", "-apply", last); rc != 1 || !strings.Contains(out, "nothing was changed") {
		t.Fatalf("%d %s", rc, out)
	}
	fakeDocker(t, "empty") // o volume do banco sumiu e a pilha criou outro
	if _, out := cmd("id-a", "restore", "-key", d+"/rec.key", last); !strings.Contains(out, "o banco daqui está vazio e esta restauração NÃO") ||
		!strings.Contains(out, "backup.sh restore "+d+"/rec.key "+last+" --with-data") || strings.Contains(out, "  carrega ") {
		t.Fatalf("a lost database came back by itself, or was not noticed: %s", out)
	}
	if rc, out := cmd("id-a", "logs", "-key", d+"/rec.key", "-out", d+"/trilha"); rc != 0 || !strings.Contains(out, "console-audit/1.jsonl.") {
		t.Fatalf("%d %s", rc, out)
	}
	if rc, _ := cmd("id-a", "logs", "-key", d+"/rec.key", "-out", d+"/trilha"); rc != 1 {
		t.Fatal("wrote over an existing folder")
	}
}
