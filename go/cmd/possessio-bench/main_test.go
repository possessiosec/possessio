// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setup cria -dir (0700) e grava tudo com 0600; os contêineres não leem BENCH_DIR direto: o serviço bench-files do
// compose do laboratório copia cada arquivo, pelos mesmos nomes, para o volume do seu leitor.
func TestSetupWritesOwnerOnlyFilesThatBenchFilesDelivers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bench")
	setup(dir)
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("diretório: %v %v", st, err)
	}
	for _, name := range []string{"keys.json", gateConfigFile, deviceSQLFile, jwksFile} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, st, err)
		}
	}
	raw := readUnder(t, dir, gateConfigFile)
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg["token"] == nil {
		t.Fatalf("possessio-gate.json: %v", err)
	}
	sql := readUnder(t, dir, deviceSQLFile)
	if !strings.Contains(string(sql), "INSERT INTO possessio_devices") {
		t.Fatal("SQL do aparelho sem INSERT INTO possessio_devices")
	}
	// o compose entrega exatamente estes nomes, aos uids dos leitores, e não monta BENCH_DIR em gate nem PostgreSQL
	compose, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "lab", "bench", "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c := string(compose)
	for _, want := range []string{
		"install -m 0400 -o 65532 -g 65532 /in/" + gateConfigFile + " /gate/" + gateConfigFile,
		"/in/" + deviceSQLFile + " /pg/" + deviceSQLFile,
		"bench-gate:/etc/possessio:ro",
		"bench-pg:/possessio-bench:ro",
		"install -m 0400 -o 101 -g 101 /in/" + jwksFile + " /envoy/" + jwksFile,
		"bench-envoy:/etc/bench:ro",
	} {
		if !strings.Contains(c, want) {
			t.Fatalf("compose.yaml sem %q", want)
		}
	}
	if n := strings.Count(c, "${BENCH_DIR:?}"); n != 1 {
		t.Fatalf("BENCH_DIR montado %d vezes; só bench-files deve ler o diretório do setup", n)
	}
	include, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "lab", "bench", deviceSQLFile))
	if err != nil || !strings.Contains(string(include), `\i /possessio-bench/`+deviceSQLFile) {
		t.Fatalf("include do SQL do aparelho: %v", err)
	}
	// o que setup grava basta para o resto da ferramenta
	if kf, _, _, jkt := load(dir); kf.Device != "lab-device-1" || !strings.Contains(string(sql), jkt) {
		t.Fatalf("load depois do setup: %+v", kf)
	}
	fixture(dir)
	if st, err := os.Stat(filepath.Join(dir, "fixture.json")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("fixture.json: %v %v", st, err)
	}
}

// Um -dir que já existe é reaproveitado; um último nível que é link simbólico para fora do pai é recusado.
func TestCreateBenchDirStaysUnderParent(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "exists"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := createBenchDir(filepath.Join(base, "exists"))
	_ = r.Close()
	if err := os.Symlink(t.TempDir(), filepath.Join(base, "escape")); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("link simbólico para fora do pai aceito como -dir")
		}
	}()
	createBenchDir(filepath.Join(base, "escape"))
}

// readUnder lê name pela raiz de dir (os.Root): a leitura do teste fica presa ao diretório temporário dele.
func readUnder(t *testing.T, dir, name string) []byte {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
