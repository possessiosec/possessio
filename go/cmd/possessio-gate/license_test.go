// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/license"
)

func licEnv(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// BK-LC01, LC32; ST-550, ST-558: token ruim não derruba o gate; URL de renovação ou relatório sem o sync, sim (erro de configuração).
func TestSetupLicense(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "t.jws")
	if err := os.WriteFile(bad, []byte("não é token"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := setupLicense(licEnv(map[string]string{"POSSESSIO_LICENSE_DIR": filepath.Join(dir, "st"), "POSSESSIO_LICENSE_FILE": bad}), nil, nil, nil)
	if err != nil || m == nil {
		t.Fatalf("token ruim derrubou a subida: %v", err)
	}
	if e := m.Evaluate(); e.Status != license.StatusUnregistered || e.Entitled {
		t.Fatalf("estado: %+v", e)
	}
	if _, err := setupLicense(licEnv(map[string]string{"POSSESSIO_USAGE_URL": "https://x.test/usage"}), nil, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "POSSESSIO_SYNC_CONFIG") {
		t.Fatalf("URL sem sync aceita: %v", err)
	}
	if _, err := setupLicense(licEnv(map[string]string{"POSSESSIO_LICENSE_DIR": "rel/dir"}), nil, nil, nil); err == nil {
		t.Fatal("diretório relativo aceito")
	}
	var ref atomic.Pointer[gate.Gate]
	if routeOrigin(&ref)("a") != "" {
		t.Fatal("origem sem gate")
	}
}
