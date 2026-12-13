// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessiosec.com/possessio/go/ssf"
)

// BK-SSF06
func TestSSFOffWithoutConfig(t *testing.T) {
	tr, err := sharedSignals(func(string) (string, bool) { return "", false }, true, time.Now)
	if err != nil || tr != nil {
		t.Fatalf("%v %v", tr, err)
	}
}

// BK-SSF06, BK-SSF07; ST-831
func TestSSFLoadsConfigTokenAndServesMetadata(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "idp.token")
	_ = os.WriteFile(tok, []byte("Bearer segredo\n"), 0o600)
	cfgPath := filepath.Join(dir, "ssf.json")
	_ = os.WriteFile(cfgPath, []byte(`{"issuer":"https://enroll.example.com","subjectIssuer":"https://idp.example.com",
		"receivers":[{"url":"https://idp.example.com/ssf","audience":"https://idp.example.com","authorizationFile":"`+tok+`"}]}`), 0o600)
	env := map[string]string{"POSSESSIO_SSF_CONFIG": cfgPath, "POSSESSIO_SSF_KEY": "generate"}
	tr, err := sharedSignals(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, true, time.Now)
	if err != nil || tr == nil {
		t.Fatalf("%v", err)
	}
	if got := tr.ReceiverAuthorization(0); got != "Bearer segredo" {
		t.Fatalf("%q", got)
	}
	h := withSSF(tr, http.NotFoundHandler())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", ssf.WellKnown, nil))
	if rec.Code != 200 {
		t.Fatalf("metadados: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/devices", nil))
	if rec.Code != 404 {
		t.Fatalf("o resto não foi para a API: %d", rec.Code)
	}
}

// BK-SSF06
func TestSSFGenerateKeyOnlyInLab(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ssf.json")
	_ = os.WriteFile(cfgPath, []byte(`{"issuer":"https://enroll.example.com","subjectIssuer":"https://idp.example.com",
		"receivers":[{"url":"https://idp.example.com/ssf","audience":"https://idp.example.com"}]}`), 0o600)
	env := map[string]string{"POSSESSIO_SSF_CONFIG": cfgPath, "POSSESSIO_SSF_KEY": "generate"}
	if _, err := sharedSignals(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, false, time.Now); err == nil {
		t.Fatal("chave gerada fora do laboratório")
	}
	delete(env, "POSSESSIO_SSF_KEY")
	if _, err := sharedSignals(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, true, time.Now); err == nil {
		t.Fatal("subiu sem chave")
	}
}
