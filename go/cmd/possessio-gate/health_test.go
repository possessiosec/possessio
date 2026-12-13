// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// BK-E46, ST-34: o listener de saúde responde só /healthz; qualquer outro caminho, inclusive rotas da aplicação e os
// endpoints de decisão, recebe 404 dali, sem passar pelo gate nem chegar ao backend.
func TestHealthListenerNeverProxies(t *testing.T) {
	mux := healthMux()
	for path, want := range map[string]int{
		"/healthz": 200, "/v1/accounts/1": 404, "/v1/check": 404, "/v1/authz/v1/accounts": 404, "/": 404,
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if got := rec.Code; got != want {
			t.Errorf("%s: status %d, esperado %d", path, got, want)
		}
	}
}
