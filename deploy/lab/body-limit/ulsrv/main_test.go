// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

// O ext_authz e o destino contam os bytes de 1 MiB sem cortar e dizem o corte só quando a borda avisa; o corpo do
// cliente nunca volta na resposta.
func TestCountsBytesAndPartial(t *testing.T) {
	body := bytes.Repeat([]byte{0xab}, 1<<20)
	for _, partial := range []string{"", "true"} {
		r := httptest.NewRequest(http.MethodPost, "/authz/up", bytes.NewReader(body))
		r.Header.Set("x-envoy-auth-partial-body", partial)
		w := httptest.NewRecorder()
		authz(w, r)
		if w.Code != http.StatusOK || w.Header().Get("x-authz-len") != "1048576" || w.Header().Get("x-authz-partial") != partial {
			t.Errorf("authz, partial %q: %d %v", partial, w.Code, w.Header())
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/up", bytes.NewReader(body))
	r.Header.Set("x-authz-len", "65536")
	r.Header.Set("x-authz-partial", "true")
	w := httptest.NewRecorder()
	echo(w, r)
	h := w.Header()
	if w.Code != http.StatusNoContent || h.Get("x-len") != "1048576" || h.Get("x-authz-seen") != "65536" || h.Get("x-authz-partial") != "true" || w.Body.Len() != 0 {
		t.Errorf("echo: %d %v %d", w.Code, h, w.Body.Len())
	}
}
