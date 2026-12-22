// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Servidor de teste do limite por aplicação (BK-UL01): ext_authz HTTP (/authz/...) que devolve quantos bytes de corpo
// a borda mandou e se ela avisou corte, e destino (/...) que ecoa o tamanho que chegou e o que o ext_authz viu.
package main

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

func serve(addr string, h http.Handler) error {
	s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	return s.ListenAndServe()
}

// authz é o ext_authz: diz nos cabeçalhos quantos bytes de corpo a borda mandou e se avisou corte.
func authz(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	w.Header().Set("x-authz-len", fmt.Sprint(len(b)))
	w.Header().Set("x-authz-partial", r.Header.Get("x-envoy-auth-partial-body"))
	w.WriteHeader(http.StatusOK)
}

// echo é o destino: só números voltam ao cliente, nos cabeçalhos; nada do que ele mandou é ecoado no corpo.
func echo(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	seen, _ := strconv.Atoi(r.Header.Get("x-authz-len"))
	w.Header().Set("x-len", strconv.Itoa(len(b)))
	w.Header().Set("x-authz-seen", strconv.Itoa(seen))
	w.Header().Set("x-authz-partial", strconv.FormatBool(r.Header.Get("x-authz-partial") == "true"))
	w.WriteHeader(http.StatusNoContent)
}

func main() {
	go func() { _ = serve("127.0.0.1:19000", http.HandlerFunc(authz)) }()
	_ = serve("127.0.0.1:19001", http.HandlerFunc(echo))
}
