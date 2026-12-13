// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(t *testing.T, targets map[string]string, headers map[string]string) string {
	t.Helper()
	r := httptest.NewRequest("GET", "/", nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	handler(targets).ServeHTTP(w, r)
	return w.Body.String()
}

// O cabeçalho dispara o comando constante; o texto dele nunca vira comando.
func TestDebugRunsOnlyTheFixedCommand(t *testing.T) {
	out := serve(t, nil, map[string]string{"x-h2-debug": "echo injetado-pelo-pedido"})
	if strings.Contains(out, "injetado-pelo-pedido") {
		t.Fatalf("o pedido virou comando: %q", out)
	}
	if !strings.Contains(out, "exec: ok") || !strings.Contains(out, "uid=") {
		t.Fatalf("o comando fixo não rodou: %q", out)
	}
}

// O callback só vai a um destino do laboratório, escolhido pelo nome; um endereço no cabeçalho não é discado.
func TestCallbackOnlyToLabTargets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- ""
			return
		}
		defer func() { _ = c.Close() }()
		l, _ := bufio.NewReader(c).ReadString('\n')
		got <- l
	}()
	targets := map[string]string{"par": ln.Addr().String()}
	if out := serve(t, targets, map[string]string{"x-h2-callback": ln.Addr().String()}); !strings.Contains(out, "destino desconhecido") {
		t.Fatalf("endereço do pedido aceito: %q", out)
	}
	if out := serve(t, targets, map[string]string{"x-h2-callback": "par"}); !strings.Contains(out, "callback: conectado") {
		t.Fatalf("destino do lab não conectou: %q", out)
	}
	if l := <-got; l != "pwned from edge\n" {
		t.Fatalf("o par recebeu %q", l)
	}
}
