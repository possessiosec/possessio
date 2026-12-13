// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package cli é a saída dos comandos do sensor (possessio-sensor, possessio-fence, possessio-pkg).
package cli

import (
	"fmt"
	"io"
)

// Console escreve no terminal e guarda o primeiro erro de escrita. Uma mensagem que não chegou ao
// operador não pode passar por lida: Exit transforma esse erro em código de saída diferente de zero.
type Console struct {
	w   io.Writer
	err error
}

// New devolve o Console de w.
func New(w io.Writer) *Console { return &Console{w: w} }

// Printf é o fmt.Fprintf do console; depois do primeiro erro, não escreve mais nada.
func (c *Console) Printf(format string, a ...interface{}) {
	if c.err == nil {
		_, c.err = fmt.Fprintf(c.w, format, a...)
	}
}

// Println é o fmt.Fprintln do console.
func (c *Console) Println(a ...interface{}) {
	if c.err == nil {
		_, c.err = fmt.Fprintln(c.w, a...)
	}
}

// Print é o fmt.Fprint do console.
func (c *Console) Print(a ...interface{}) {
	if c.err == nil {
		_, c.err = fmt.Fprint(c.w, a...)
	}
}

// Err é o primeiro erro de escrita, ou nil.
func (c *Console) Err() error { return c.err }

// Exit devolve code; se ele era 0 e alguma saída falhou, devolve 1.
func Exit(code int, cs ...*Console) int {
	if code != 0 {
		return code
	}
	for _, c := range cs {
		if c.err != nil {
			return 1
		}
	}
	return 0
}
