// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"errors"
	"testing"
)

type failing struct{ n int }

func (f *failing) Write(p []byte) (int, error) {
	f.n++
	return 0, errors.New("disco cheio")
}

func TestConsoleEscreveEDevolveZero(t *testing.T) {
	var b bytes.Buffer
	c := New(&b)
	c.Printf("a=%d ", 1)
	c.Print("b ")
	c.Println("c")
	if b.String() != "a=1 b c\n" || c.Err() != nil || Exit(0, c) != 0 {
		t.Fatalf("%q %v", b.String(), c.Err())
	}
}

func TestConsoleComFalhaDeEscritaSaiComErro(t *testing.T) {
	f := &failing{}
	c := New(f)
	c.Println("perdida")
	c.Println("não tenta de novo")
	if c.Err() == nil || f.n != 1 {
		t.Fatalf("err=%v escritas=%d", c.Err(), f.n)
	}
	if Exit(0, New(&bytes.Buffer{}), c) != 1 {
		t.Fatal("saída que falhou precisa virar código 1")
	}
	if Exit(2, c) != 2 {
		t.Fatal("código diferente de zero fica como está")
	}
}
