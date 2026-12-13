// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Recursos compartilhados com as ferramentas de autoria do guard (java/guard/src/test/resources).
func resource(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "java", "guard", "src", "test", "resources", name)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func text(t testing.TB, name string) string { return string(resource(t, name)) }

func mustCompile(t testing.TB, json string) *ContractSet {
	t.Helper()
	c, err := CompileContracts([]byte(json))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func orders(t testing.TB, mode string) *ContractSet {
	return mustCompile(t, strings.Replace(text(t, "orders.guard.json"), `"mode": "enforce"`, `"mode": "`+mode+`"`, 1))
}

func ordersPartial(t testing.TB) *ContractSet {
	return mustCompile(t, strings.Replace(text(t, "orders.guard.json"), `"contract_set": "complete"`, `"contract_set": "partial"`, 1))
}

func postOrder(body string) *Request {
	return NewRequest("POST", "/orders").Header("Content-Type", "application/json").BodyString(body)
}

const validOrder = `{"sku":"ABC-1234","quantity":2,"note":null,"buyer_cpf":"52998224725","delivery":"2026-12-01","tags":["gift"]}`

func policy(c *ContractSet, p ...*VirtualPatch) *Policy { return &Policy{Contracts: c, Patches: p} }

type keys struct{ alice, bob, control, mallory *ecdsa.PrivateKey }

func ec() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

var testKeys = keys{ec(), ec(), ec(), ec()}

func (k keys) humans() map[string]*ecdsa.PublicKey {
	return map[string]*ecdsa.PublicKey{"alice": &k.alice.PublicKey, "bob": &k.bob.PublicKey}
}

func (k keys) plane() map[string]*ecdsa.PublicKey {
	return map[string]*ecdsa.PublicKey{"cp-1": &k.control.PublicKey}
}
