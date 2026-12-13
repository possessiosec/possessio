// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"crypto/ecdsa"
	_ "embed"
	"errors"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// embeddedRoots é a raiz de emissão da Possessio, embutida no binário (BK-LC02). Na árvore de código a lista vem
// vazia: a chave pública de produção entra no build de release depois da cerimônia da raiz, e sem raiz todo token
// é recusado e o gate segue sem registro, protegendo igual (BK-LC01).
//
//go:embed roots.json
var embeddedRoots []byte

// Roots é o conjunto de chaves públicas de emissão, por kid (thumbprint RFC 7638).
type Roots struct{ keys map[string]*ecdsa.PublicKey }

func (r *Roots) key(kid string) *ecdsa.PublicKey {
	if r == nil {
		return nil
	}
	return r.keys[kid]
}

// Len é o número de raízes.
func (r *Roots) Len() int {
	if r == nil {
		return 0
	}
	return len(r.keys)
}

// EmbeddedRoots lê a raiz embutida no binário.
func EmbeddedRoots() (*Roots, error) { return ParseRoots(string(embeddedRoots)) }

// ParseRoots lê {"keys":[JWK EC P-256 com kty, crv, x, y e kid opcional]}; kid, se vier, tem de ser o thumbprint.
func ParseRoots(text string) (*Roots, error) {
	m, err := jsonstrict.ParseObject(text)
	if err != nil || len(m) != 1 {
		return nil, errors.New("license: raízes fora do esquema")
	}
	ks, ok := m["keys"].([]any)
	if !ok || len(ks) > 8 {
		return nil, errors.New("license: raízes fora do esquema")
	}
	r := &Roots{keys: map[string]*ecdsa.PublicKey{}}
	for _, k := range ks {
		jwk, ok := k.(map[string]any)
		if !ok || extra(jwk, map[string]bool{"kty": true, "crv": true, "x": true, "y": true, "kid": true}) {
			return nil, errors.New("license: raiz fora do esquema")
		}
		kid, has := jwk["kid"]
		pub := map[string]any{"kty": jwk["kty"], "crv": jwk["crv"], "x": jwk["x"], "y": jwk["y"]}
		key, err := server.P256PublicKey(pub)
		if err != nil {
			return nil, errors.New("license: raiz não é EC P-256")
		}
		tp, err := server.Thumbprint(pub)
		if err != nil || (has && kid != tp) {
			return nil, errors.New("license: kid da raiz não é o thumbprint")
		}
		r.keys[tp] = key
	}
	return r, nil
}

// RootsOf monta as raízes a partir de chaves já carregadas (testes e ferramentas de emissão).
func RootsOf(keys ...*ecdsa.PublicKey) (*Roots, error) {
	r := &Roots{keys: map[string]*ecdsa.PublicKey{}}
	for _, k := range keys {
		jwk, err := PublicJWK(k)
		if err != nil {
			return nil, err
		}
		tp, err := server.Thumbprint(jwk)
		if err != nil {
			return nil, err
		}
		r.keys[tp] = k
	}
	return r, nil
}
