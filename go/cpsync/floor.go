// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Limites do teto local da janela de tolerância (BK-R13).
const (
	DefaultMaxGrace = 7 * 24 * time.Hour
	MaxMaxGrace     = 30 * 24 * time.Hour
	DefaultSkew     = 300 * time.Second
)

// Floor é o piso local (control-plane-sync §6): fica na configuração do gate, nunca no bundle.
type Floor struct {
	Org      string // da identidade mTLS do gate
	MaxGrace time.Duration
	Skew     time.Duration
	roots    map[string]*ecdsa.PublicKey
	second   map[string]*ecdsa.PublicKey
}

// ErrFloor recusa um piso inválido; o gate não liga o sync com ele.
var ErrFloor = errors.New("cpsync: piso local inválido")

func keys(v any) (map[string]*ecdsa.PublicKey, error) {
	l, ok := v.([]any)
	if v == nil {
		return map[string]*ecdsa.PublicKey{}, nil
	}
	if !ok {
		return nil, ErrFloor
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, e := range l {
		m, ok := e.(map[string]any)
		if !ok || extra(m, set("kty", "crv", "x", "y", "kid")) {
			return nil, ErrFloor
		}
		pub := map[string]any{"kty": m["kty"], "crv": m["crv"], "x": m["x"], "y": m["y"]}
		k, err := server.P256PublicKey(pub)
		if err != nil {
			return nil, ErrFloor
		}
		tp, _ := server.Thumbprint(pub)
		out[tp] = k
	}
	return out, nil
}

// FloorFromJSON lê {"roots":[jwk],"secondSigners":[jwk],"maxGraceSeconds":n,"skewSeconds":n}; org vem do
// certificado do gate (OrgFromCertificate).
func FloorFromJSON(m map[string]any, org string) (*Floor, error) {
	if extra(m, set("roots", "secondSigners", "maxGraceSeconds", "skewSeconds", "underAttackLoosening")) || !orgRe.MatchString(org) {
		return nil, ErrFloor
	}
	f := &Floor{Org: org, MaxGrace: DefaultMaxGrace, Skew: DefaultSkew}
	var err error
	if f.roots, err = keys(m["roots"]); err != nil || len(f.roots) == 0 {
		return nil, ErrFloor
	}
	if f.second, err = keys(m["secondSigners"]); err != nil {
		return nil, ErrFloor
	}
	for k := range f.second {
		if f.roots[k] != nil {
			return nil, ErrFloor // regra de duas partes: a raiz não é também a segunda parte
		}
	}
	if v, has := m["maxGraceSeconds"]; has {
		n, ok := v.(int64)
		if !ok || n < 1 || time.Duration(n)*time.Second > MaxMaxGrace {
			return nil, ErrFloor
		}
		f.MaxGrace = time.Duration(n) * time.Second
	}
	// Afrouxar pede sempre as duas assinaturas, também em paranoia (decisão do mantenedor em 2026-12-07, que
	// substitui a de 2026-11-30). "two" continua aceito por compatibilidade; "one" pede a exceção que não existe
	// mais e o piso é recusado, em vez de ignorado em silêncio.
	if v, has := m["underAttackLoosening"]; has && v != "two" {
		return nil, ErrFloor
	}
	if v, has := m["skewSeconds"]; has {
		n, ok := v.(int64)
		if !ok || n < 0 || n > 3600 {
			return nil, ErrFloor
		}
		f.Skew = time.Duration(n) * time.Second
	}
	return f, nil
}

// OrgFromCertificate tira a organização do certificado de cliente do gate (BK-R10): exatamente um O no subject,
// na regra de org. Nunca de um campo da requisição.
func OrgFromCertificate(c *x509.Certificate) (string, error) {
	if c == nil || len(c.Subject.Organization) != 1 || !orgRe.MatchString(c.Subject.Organization[0]) {
		return "", errors.New("cpsync: certificado do gate sem exatamente uma organização válida no subject")
	}
	return c.Subject.Organization[0], nil
}
