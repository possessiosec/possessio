// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"crypto/x509"
	"errors"
	"time"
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
	roots    map[string]*signingKey
	second   map[string]*signingKey
	algs     map[string]bool // algoritmos aceitos (S-0064): sem signatureAlgs, ES384 e ES256
}

// ErrFloor recusa um piso inválido; o gate não liga o sync com ele.
var ErrFloor = errors.New("cpsync: piso local inválido")

// keys lê a lista de JWK fixados: EC P-256 ou P-384, ou AKP composta, cada um com kid opcional (ignorado; a
// identidade é o thumbprint). Chave de alg fora de algs recusa o piso inteiro.
func keys(v any, algs map[string]bool) (map[string]*signingKey, error) {
	l, ok := v.([]any)
	if v == nil {
		return map[string]*signingKey{}, nil
	}
	if !ok {
		return nil, ErrFloor
	}
	out := map[string]*signingKey{}
	for _, e := range l {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, ErrFloor
		}
		pub := map[string]any{}
		for k, v := range m {
			if k != "kid" {
				pub[k] = v
			}
		}
		k, tp, ok := keyFromJWK(pub, algs)
		if !ok {
			return nil, ErrFloor
		}
		out[tp] = k
	}
	return out, nil
}

// FloorFromJSON lê {"roots":[jwk],"secondSigners":[jwk],"maxGraceSeconds":n,"skewSeconds":n,"signatureAlgs":[alg]};
// org vem do certificado do gate (OrgFromCertificate). signatureAlgs (S-0064, BK-CA08) é a lista de algoritmos
// aceitos, ES384 e ES256 sem o membro; a composta ML-DSA-65 + Ed25519 só entra por ela, e uma lista só com a
// composta recusa toda assinatura clássica (anti-rebaixamento).
func FloorFromJSON(m map[string]any, org string) (*Floor, error) {
	if extra(m, set("roots", "secondSigners", "maxGraceSeconds", "skewSeconds", "underAttackLoosening", "signatureAlgs")) || !orgRe.MatchString(org) {
		return nil, ErrFloor
	}
	f := &Floor{Org: org, MaxGrace: DefaultMaxGrace, Skew: DefaultSkew}
	list := DefaultSignatureAlgs
	if v, has := m["signatureAlgs"]; has {
		l, ok := v.([]any)
		if !ok {
			return nil, ErrFloor
		}
		list = nil
		for _, a := range l {
			s, ok := a.(string)
			if !ok {
				return nil, ErrFloor
			}
			list = append(list, s)
		}
	}
	var ok bool
	if f.algs, ok = checkAlgs(list); !ok {
		return nil, ErrFloor
	}
	var err error
	if f.roots, err = keys(m["roots"], f.algs); err != nil || len(f.roots) == 0 {
		return nil, ErrFloor
	}
	if f.second, err = keys(m["secondSigners"], f.algs); err != nil {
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
	// Afrouxar pede sempre as duas assinaturas, também em paranoia.
	// "two" continua aceito por compatibilidade; "one" pede a exceção que não existe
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
