// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package attest verifica, do lado do servidor, a atestação de plataforma que o SDK entrega: App Attest da Apple
// (apple-appattest, BK-B16) e Key Attestation do Android (android-key, BK-B17). As raízes vêm só da configuração
// (BK-B18); o clientDataHash é sempre recalculado pelo servidor (BK-B15) e o desafio é de uso único (BK-B14).
// Uma recusa traz só o motivo (Reason), nunca a evidência (BK-B19).
package attest

import (
	"crypto/sha256"
	"errors"
)

// Reason é o motivo estável de uma recusa, com o código da spec.
type Reason string

const (
	Challenge     Reason = "challenge"
	Malformed     Reason = "malformed"
	Format        Reason = "format"
	Chain         Reason = "chain"
	Nonce         Reason = "nonce"
	RPID          Reason = "rpId"
	Counter       Reason = "counter"
	Environment   Reason = "environment"
	KeyID         Reason = "keyId"
	SecurityLevel Reason = "securityLevel"
)

// Reasons são todos os motivos, na ordem da spec.
var Reasons = []Reason{Challenge, Malformed, Format, Chain, Nonce, RPID, Counter, Environment, KeyID, SecurityLevel}

// Error é a atestação recusada. A mensagem traz só o motivo.
type Error struct{ Reason Reason }

func (e *Error) Error() string { return "atestação recusada: " + lower(string(e.Reason)) }

func refuse(r Reason) error { return &Error{Reason: r} }

// ReasonOf devolve o motivo de uma recusa, ou "" se err não é recusa de atestação.
func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

const bindingPrefix = "possessio-attest-v1"

// ClientDataHash é SHA-256("possessio-attest-v1.<challenge>.<jkt>.<spki>") (BK-B8, BK-B15). spkiS256 é o
// base64url(SHA-256(SPKI)) da chave mTLS da sessão, ou "" / "-" sem mTLS. Entradas fora de base64url são recusadas.
func ClientDataHash(challenge, jkt, spkiS256 string) ([]byte, error) {
	spki := spkiS256
	if spki == "" {
		spki = "-"
	}
	if !isB64u(challenge) || !isB64u(jkt) || !(spki == "-" || isB64u(spki)) {
		return nil, errors.New("entradas da atestação devem ser base64url")
	}
	h := sha256.Sum256([]byte(bindingPrefix + "." + challenge + "." + jkt + "." + spki))
	return h[:], nil
}

func isB64u(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func sha(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
