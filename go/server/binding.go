// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// BindingResult é o vínculo do token que conferiu.
type BindingResult string

const (
	Bearer      BindingResult = "BEARER"
	DPoP        BindingResult = "DPOP"
	MTLS        BindingResult = "MTLS"
	DPoPAndMTLS BindingResult = "DPOP_AND_MTLS"
)

// BindingError — token vinculado usado sem a prova correspondente (401 invalid_token).
type BindingError struct{ Reason string }

func (e *BindingError) Error() string {
	return "vínculo do token não confere: " + strings.ToLower(e.Reason)
}

// Authorization separado em esquema e token.
type Authorization struct{ Scheme, Token string }

var errAuthz = errors.New("Authorization sem esquema e token")

// ParseAuthorization separa o cabeçalho Authorization em esquema e token.
func ParseAuthorization(header string) (Authorization, error) {
	h := owsTrim(header)
	sp := strings.IndexByte(h, ' ')
	if sp <= 0 {
		return Authorization{}, errAuthz
	}
	tok := owsTrim(h[sp+1:])
	if tok == "" {
		return Authorization{}, errAuthz
	}
	return Authorization{h[:sp], tok}, nil
}

func valueOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// CheckTokenBinding confere o cnf do token contra o que a requisição provou (anti-downgrade, BK-S1).
// Ponteiros nulos são ausência.
func CheckTokenBinding(cnf map[string]any, scheme, proofJKT, presentedX5t *string) (BindingResult, error) {
	var jkt, x5t any
	if cnf != nil {
		jkt, x5t = cnf["jkt"], cnf["x5t#S256"]
	}
	if jkt != nil {
		if scheme == nil || strings.ToLower(*scheme) != "dpop" {
			return "", &BindingError{"DOWNGRADE"}
		}
		if proofJKT == nil {
			return "", &BindingError{"MISSING_PROOF"}
		}
		if !constantTimeEquals(valueOf(jkt), *proofJKT) {
			return "", &BindingError{"JKT_MISMATCH"}
		}
	}
	if x5t != nil {
		if presentedX5t == nil {
			return "", &BindingError{"MISSING_CERTIFICATE"}
		}
		if !constantTimeEquals(valueOf(x5t), *presentedX5t) {
			return "", &BindingError{"CERTIFICATE_MISMATCH"}
		}
	}
	switch {
	case jkt != nil && x5t != nil:
		return DPoPAndMTLS, nil
	case jkt != nil:
		return DPoP, nil
	case x5t != nil:
		return MTLS, nil
	}
	return Bearer, nil
}

// DeviceRecord é a entrada do cadastro de aparelhos.
type DeviceRecord struct {
	DeviceID       string
	Subject        string
	RegisteredJKTs []string
	CertificateX5t *string
	Active         bool
}

// DeviceError — o aparelho do cadastro não confere com a requisição.
type DeviceError struct{ Reason string }

func (e *DeviceError) Error() string { return "aparelho não confere: " + strings.ToLower(e.Reason) }

// CheckDevice confere o vínculo ao aparelho (BK-S5).
func CheckDevice(d *DeviceRecord, subject, proofJKT, presentedX5t *string) (*DeviceRecord, error) {
	if d == nil {
		return nil, &DeviceError{"UNKNOWN_DEVICE"}
	}
	if !d.Active {
		return nil, &DeviceError{"REVOKED"}
	}
	if subject == nil || !constantTimeEquals(d.Subject, *subject) {
		return nil, &DeviceError{"USER_MISMATCH"}
	}
	found := false
	if proofJKT != nil {
		for _, k := range d.RegisteredJKTs {
			if constantTimeEquals(k, *proofJKT) {
				found = true
			}
		}
	}
	if !found {
		return nil, &DeviceError{"KEY_NOT_REGISTERED"}
	}
	if presentedX5t != nil {
		if d.CertificateX5t == nil || !constantTimeEquals(*d.CertificateX5t, *presentedX5t) {
			return nil, &DeviceError{"CERTIFICATE_MISMATCH"}
		}
	}
	return d, nil
}

var hex64 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// X5tS256 é base64url(SHA-256(certificado DER)) (RFC 8705 §3.1).
func X5tS256(der []byte) string { return b64(sha256Sum(der)) }

// X5tS256FromHex converte o campo Hash do XFCC.
func X5tS256FromHex(h string) (string, error) {
	if !hex64.MatchString(h) {
		return "", errors.New("hash não é SHA-256 hex")
	}
	b, _ := hex.DecodeString(h)
	return b64(b), nil
}
