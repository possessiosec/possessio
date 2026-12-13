// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"time"
)

var keyDescriptionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

const rootOfTrustTag = 704

// AndroidSecurityLevel é o attestationSecurityLevel da extensão.
type AndroidSecurityLevel string

const (
	Software           AndroidSecurityLevel = "SOFTWARE"
	TrustedEnvironment AndroidSecurityLevel = "TRUSTED_ENVIRONMENT"
	StrongBox          AndroidSecurityLevel = "STRONG_BOX"
)

// VerifiedBootState é o RootOfTrust.verifiedBootState.
type VerifiedBootState string

const (
	BootVerified   VerifiedBootState = "VERIFIED"
	BootSelfSigned VerifiedBootState = "SELF_SIGNED"
	BootUnverified VerifiedBootState = "UNVERIFIED"
	BootFailed     VerifiedBootState = "FAILED"
)

var bootStates = []VerifiedBootState{BootVerified, BootSelfSigned, BootUnverified, BootFailed}

// AndroidKeyConfig configura o verificador. Em produção, Roots é GoogleKeyAttestationRoots e AllowSoftware fica
// desligado (só emuladores e testes).
type AndroidKeyConfig struct {
	Roots         []*x509.Certificate
	AllowSoftware bool
}

// AndroidKeyResult é a Key Attestation aceita (BK-B17). VerifiedBootState vazio e DeviceLocked nil quando a
// cadeia não traz RootOfTrust.
type AndroidKeyResult struct {
	SecurityLevel      AndroidSecurityLevel
	PublicKey          crypto.PublicKey
	SPKI               []byte // SubjectPublicKeyInfo DER da chave atestada
	AttestationVersion int
	VerifiedBootState  VerifiedBootState
	DeviceLocked       *bool
}

// AndroidKeyVerifier verifica android-key (BK-B17). Não consulta a lista de revogação do Google: quem implanta
// confere (ST-216).
type AndroidKeyVerifier struct {
	cfg     AndroidKeyConfig
	anchors *anchors
}

// NewAndroidKeyVerifier valida a configuração.
func NewAndroidKeyVerifier(c AndroidKeyConfig) (*AndroidKeyVerifier, error) {
	a, err := newAnchors(c.Roots)
	if err != nil {
		return nil, err
	}
	return &AndroidKeyVerifier{cfg: c, anchors: a}, nil
}

// Verify confere a cadeia devolvida pelo Keystore (folha primeiro); clientDataHash é o hash recalculado pelo
// servidor (BK-B15), usado como attestationChallenge.
func (v *AndroidKeyVerifier) Verify(chain [][]byte, clientDataHash []byte, now time.Time) (*AndroidKeyResult, error) {
	if len(clientDataHash) != 32 {
		return nil, errClientDataHash
	}
	certs, err := parseChain(chain)
	if err != nil {
		return nil, err
	}
	if err := v.anchors.verify(certs, now); err != nil {
		return nil, err
	}
	leaf := certs[0]
	var ext []byte
	for _, e := range leaf.Extensions {
		if e.Id.Equal(keyDescriptionOID) {
			ext = e.Value
			break
		}
	}
	if ext == nil {
		return nil, refuse(Malformed)
	}
	r := &AndroidKeyResult{PublicKey: leaf.PublicKey, SPKI: append([]byte(nil), leaf.RawSubjectPublicKeyInfo...)}
	desc, err := derOne(ext)
	if err != nil || !desc.is(derUniversal, 16) {
		return nil, refuse(Malformed)
	}
	f, err := desc.children()
	if err != nil || len(f) < 8 || !f[0].is(derUniversal, 2) || !f[1].is(derUniversal, 10) || !f[4].is(derUniversal, 4) ||
		!f[6].is(derUniversal, 16) || !f[7].is(derUniversal, 16) {
		return nil, refuse(Malformed)
	}
	version, err := f[0].integer()
	if err != nil || version < -1<<31 || version > 1<<31-1 {
		return nil, refuse(Malformed)
	}
	r.AttestationVersion = int(version)
	level, err := f[1].integer()
	if err != nil {
		return nil, refuse(Malformed)
	}
	switch level {
	case 0:
		r.SecurityLevel = Software
	case 1:
		r.SecurityLevel = TrustedEnvironment
	case 2:
		r.SecurityLevel = StrongBox
	default:
		return nil, refuse(Malformed)
	}
	if subtle.ConstantTimeCompare(f[4].content, clientDataHash) != 1 {
		return nil, refuse(Nonce)
	}
	if r.SecurityLevel == Software && !v.cfg.AllowSoftware {
		return nil, refuse(SecurityLevel)
	}
	rot, err := findRootOfTrust(f[7])
	if err == nil && rot == nil {
		rot, err = findRootOfTrust(f[6])
	}
	if err != nil {
		return nil, refuse(Malformed)
	}
	if rot != nil {
		seq, err := derOne(rot.content)
		if err != nil || !seq.is(derUniversal, 16) {
			return nil, refuse(Malformed)
		}
		rf, err := seq.children()
		if err != nil || len(rf) < 3 || !rf[1].is(derUniversal, 1) || !rf[2].is(derUniversal, 10) || len(rf[1].content) != 1 {
			return nil, refuse(Malformed)
		}
		locked := rf[1].content[0] != 0
		s, err := rf[2].integer()
		if err != nil || s < 0 || s >= int64(len(bootStates)) {
			return nil, refuse(Malformed)
		}
		r.DeviceLocked, r.VerifiedBootState = &locked, bootStates[s]
	}
	return r, nil
}

func findRootOfTrust(list derElement) (*derElement, error) {
	kids, err := list.children()
	if err != nil {
		return nil, err
	}
	for i := range kids {
		if kids[i].is(derContext, rootOfTrustTag) && kids[i].constructed {
			return &kids[i], nil
		}
	}
	return nil, nil
}
