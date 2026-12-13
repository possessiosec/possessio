// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"errors"
	"time"

	platform "possessiosec.com/possessio/go/attest"
)

// PlatformAttestation liga a atestação da chave mTLS instalada (CompleteAttestation) aos verificadores de
// plataforma de go/attest: App Attest (apple-appattest, BK-B16) e Key Attestation (android-key, BK-B17). O
// desafio é da matrícula, que o consome e recalcula o clientDataHash antes de chamar aqui.
//
// No App Attest a chave atestada é a do App Attest, ligada à chave mTLS pelo spki que entra no clientDataHash;
// na Key Attestation a chave atestada é a própria chave mTLS, e AttestedSPKI volta para a matrícula conferir.
// Verificador nil recusa o formato.
type PlatformAttestation struct {
	AppAttest  *platform.AppAttestVerifier
	AndroidKey *platform.AndroidKeyVerifier
}

// VerifyInstalledKey cumpre InstalledKeyAttestationVerifier.
func (p PlatformAttestation) VerifyInstalledKey(e InstalledKeyEvidence, clientDataHash []byte, now time.Time) (InstalledKeyResult, error) {
	if p.AppAttest == nil && p.AndroidKey == nil {
		return InstalledKeyResult{}, errors.New("nenhum verificador de atestação configurado")
	}
	v, err := platform.VerifyHash(p.AppAttest, p.AndroidKey, platform.Evidence{Format: e.Format, Evidence: e.Evidence, KeyID: e.KeyID}, clientDataHash, now)
	if err != nil {
		return InstalledKeyResult{}, err
	}
	r := InstalledKeyResult{Level: Attested}
	if v.AndroidKey != nil {
		r.AttestedSPKI = v.AndroidKey.SPKI
	}
	return r, nil
}

var _ InstalledKeyAttestationVerifier = PlatformAttestation{}

// NoEnrollmentTimeAttestation é o AttestationVerifier de quem só aceita a atestação da chave já instalada
// (CompleteAttestation): toda evidência enviada junto com a matrícula é recusada. Evidência recusada nunca cai
// para o nível reduzido (BK-A10).
type NoEnrollmentTimeAttestation struct{}

// Verify cumpre AttestationVerifier recusando sempre.
func (NoEnrollmentTimeAttestation) Verify(AttestationEvidence, []byte, *Pkcs10Request) (AttestationLevel, error) {
	return "", errors.New("atestação junto com a matrícula não é aceita; use a atestação da chave instalada")
}

var _ AttestationVerifier = NoEnrollmentTimeAttestation{}
