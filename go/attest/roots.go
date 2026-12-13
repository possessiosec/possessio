// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
)

// Raízes oficiais de atestação (BK-B18), fixadas pelo SHA-256 do DER. Não há padrão implícito: quem configura
// passa AppleAppAttestationRoot ou GoogleKeyAttestationRoots na configuração do verificador. Uma cópia que não
// bate com o pin não carrega.
//
// Fontes e conferência (2026-12-02): o pin da Apple bate com a cópia baixada de apple.com/certificateauthority
// (Apple_App_Attestation_Root_CA.pem) e com as cópias embutidas em duas bibliotecas independentes de App Attest
// (bas-d/appattest e veehaitch/devicecheck-appattest). Os dois pins do Google batem com a lista publicada em
// android.googleapis.com/attestation/root.
const (
	AppleAppAttestationSHA256 = "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932"
	GoogleRSASHA256           = "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc"
	GoogleECSHA256            = "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0"
)

// AppleAppAttestationRoot é a raiz do App Attest para AppAttestConfig.Roots.
func AppleAppAttestationRoot() (*x509.Certificate, error) {
	return pinned(appleAppAttestationPEM, AppleAppAttestationSHA256)
}

// GoogleKeyAttestationRoots são as raízes atuais do Google para AndroidKeyConfig.Roots.
func GoogleKeyAttestationRoots() ([]*x509.Certificate, error) {
	rsa, err := pinned(googleRSAPEM, GoogleRSASHA256)
	if err != nil {
		return nil, err
	}
	ec, err := pinned(googleECPEM, GoogleECSHA256)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{rsa, ec}, nil
}

// pinned lê um PEM de um certificado só e confere o SHA-256 do DER em tempo constante.
func pinned(text, sha256Hex string) (*x509.Certificate, error) {
	b, rest := pem.Decode([]byte(text))
	if b == nil || b.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("raiz de atestação inválida")
	}
	sum := sha256.Sum256(b.Bytes)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(sha256Hex)) != 1 {
		return nil, errors.New("raiz de atestação não bate com o pin")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, errors.New("raiz de atestação inválida")
	}
	return c, nil
}
