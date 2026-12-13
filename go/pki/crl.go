// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki

import (
	"bytes"
	// SHA-1 só no identificador de chave do RFC 5280 §4.2.1.2 (método 1); não é assinatura.
	"crypto/sha1"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"possessiosec.com/possessio/go/internal/der"
)

// MaxWindow é a janela máxima entre thisUpdate e nextUpdate (BK-A24).
const MaxWindow = 24 * time.Hour

// PublishInterval — publicação mais velha que isto gera aviso (BK-A24).
const PublishInterval = time.Hour

const (
	oidCRLNumber    = "2.5.29.20"
	oidAKI          = "2.5.29.35"
	oidReasonCode   = "2.5.29.21"
	oidIDP          = "2.5.29.28"
	crlSignKeyUsage = x509.KeyUsageCRLSign
)

var (
	// ErrInvalidCRL: janela acima de 24 h, número não positivo, revogação no futuro, série inválida ou
	// emissor sem cRLSign.
	ErrInvalidCRL = errors.New("pki: CRL recusada")
	// ErrCRLSignature: a assinatura falhou ou não confere com o certificado do signer.
	ErrCRLSignature = errors.New("pki: assinatura da CRL")
)

func invalid(msg string) error { return fmt.Errorf("%w: %s", ErrInvalidCRL, msg) }

// BuildCRL é o possessio-crl: monta e assina em DER a CRL de uma intermediária de aparelho, SEM Issuing
// Distribution Point, com a chave da intermediária, pelo CaSigner (BK-A23, BK-A27). Edges baseados em
// BoringSSL recusam todo certificado quando a CRL tem IDP, e o step-ca sempre o põe (crítico); então, com
// ele, a CRL publicada sai daqui. Não guarda estado: o número que só cresce por intermediária é do CRLPublisher
// (publisher.go), que o reserva antes de chamar esta função. Entradas já vencidas em thisUpdate
// saem da lista. A saída é fixada byte a byte pelos vetores de referência, até a
// assinatura (aleatória no ECDSA).
func BuildCRL(signer CaSigner, number *big.Int, thisUpdate, nextUpdate time.Time, entries []RevokedEntry) ([]byte, error) {
	issuer := signer.Certificate()
	if issuer == nil {
		return nil, invalid("signer sem certificado")
	}
	now := thisUpdate.UTC().Truncate(time.Second)
	next := nextUpdate.UTC().Truncate(time.Second)
	if !next.After(now) {
		return nil, invalid("nextUpdate precisa vir depois de thisUpdate")
	}
	if next.Sub(now) > MaxWindow {
		return nil, invalid("nextUpdate - thisUpdate acima de 24 h (BK-A24)")
	}
	if number == nil || number.Sign() <= 0 {
		return nil, invalid("cRLNumber precisa ser positivo")
	}
	if issuer.KeyUsage&crlSignKeyUsage == 0 {
		return nil, invalid("a intermediária não tem keyUsage cRLSign (BK-A27)")
	}
	var kept []RevokedEntry
	for _, e := range entries {
		if e.Serial == nil || e.Serial.Sign() <= 0 {
			return nil, invalid("número de série precisa ser positivo")
		}
		if !e.Reason.Valid() {
			return nil, invalid("motivo de revogação desconhecido")
		}
		if e.RevokedAt.After(now) {
			return nil, invalid("revogação depois de thisUpdate: " + e.Serial.String())
		}
		if e.NotAfter != nil && e.NotAfter.Before(now) {
			continue
		}
		kept = append(kept, e)
	}
	slices.SortStableFunc(kept, func(a, b RevokedEntry) int { return a.Serial.Cmp(b.Serial) })
	alg := signer.Algorithm().algorithmIdentifier()
	thisDER, err := der.Time(now)
	if err != nil {
		return nil, invalid(err.Error())
	}
	nextDER, err := der.Time(next)
	if err != nil {
		return nil, invalid(err.Error())
	}
	tbs := [][]byte{der.IntN(1), alg, issuer.RawSubject, thisDER, nextDER}
	if len(kept) > 0 {
		var revoked [][]byte
		for _, e := range kept {
			at, err := der.Time(e.RevokedAt.UTC().Truncate(time.Second))
			if err != nil {
				return nil, invalid(err.Error())
			}
			if e.Reason == Unspecified {
				revoked = append(revoked, der.Seq(der.Int(e.Serial), at))
			} else {
				reason := der.Seq(der.OID(oidReasonCode), der.Octets(der.Enum(int64(e.Reason))))
				revoked = append(revoked, der.Seq(der.Int(e.Serial), at, der.Seq(reason)))
			}
		}
		tbs = append(tbs, der.Seq(revoked...))
	}
	kid, err := KeyIdentifier(issuer)
	if err != nil {
		return nil, invalid(err.Error())
	}
	num := der.Seq(der.OID(oidCRLNumber), der.Octets(der.Int(number)))
	aki := der.Seq(der.OID(oidAKI), der.Octets(der.Seq(der.Context(0, false, kid))))
	tbs = append(tbs, der.Context(0, true, der.Seq(aki, num)))
	tbsDER := der.Seq(tbs...)
	sig, err := signer.Sign(tbsDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCRLSignature, err)
	}
	crl := der.Seq(tbsDER, alg, der.Bits(sig))
	parsed, err := x509.ParseRevocationList(crl)
	if err != nil {
		return nil, fmt.Errorf("%w: a CRL montada não é lida: %v", ErrCRLSignature, err)
	}
	if err := issuer.CheckSignature(parsed.SignatureAlgorithm, parsed.RawTBSRevocationList, parsed.Signature); err != nil {
		return nil, fmt.Errorf("%w: a chave do signer não é a da intermediária", ErrCRLSignature)
	}
	return crl, nil
}

// KeyIdentifier é o SKI do emissor; sem SKI, o método 1 do RFC 5280 §4.2.1.2.
func KeyIdentifier(issuer *x509.Certificate) ([]byte, error) {
	if len(issuer.SubjectKeyId) > 0 {
		return issuer.SubjectKeyId, nil
	}
	spki, err := der.Read(issuer.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	parts, err := spki.Children()
	if err != nil || len(parts) != 2 {
		return nil, der.ErrMalformed
	}
	bits, err := parts[1].BitStringBytes()
	if err != nil {
		return nil, err
	}
	h := sha1.Sum(bits) // identificador de chave (RFC 5280 método 1), ver o import
	return h[:], nil
}

// InspectCRL confere uma CRL publicada, para o possessio doctor e o monitor do edge (BK-A24, BK-A28). Não
// muda nada; só aponta. trusted são as intermediárias de aparelho confiadas (as duas em sobreposição).
// O emissor é comparado pelos bytes do nome, sem normalizar caixa nem espaços.
func InspectCRL(crl []byte, trusted []*x509.Certificate, now time.Time) []Finding {
	out := []Finding{}
	c, err := x509.ParseRevocationList(crl)
	if err != nil {
		return append(out, errorf("UNPARSEABLE", "a CRL não é DER X.509 legível"))
	}
	var critical []string
	for _, e := range c.Extensions {
		if e.Id.String() == oidIDP {
			out = append(out, errorf("IDP_PRESENT",
				"a CRL tem Issuing Distribution Point; edges baseados em BoringSSL recusam todo certificado (BK-A23)"))
		}
		if e.Critical {
			critical = append(critical, e.Id.String())
		}
	}
	if len(critical) > 0 {
		out = append(out, errorf("CRITICAL_EXTENSION", fmt.Sprintf("a CRL tem extensões críticas %v", critical)))
	}
	var sameName []*x509.Certificate
	for _, t := range trusted {
		if bytes.Equal(t.RawSubject, c.RawIssuer) {
			sameName = append(sameName, t)
		}
	}
	if len(sameName) == 0 {
		out = append(out, errorf("UNKNOWN_ISSUER", "o emissor da CRL não é uma intermediária de aparelho confiada"))
	} else if !slices.ContainsFunc(sameName, func(t *x509.Certificate) bool {
		return t.CheckSignature(c.SignatureAlgorithm, c.RawTBSRevocationList, c.Signature) == nil
	}) {
		out = append(out, errorf("BAD_SIGNATURE", "a assinatura da CRL não confere com a intermediária confiada"))
	}
	if c.NextUpdate.IsZero() {
		return append(out, errorf("NO_NEXT_UPDATE", "CRL sem nextUpdate"))
	}
	this, next := c.ThisUpdate, c.NextUpdate
	if !next.After(now) {
		out = append(out, errorf("EXPIRED", "nextUpdate "+next.UTC().Format(time.RFC3339)+" já passou"))
	} else if next.Sub(now) < PublishInterval {
		out = append(out, warnf("EXPIRING", "menos de 1 h até o nextUpdate"))
	}
	if next.Sub(this) > MaxWindow {
		out = append(out, errorf("WINDOW_TOO_LONG", "nextUpdate - thisUpdate acima de 24 h (BK-A24)"))
	}
	if next.After(now) && now.Sub(this) > PublishInterval {
		out = append(out, warnf("STALE", "CRL publicada há mais de 1 h (BK-A24)"))
	}
	return out
}
