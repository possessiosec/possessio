// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"possessiosec.com/possessio/go/internal/der"
)

// MaxCSRLength é o maior CSR aceito, em bytes. Um CSR P-256 do SDK tem uns 200.
const MaxCSRLength = 4096

var (
	p256Algorithm = mustHex("301306072A8648CE3D020106082A8648CE3D030107")
	p384Algorithm = mustHex("301006072A8648CE3D020106052B81040022")
	ecdsaSHA256   = mustHex("300A06082A8648CE3D040302")
	ecdsaSHA384   = mustHex("300A06082A8648CE3D040303")
	version0      = mustHex("020100")
	oidCN         = mustHex("0603550403")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Pkcs10Request é o CSR no formato que os SDKs geram (BK-M4): versão 0, chave P-256 com ecdsa-with-SHA256 ou P-384
// com ecdsa-with-SHA384 (S-0064; o hash acompanha a curva, nunca a mistura),
// atributos vazios, assinatura válida pela própria chave. O subject precisa ser vazio ou ter um só CN (é o
// que o step-ca aceita); o CN só serve para conferir o device_id e nunca é copiado (BK-A12, BK-A34).
type Pkcs10Request struct {
	DER     []byte
	SPKIDER []byte
	// SPKIS256 é base64url(SHA-256(SPKI)), a chave de unicidade do cadastro.
	SPKIS256      string
	PublicKey     *ecdsa.PublicKey
	CommonName    string
	HasCommonName bool
}

func (p *Pkcs10Request) String() string { return "Pkcs10Request[spkiS256=" + p.SPKIS256 + "]" }

// ParsePkcs10 valida e lê o CSR; qualquer desvio vira BAD_CSR. DER estrito.
func ParsePkcs10(b []byte) (*Pkcs10Request, error) {
	bad := refuse(BadCSR)
	if len(b) == 0 || len(b) > MaxCSRLength {
		return nil, bad
	}
	outer, err := der.Read(b)
	if err != nil || outer.Tag != der.Sequence {
		return nil, bad
	}
	parts, err := outer.Children()
	if err != nil || len(parts) != 3 {
		return nil, bad
	}
	info, alg, sig := parts[0], parts[1], parts[2]
	if info.Tag != der.Sequence || sig.Tag != der.BitString {
		return nil, bad
	}
	p384 := bytes.Equal(alg.Encoded, ecdsaSHA384)
	if !p384 && !bytes.Equal(alg.Encoded, ecdsaSHA256) {
		return nil, bad
	}
	keyAlg, pointLen := p256Algorithm, 66
	if p384 {
		keyAlg, pointLen = p384Algorithm, 98
	}
	fields, err := info.Children()
	if err != nil || len(fields) != 4 || !bytes.Equal(fields[0].Encoded, version0) {
		return nil, bad
	}
	subject := fields[1]
	if subject.Tag != der.Sequence {
		return nil, bad
	}
	cn, hasCN, ok := commonName(subject)
	if !ok {
		return nil, bad
	}
	spki := fields[2]
	if spki.Tag != der.Sequence {
		return nil, bad
	}
	sp, err := spki.Children()
	if err != nil || len(sp) != 2 || !bytes.Equal(sp[0].Encoded, keyAlg) || sp[1].Tag != der.BitString {
		return nil, bad
	}
	if point := sp[1].Content; len(point) != pointLen || point[0] != 0 || point[1] != 0x04 { // sem bits sobrando, não comprimido
		return nil, bad
	}
	if attrs := fields[3]; attrs.Tag != 0xA0 || len(attrs.Encoded) != 2 { // [0] vazio
		return nil, bad
	}
	bits := sig.Content
	if len(bits) < 2 || bits[0] != 0 {
		return nil, bad
	}
	k, err := x509.ParsePKIXPublicKey(spki.Encoded)
	if err != nil {
		return nil, bad
	}
	key, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, bad
	}
	var h []byte
	if p384 {
		d := sha512.Sum384(info.Encoded)
		h = d[:]
	} else {
		d := sha256.Sum256(info.Encoded)
		h = d[:]
	}
	if !ecdsa.VerifyASN1(key, h, bits[1:]) {
		return nil, bad
	}
	s := sha256.Sum256(spki.Encoded)
	return &Pkcs10Request{DER: slices.Clone(b), SPKIDER: slices.Clone(spki.Encoded), SPKIS256: base64.RawURLEncoding.EncodeToString(s[:]),
		PublicKey: key, CommonName: cn, HasCommonName: hasCN}, nil
}

// commonName aceita subject vazio, ou um RDN com um único CN em UTF8String ou PrintableString, não vazio e
// UTF-8 válido. ok falso recusa o CSR.
func commonName(subject der.Element) (string, bool, bool) {
	rdns, err := subject.Children()
	if err != nil {
		return "", false, false
	}
	if len(rdns) == 0 {
		return "", false, true
	}
	if len(rdns) != 1 || rdns[0].Tag != der.Set {
		return "", false, false
	}
	atvs, err := rdns[0].Children()
	if err != nil || len(atvs) != 1 || atvs[0].Tag != der.Sequence {
		return "", false, false
	}
	pair, err := atvs[0].Children()
	if err != nil || len(pair) != 2 || !bytes.Equal(pair[0].Encoded, oidCN) {
		return "", false, false
	}
	if t := pair[1].Tag; t != der.UTF8String && t != der.PrintableString {
		return "", false, false
	}
	v := pair[1].Content
	if len(v) == 0 || !utf8.Valid(v) {
		return "", false, false
	}
	return string(v), true, true
}

// BindingHash é SHA-256(desafio ‖ CSR DER) (BK-A18): o clientDataHash do App Attest na matrícula e o
// requestHash do Play Integrity.
func BindingHash(challenge []byte, csr *Pkcs10Request) []byte {
	h := sha256.New()
	h.Write(challenge)
	h.Write(csr.DER)
	return h.Sum(nil)
}

var b64u = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ErrBadBindingInput — entrada do clientDataHash fora de base64url.
var ErrBadBindingInput = errors.New("enroll: entradas da atestação devem ser base64url")

// ClientDataHash é o SHA-256 de "possessio-attest-v1.<desafio>.<jkt>.<spki>" (BK-B8, BK-B15), igual ao
// AttestationBinding do SDK: o servidor o recalcula e nunca o aceita do cliente. spkiS256 é o da chave mTLS,
// ou "-" sem mTLS.
func ClientDataHash(challenge, jkt, spkiS256 string) ([]byte, error) {
	if !b64u.MatchString(challenge) || !b64u.MatchString(jkt) || (spkiS256 != "-" && !b64u.MatchString(spkiS256)) {
		return nil, ErrBadBindingInput
	}
	h := sha256.Sum256([]byte("possessio-attest-v1." + challenge + "." + jkt + "." + spkiS256))
	return h[:], nil
}

// ---- auditoria canônica e encadeada ----

// AuditGenesis é o começo da cadeia de auditoria.
const AuditGenesis = "possessio-audit-genesis"

// javaInstant é o instante ISO-8601 em UTC: fração só quando há, em grupos de 3 dígitos.
func javaInstant(t time.Time) string {
	t = t.UTC()
	base := t.Format("2006-01-02T15:04:05")
	ns := t.Nanosecond()
	switch {
	case ns == 0:
		return base + "Z"
	case ns%1_000_000 == 0:
		return base + t.Format(".000") + "Z"
	case ns%1000 == 0:
		return base + t.Format(".000000") + "Z"
	}
	return base + t.Format(".000000000") + "Z"
}

func lessUTF16(a, b string) int {
	x, y := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	return slices.Compare(x, y)
}

func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte("0123456789abcdef"[r>>4])
			b.WriteByte("0123456789abcdef"[r&0xf])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Canonical é o JSON canônico de um mapa de auditoria: chaves em ordem, só strings.
func Canonical(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, lessUTF16)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(quote(k))
		b.WriteByte(':')
		b.WriteString(quote(m[k]))
	}
	b.WriteByte('}')
	return b.String()
}

func auditLine(e AuditEntry, before, after string) string {
	return strings.Join([]string{javaInstant(e.At), e.Actor, e.Action, e.DeviceID, before, after, e.RequestID}, "\n")
}

func chainHash(prev, line string) string {
	h := sha256.Sum256([]byte(prev + "\n" + line))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// AuditHash é o hash da linha de auditoria encadeada: base64url(SHA-256(prev ‖ "\n" ‖ linha canônica)).
func AuditHash(prev string, e AuditEntry) string {
	return chainHash(prev, auditLine(e, Canonical(e.Before), Canonical(e.After)))
}
