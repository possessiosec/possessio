// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"possessiosec.com/possessio/go/internal/der"
	"possessiosec.com/possessio/go/jsonstrict"
)

const (
	// StepCaProvisioner é o nome padrão do provisioner JWK do enrollment.
	StepCaProvisioner = "possessio-enroll"
	// TokenTTL é a vida do token de uso único.
	TokenTTL = 5 * time.Minute
	// maxResponse limita a resposta do step-ca.
	maxResponse = 1 << 20
)

// StepCaTemplate é o template X.509 do step-ca (Go text/template). O subject e os SANs vêm do token, que
// a matrícula monta; o CSR só contribui com a chave pública.
const StepCaTemplate = `{
  "subject": {"commonName": {{ toJson .Subject.CommonName }}},
  "sans": {{ toJson .SANs }},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["clientAuth"],
  "basicConstraints": {"isCA": false}
}`

// ---- JSON de saída com ordem fixa (configuração e token; nunca entrada) ----

// Quote é a string JSON: escapa aspas, barra, \n \r \t e outros controles.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

type kv struct {
	k string
	v any
}

type object []kv

func writeJSON(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case string:
		b.WriteString(Quote(x))
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case int:
		b.WriteString(strconv.Itoa(x))
	case object:
		b.WriteByte('{')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(Quote(e.k))
			b.WriteByte(':')
			writeJSON(b, e.v)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSON(b, e)
		}
		b.WriteByte(']')
	default:
		panic(fmt.Sprintf("pki: valor JSON não suportado %T", v))
	}
}

func jsonString(v any) string {
	var b strings.Builder
	writeJSON(&b, v)
	return b.String()
}

// ---- configuração (StepCaConfig) ----

// GoDuration é a duração no formato do Go que o step-ca lê (792h0m0s), em segundos inteiros.
func GoDuration(d time.Duration) string {
	s := int64(d / time.Second)
	return fmt.Sprintf("%dh%dm%ds", s/3600, s%3600/60, s%60)
}

func p256Coords(key *ecdsa.PublicKey) (string, string, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return "", "", errors.New("pki: a chave do provisioner precisa ser P-256")
	}
	pub, err := key.ECDH()
	if err != nil {
		return "", "", err
	}
	raw := pub.Bytes() // 0x04 || X || Y
	enc := base64.RawURLEncoding
	return enc.EncodeToString(raw[1:33]), enc.EncodeToString(raw[33:]), nil
}

// Thumbprint é o thumbprint RFC 7638 de uma chave P-256, em base64url; vazio se a chave não é P-256.
func Thumbprint(key *ecdsa.PublicKey) string {
	x, y, err := p256Coords(key)
	if err != nil {
		return ""
	}
	h := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func jwkObject(key *ecdsa.PublicKey) object {
	x, y, _ := p256Coords(key)
	return object{{"use", "sig"}, {"kty", "EC"}, {"kid", Thumbprint(key)}, {"crv", "P-256"}, {"alg", "ES256"}, {"x", x}, {"y", y}}
}

// JWK é a JWK pública P-256 com kid = thumbprint RFC 7638, membros em ordem fixa.
func JWK(key *ecdsa.PublicKey) string { return jsonString(jwkObject(key)) }

func provisioner(name string, key *ecdsa.PublicKey, p DeviceProfile) object {
	claims := object{{"minTLSCertDuration", GoDuration(MinLifetime)}, {"maxTLSCertDuration", GoDuration(p.MaxLifetime())},
		{"defaultTLSCertDuration", GoDuration(p.Lifetime())}, {"disableRenewal", true}}
	return object{{"type", "JWK"}, {"name", name}, {"key", jwkObject(key)}, {"claims", claims},
		{"options", object{{"x509", object{{"template", StepCaTemplate}}}}}}
}

// CaJSONFragment é o trecho do ca.json para aparelhos (BK-A12, A13, A20, A23): um único provisioner JWK, só
// com a chave pública do serviço de matrícula; template que ignora o CSR; renovação pelo step-ca
// desligada (BK-A14); CRL da CA desligada, porque o step-ca sempre põe IDP nela e quem publica é o
// BuildCRL. Mescle com root, crt, key/kms, db e address.
func CaJSONFragment(enrollKey *ecdsa.PublicKey, p DeviceProfile) string {
	return jsonString(object{{"authority", object{{"provisioners", []any{provisioner(StepCaProvisioner, enrollKey, p)}}}},
		{"crl", object{{"enabled", false}}}})
}

// ---- cliente (StepCaIssuer) ----

// StepCaIssuer é o DeviceCertificateIssuer do step-ca, por um provisioner JWK reservado ao possessio-enroll
// (BK-A20). Cada chamada leva um token de uso único (ES256, 5 min) assinado pela chave do provisioner, que
// fica no KMS do serviço de matrícula atrás de um crypto.Signer. Use sempre atrás de CheckedIssuer.
type StepCaIssuer struct {
	caURL       string
	provisioner string
	kid         string
	key         crypto.Signer
	profile     DeviceProfile
	http        *http.Client
	clock       func() time.Time
}

// NewStepCaIssuer monta o cliente. caURL é a URL base, sem barra final; http deve confiar só na raiz da CA.
func NewStepCaIssuer(caURL, provisioner string, provisionerPublic *ecdsa.PublicKey, key crypto.Signer, p DeviceProfile,
	client *http.Client, clock func() time.Time) (*StepCaIssuer, error) {
	kid := Thumbprint(provisionerPublic)
	if kid == "" || key == nil || client == nil || clock == nil || provisioner == "" {
		return nil, errors.New("pki: configuração do step-ca incompleta")
	}
	if !strings.HasPrefix(caURL, "https://") && !strings.HasPrefix(caURL, "http://") {
		return nil, errors.New("pki: URL do step-ca inválida")
	}
	return &StepCaIssuer{strings.TrimSuffix(caURL, "/"), provisioner, kid, key, p, client, clock}, nil
}

func (s *StepCaIssuer) claims(subject, path string) (object, error) {
	now := s.clock().Unix()
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return nil, err
	}
	return object{{"iss", s.provisioner}, {"sub", subject}, {"aud", s.caURL + path}, {"iat", now}, {"nbf", now},
		{"exp", now + int64(TokenTTL/time.Second)}, {"jti", hex.EncodeToString(jti)}}, nil
}

func (s *StepCaIssuer) token(claims object) (string, error) {
	enc := base64.RawURLEncoding
	input := enc.EncodeToString([]byte(jsonString(object{{"alg", "ES256"}, {"kid", s.kid}, {"typ", "JWT"}}))) + "." +
		enc.EncodeToString([]byte(jsonString(claims)))
	h := sha256.Sum256([]byte(input))
	sig, err := s.key.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		return "", err
	}
	raw, err := RawSignature(sig)
	if err != nil {
		return "", err
	}
	return input + "." + enc.EncodeToString(raw), nil
}

// RawSignature converte ECDSA DER em R||S de 32 bytes cada (JWS ES256, RFC 7518 §3.4).
func RawSignature(sig []byte) ([]byte, error) {
	seq, err := der.Read(sig)
	if err != nil || seq.Tag != der.Sequence {
		return nil, der.ErrMalformed
	}
	rs, err := seq.Children()
	if err != nil || len(rs) != 2 || rs[0].Tag != der.Integer || rs[1].Tag != der.Integer {
		return nil, der.ErrMalformed
	}
	out := make([]byte, 64)
	for i, e := range rs {
		v := new(big.Int).SetBytes(e.Content).Bytes()
		if len(v) > 32 {
			v = v[len(v)-32:]
		}
		copy(out[i*32+32-len(v):], v)
	}
	return out, nil
}

// Issue implementa DeviceCertificateIssuer.
func (s *StepCaIssuer) Issue(csr []byte, deviceID string, v Validity) (*IssuedCertificate, error) {
	uri, err := s.profile.DeviceURI(deviceID)
	if err != nil {
		return nil, issuanceErr(InvalidRequest, err.Error(), nil)
	}
	claims, err := s.claims(deviceID, "/1.0/sign")
	if err != nil {
		return nil, issuanceErr(CAUnavailable, "sem aleatoriedade para o token", err)
	}
	claims = append(claims, kv{"sans", []any{uri}})
	ott, err := s.token(claims)
	if err != nil {
		return nil, issuanceErr(CAUnavailable, "não assinou o token do provisioner", err)
	}
	resp, err := s.post("/1.0/sign", object{{"csr", EncodePEM("CERTIFICATE REQUEST", csr)}, {"ott", ott},
		{"notBefore", v.NotBefore.UTC().Format(time.RFC3339Nano)}, {"notAfter", v.NotAfter.UTC().Format(time.RFC3339Nano)}})
	if err != nil {
		return nil, err
	}
	bad := func(msg string, cause error) error {
		return issuanceErr(CAUnavailable, "resposta de sign ilegível: "+msg, cause)
	}
	crtPEM, ok := resp["crt"].(string)
	if !ok {
		return nil, bad("sem crt", nil)
	}
	leaf, err := PEMCertificates(crtPEM)
	if err != nil || len(leaf) != 1 {
		return nil, bad("crt precisa ter um certificado", err)
	}
	var chain []*x509.Certificate
	if list, ok := resp["certChain"].([]any); ok {
		for _, o := range list {
			p, ok := o.(string)
			if !ok {
				return nil, bad("certChain", nil)
			}
			cs, err := PEMCertificates(p)
			if err != nil {
				return nil, bad("certChain", err)
			}
			for _, c := range cs {
				if !bytes.Equal(c.Raw, leaf[0].Raw) {
					chain = append(chain, c)
				}
			}
		}
	}
	if ca, ok := resp["ca"].(string); ok && len(chain) == 0 {
		cs, err := PEMCertificates(ca)
		if err != nil {
			return nil, bad("ca", err)
		}
		chain = cs
	}
	return &IssuedCertificate{Certificate: leaf[0], Chain: chain}, nil
}

// Revoke revoga passivamente pelo número de série (decimal no protocolo do step-ca).
func (s *StepCaIssuer) Revoke(serial *big.Int, reason RevocationReason) error {
	if serial == nil || serial.Sign() <= 0 || !reason.Valid() {
		return issuanceErr(InvalidRequest, "série ou motivo inválido", nil)
	}
	claims, err := s.claims(serial.String(), "/1.0/revoke")
	if err != nil {
		return issuanceErr(CAUnavailable, "sem aleatoriedade para o token", err)
	}
	ott, err := s.token(claims)
	if err != nil {
		return issuanceErr(CAUnavailable, "não assinou o token do provisioner", err)
	}
	_, err = s.post("/1.0/revoke", object{{"serial", serial.String()}, {"ott", ott}, {"reasonCode", int64(reason)},
		{"reason", ""}, {"passive", true}})
	return err
}

func (s *StepCaIssuer) post(path string, body object) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.caURL+path, strings.NewReader(jsonString(body)))
	if err != nil {
		return nil, issuanceErr(CAUnavailable, "requisição", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, issuanceErr(CAUnavailable, "CA inacessível", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(b) > maxResponse {
		return nil, issuanceErr(CAUnavailable, "resposta da CA ilegível ou grande demais", err)
	}
	code := resp.StatusCode
	if code >= 400 && code < 500 {
		return nil, issuanceErr(Refused, fmt.Sprintf("a CA recusou %s com %d", path, code), nil)
	}
	if code != 200 && code != 201 {
		return nil, issuanceErr(CAUnavailable, fmt.Sprintf("a CA respondeu %d", code), nil)
	}
	if !utf8.Valid(b) {
		return nil, issuanceErr(CAUnavailable, "resposta da CA não é UTF-8", nil)
	}
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return nil, issuanceErr(CAUnavailable, "resposta da CA não é JSON estrito", err)
	}
	return m, nil
}
