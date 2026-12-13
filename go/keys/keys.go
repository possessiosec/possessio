// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package keys é a chave de assinatura plugável do gate (BK-H40): a asserção Possessio-Context é assinada por um
// Signer que pode viver em arquivo (laboratório), no AWS KMS ou no Vault Transit. Em produção a privada nunca está
// no processo. Segredos que não são chaves (senhas de Redis e PostgreSQL) vêm de arquivo montado (BK-H41).
//
// Referência (variável POSSESSIO_GATE_ASSERTION_KEY), no formato esquema:chave=valor;chave=valor:
//
//	generate                                         chave efêmera, só laboratório
//	file:/run/secrets/gate-assertion.key             PKCS#8 ou SEC1 PEM, P-256, só laboratório
//	awskms:key-id=<id|arn|alias>;region=<r>[;endpoint=https://...][;credentials-file=<json>]
//	       [;credentials-uri=<url>;credentials-token-file=<arquivo>]
//	vault-transit:addr=https://...;key=<nome>[;mount=transit][;token-file=<arquivo>][;ca-file=<pem>][;version=<n>]
//	softkms:file=<arquivo cifrado>;passphrase-file=<arquivo>[;risk=<aceite.json>][;purpose=<uso>]
//	                                                 KMS virtual em software (S-0045): fora do laboratório exige aceite de risco
//	gcpkms:name=projects/.../cryptoKeyVersions/<n>[;token-file=<arquivo>][;require-hsm=1]
//	azurekv:vault=https://<cofre>.vault.azure.net|https://<hsm>.managedhsm.azure.net;key=<nome>;version=<v>
//	       [;token-file=<arquivo>][;require-hsm=1]
//	ocikms:crypto-endpoint=https://...;management-endpoint=https://...;key-id=<ocid>;key-version-id=<ocid>
//	       ;tenancy=<ocid>;user=<ocid>;fingerprint=<aa:bb..>;api-key-file=<pem>[;require-hsm=1]
//	pkcs11:...                                       recusado: exige cgo, fora do binário estático
//
// Só a biblioteca padrão.
package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Signer assina um digest SHA-256 com ECDSA P-256 e devolve r||s (64 bytes, o formato do JWS ES256).
type Signer interface {
	KeyID() string
	Public() *ecdsa.PublicKey
	SignDigest(ctx context.Context, digest []byte) ([]byte, error)
}

// Options da abertura.
type Options struct {
	Lab        bool         // aceita generate e file:
	HTTPClient *http.Client // para KMS e Vault (padrão: TLS do sistema, timeout de 2 s)
	Now        func() time.Time
}

var (
	ErrSpec        = errors.New("keys: referência de chave inválida")
	ErrKey         = errors.New("keys: chave inválida")
	ErrLabOnly     = errors.New("keys: chave local só no laboratório (BK-H40: produção usa HSM ou KMS)")
	ErrUnsupported = errors.New("keys: PKCS#11 exige cgo e não está neste binário estático; use awskms ou vault-transit")
	ErrRemote      = errors.New("keys: KMS recusou ou não respondeu")
)

// Open interpreta a referência e devolve o Signer pronto (a chave pública já lida do KMS).
func Open(spec string, o Options) (Signer, error) {
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 2 * time.Second}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if spec == "generate" {
		if !o.Lab {
			return nil, ErrLabOnly
		}
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return &localSigner{priv: priv}, nil
	}
	scheme, kv, err := parseSpec(spec)
	if err != nil {
		return nil, err
	}
	switch scheme {
	case "file":
		if !o.Lab {
			return nil, ErrLabOnly
		}
		return openFile(kv[""])
	case "awskms":
		return openAWSKMS(kv, o)
	case "vault-transit":
		return openVault(kv, o)
	case "softkms":
		return openSoft(kv, o)
	case "gcpkms":
		return openGCP(kv, o)
	case "azurekv":
		return openAzure(kv, o)
	case "ocikms":
		return openOCI(kv, o)
	case "pkcs11":
		return nil, ErrUnsupported
	}
	return nil, fmt.Errorf("%w: esquema %q", ErrSpec, scheme)
}

// parseSpec separa "esquema:k=v;k=v" (ou "file:/caminho", com o caminho na chave vazia).
func parseSpec(spec string) (string, map[string]string, error) {
	scheme, rest, ok := strings.Cut(spec, ":")
	if !ok || scheme == "" || rest == "" {
		return "", nil, ErrSpec
	}
	kv := map[string]string{}
	if scheme == "file" {
		kv[""] = rest
		return scheme, kv, nil
	}
	for _, part := range strings.Split(rest, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || k == "" || v == "" {
			return "", nil, fmt.Errorf("%w: %q", ErrSpec, part)
		}
		if _, dup := kv[k]; dup {
			return "", nil, fmt.Errorf("%w: %s repetido", ErrSpec, k)
		}
		kv[k] = v
	}
	return scheme, kv, nil
}

// Thumbprint é o JWK Thumbprint SHA-256 (RFC 7638) de uma chave P-256: o kid da asserção.
// pub é sempre P-256 conferida na carga (p256, localSigner); fora disso devolve "" e nunca vira kid válido.
func Thumbprint(pub *ecdsa.PublicKey) string {
	raw, err := pub.Bytes() // ponto não comprimido: 0x04 || X || Y
	if err != nil || len(raw) != 65 {
		return ""
	}
	x, y := raw[1:33], raw[33:]
	enc := base64.RawURLEncoding.EncodeToString
	h := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + enc(x) + `","y":"` + enc(y) + `"}`))
	return enc(h[:])
}

func checkDigest(d []byte) error {
	if len(d) != sha256.Size {
		return fmt.Errorf("%w: digest de %d bytes, esperado SHA-256", ErrKey, len(d))
	}
	return nil
}

// rawFromDER converte ECDSA-Sig-Value (ASN.1) em r||s.
func rawFromDER(der []byte) ([]byte, error) {
	var v struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &v)
	if err != nil || len(rest) != 0 || v.R == nil || v.S == nil || v.R.Sign() <= 0 || v.S.Sign() <= 0 ||
		v.R.BitLen() > 256 || v.S.BitLen() > 256 {
		return nil, fmt.Errorf("%w: assinatura DER malformada", ErrRemote)
	}
	out := make([]byte, 64)
	v.R.FillBytes(out[:32])
	v.S.FillBytes(out[32:])
	return out, nil
}

// verified confere a assinatura remota com a pública antes de usá-la: chave trocada no KMS não vira asserção.
func verified(pub *ecdsa.PublicKey, digest, sig []byte) ([]byte, error) {
	if len(sig) != 64 || !ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, fmt.Errorf("%w: assinatura não confere com a chave pública", ErrRemote)
	}
	return sig, nil
}

func p256(pub any) (*ecdsa.PublicKey, error) {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: só ECDSA P-256 (ES256)", ErrKey)
	}
	return k, nil
}

// ---------------------------------------------------------------- local (laboratório)

type localSigner struct{ priv *ecdsa.PrivateKey }

func (l *localSigner) KeyID() string              { return Thumbprint(&l.priv.PublicKey) }
func (l *localSigner) Public() *ecdsa.PublicKey   { return &l.priv.PublicKey }
func (l *localSigner) Private() *ecdsa.PrivateKey { return l.priv }

func (l *localSigner) SignDigest(_ context.Context, d []byte) ([]byte, error) {
	if err := checkDigest(d); err != nil {
		return nil, err
	}
	r, s, err := ecdsa.Sign(rand.Reader, l.priv, d)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

func openFile(path string) (Signer, error) {
	if path == "" {
		return nil, ErrSpec
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // arquivo de chave nomeado na especificação do operador (file:...)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%w: sem PEM", ErrKey)
	}
	var key any
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("%w: PEM %s", ErrKey, block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	priv, ok := key.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: só ECDSA P-256 (ES256)", ErrKey)
	}
	return &localSigner{priv: priv}, nil
}

// ---------------------------------------------------------------- segredos em arquivo

const maxSecret = 64 << 10

// ReadSecret lê um segredo de arquivo montado (/run/secrets, Vault Agent, External Secrets), sem o \n final.
// Vazio, ausente ou acima de 64 KiB é erro: segredo nunca vem de variável de ambiente (BK-H41).
func ReadSecret(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path)) // arquivo montado que o operador nomeia na configuração
	if err != nil {
		return "", fmt.Errorf("segredo %s: %w", path, err)
	}
	defer func() { _ = f.Close() }() // só leitura
	b, err := io.ReadAll(io.LimitReader(f, maxSecret+1))
	if err != nil {
		return "", fmt.Errorf("segredo %s: %w", path, err)
	}
	if len(b) > maxSecret {
		return "", fmt.Errorf("segredo %s acima de 64 KiB", path)
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" {
		return "", fmt.Errorf("segredo %s vazio", path)
	}
	return s, nil
}
