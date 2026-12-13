// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// OCI Vault (protectionMode HSM ou SOFTWARE). Autenticação pela chave de API do usuário de serviço (assinatura HTTP
// "Signature version=1" da OCI, RSA-SHA256), lida de arquivo montado a cada abertura. A versão da chave é fixa;
// versão de origem EXTERNAL (material importado) é recusada.

var ociOCIDRE = regexp.MustCompile(`^ocid1\.[a-z0-9]+\.[a-z0-9-]*\.[a-z0-9-]*\.[a-z0-9]{20,}$`)

type ociSigner struct {
	crypto, mgmt   string // endpoints do cofre
	keyID, version string
	keyName        string // tenancy/user/fingerprint
	apiKey         *rsa.PrivateKey
	client         *http.Client
	now            func() time.Time
	pub            *ecdsa.PublicKey
	protection     string
}

func openOCI(kv map[string]string, o Options) (Signer, error) {
	if err := onlyKeys(kv, "ocikms", "crypto-endpoint", "management-endpoint", "key-id", "key-version-id", "tenancy", "user",
		"fingerprint", "api-key-file", "require-hsm"); err != nil {
		return nil, err
	}
	ce, err := httpsOnly(kv["crypto-endpoint"], "ocikms crypto-endpoint")
	if err != nil {
		return nil, err
	}
	me, err := httpsOnly(kv["management-endpoint"], "ocikms management-endpoint")
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"key-id", "key-version-id", "tenancy", "user"} {
		if !ociOCIDRE.MatchString(kv[k]) {
			return nil, fmt.Errorf("%w: ocikms %s precisa ser um OCID", ErrSpec, k)
		}
	}
	if !regexp.MustCompile(`^([0-9a-f]{2}:){15}[0-9a-f]{2}$`).MatchString(kv["fingerprint"]) || kv["api-key-file"] == "" {
		return nil, fmt.Errorf("%w: ocikms exige fingerprint (aa:bb:...) e api-key-file", ErrSpec)
	}
	key, err := readRSAKey(kv["api-key-file"])
	if err != nil {
		return nil, err
	}
	s := &ociSigner{crypto: "https://" + ce.Host, mgmt: "https://" + me.Host, keyID: kv["key-id"], version: kv["key-version-id"],
		keyName: kv["tenancy"] + "/" + kv["user"] + "/" + kv["fingerprint"], apiKey: key, client: o.HTTPClient, now: o.Now}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var k struct {
		ProtectionMode string `json:"protectionMode"`
		LifecycleState string `json:"lifecycleState"`
		KeyShape       struct {
			Algorithm string `json:"algorithm"`
			CurveID   string `json:"curveId"`
		} `json:"keyShape"`
	}
	if err := s.call(ctx, http.MethodGet, s.mgmt, "/20180608/keys/"+url.PathEscape(s.keyID), nil, &k); err != nil {
		return nil, err
	}
	if k.LifecycleState != "ENABLED" || k.KeyShape.Algorithm != "ECDSA" || k.KeyShape.CurveID != "NIST_P256" {
		return nil, fmt.Errorf("%w: chave do OCI Vault %s/%s/%s, esperado ENABLED/ECDSA/NIST_P256", ErrKey, k.LifecycleState,
			k.KeyShape.Algorithm, k.KeyShape.CurveID)
	}
	var v struct {
		PublicKey      string `json:"publicKey"`
		Origin         string `json:"origin"`
		LifecycleState string `json:"lifecycleState"`
	}
	if err := s.call(ctx, http.MethodGet, s.mgmt, "/20180608/keys/"+url.PathEscape(s.keyID)+"/keyVersions/"+url.PathEscape(s.version), nil, &v); err != nil {
		return nil, err
	}
	if v.Origin != "INTERNAL" {
		return nil, fmt.Errorf("%w: versão com origem %q (material importado); gere a chave dentro do OCI Vault", ErrKey, v.Origin)
	}
	if v.LifecycleState != "ENABLED" {
		return nil, fmt.Errorf("%w: versão %s", ErrKey, v.LifecycleState)
	}
	switch k.ProtectionMode {
	case "HSM":
		s.protection = ProtectionHSM
	case "SOFTWARE":
		s.protection = ProtectionSoftware
	default:
		s.protection = ProtectionExternal
	}
	if err := requireHSM(kv, s.protection); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(v.PublicKey))
	if block == nil {
		return nil, fmt.Errorf("%w: versão sem chave pública", ErrKey)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	if s.pub, err = p256(pub); err != nil {
		return nil, err
	}
	return s, nil
}

func readRSAKey(path string) (*rsa.PrivateKey, error) {
	fh, err := os.Open(filepath.Clean(path)) // chave de API nomeada pelo operador
	if err != nil {
		return nil, fmt.Errorf("%w: api-key-file: %v", ErrSpec, err)
	}
	defer func() { _ = fh.Close() }()
	if st, err := fh.Stat(); err != nil || st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: api-key-file legível por grupo ou outros", ErrKey)
	}
	raw, err := io.ReadAll(io.LimitReader(fh, 16<<10))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%w: api-key-file sem PEM", ErrKey)
	}
	var k any
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("%w: api-key-file PEM %s (cifrado não é aceito; o segredo montado já é a proteção)", ErrKey, block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	r, ok := k.(*rsa.PrivateKey)
	if !ok || r.N.BitLen() < 2048 {
		return nil, fmt.Errorf("%w: chave de API da OCI precisa ser RSA de 2048 bits ou mais", ErrKey)
	}
	return r, nil
}

func (s *ociSigner) KeyID() string            { return Thumbprint(s.pub) }
func (s *ociSigner) Public() *ecdsa.PublicKey { return s.pub }
func (s *ociSigner) Protection() string       { return s.protection }

// sign aplica a assinatura de requisição da OCI (draft-cavage, versão 1).
func (s *ociSigner) sign(req *http.Request, body []byte) error {
	req.Header.Set("Date", s.now().UTC().Format(http.TimeFormat))
	names := []string{"date", "(request-target)", "host"}
	if req.Method == http.MethodPost || req.Method == http.MethodPut {
		h := sha256.Sum256(body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Length", strconv.Itoa(len(body)))
		req.Header.Set("X-Content-Sha256", base64.StdEncoding.EncodeToString(h[:]))
		names = append(names, "content-length", "content-type", "x-content-sha256")
	}
	var b strings.Builder
	for i, n := range names {
		if i > 0 {
			b.WriteByte('\n')
		}
		switch n {
		case "(request-target)":
			b.WriteString(n + ": " + strings.ToLower(req.Method) + " " + req.URL.RequestURI())
		case "host":
			b.WriteString("host: " + req.URL.Host)
		default:
			b.WriteString(n + ": " + req.Header.Get(n))
		}
	}
	h := sha256.Sum256([]byte(b.String()))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.apiKey, crypto.SHA256, h[:])
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", fmt.Sprintf(`Signature version="1",keyId="%s",algorithm="rsa-sha256",headers="%s",signature="%s"`,
		s.keyName, strings.Join(names, " "), base64.StdEncoding.EncodeToString(sig)))
	return nil
}

func (s *ociSigner) call(ctx context.Context, method, base, path string, body, out any) error {
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	if err := s.sign(req, payload); err != nil {
		return err
	}
	return sendJSON(s.client, req, out)
}

func (s *ociSigner) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	if err := checkDigest(d); err != nil {
		return nil, err
	}
	var r struct {
		Signature    string `json:"signature"`
		KeyVersionID string `json:"keyVersionId"`
	}
	body := map[string]string{"keyId": s.keyID, "keyVersionId": s.version, "message": base64.StdEncoding.EncodeToString(d),
		"messageType": "DIGEST", "signingAlgorithm": "ECDSA_SHA_256"}
	if err := s.call(ctx, http.MethodPost, s.crypto, "/20180608/sign", body, &r); err != nil {
		return nil, err
	}
	if r.KeyVersionID != "" && r.KeyVersionID != s.version {
		return nil, fmt.Errorf("%w: assinatura de outra versão", ErrRemote)
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return nil, fmt.Errorf("%w: assinatura do OCI Vault", ErrRemote)
	}
	if len(sig) != 64 {
		if sig, err = rawFromDER(sig); err != nil {
			return nil, err
		}
	}
	return verified(s.pub, d, sig)
}
