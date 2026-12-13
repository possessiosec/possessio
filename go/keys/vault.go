// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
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
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
)

// vaultSigner usa o Transit do Vault: a privada fica no Vault, o gate manda o digest (prehashed) e recebe r||s
// (marshaling_algorithm=jws). O token vem de arquivo escrito pelo Vault Agent e é relido a cada chamada, então a
// renovação não exige reinício; sem token-file, assume um Vault Agent proxy local com auto-auth.
type vaultSigner struct {
	base      string // https://host:8200/v1/<mount>
	key       string
	tokenFile string
	version   int
	pub       *ecdsa.PublicKey
	client    *http.Client
}

func openVault(kv map[string]string, o Options) (Signer, error) {
	addr, key := kv["addr"], kv["key"]
	u, err := url.Parse(addr)
	if addr == "" || key == "" || err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: vault-transit exige addr e key", ErrSpec)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%w: vault-transit só por https (BK-H50)", ErrSpec)
	}
	mount := kv["mount"]
	if mount == "" {
		mount = "transit"
	}
	client := o.HTTPClient
	if ca := kv["ca-file"]; ca != "" {
		pemBytes, err := os.ReadFile(filepath.Clean(ca)) // ca-file da especificação do operador
		if err != nil {
			return nil, fmt.Errorf("%w: ca-file: %v", ErrSpec, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("%w: ca-file sem certificado", ErrSpec)
		}
		client = &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
			TLSClientConfig: pqc.Prefer(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})}} // Vault é de terceiro (BK-PQ05)
	}
	v := &vaultSigner{base: strings.TrimRight(addr, "/") + "/v1/" + url.PathEscape(mount), key: key, tokenFile: kv["token-file"], client: client}
	if s := kv["version"]; s != "" {
		if v.version, err = strconv.Atoi(s); err != nil || v.version < 1 {
			return nil, fmt.Errorf("%w: version", ErrSpec)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := v.loadPublic(ctx); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *vaultSigner) KeyID() string            { return Thumbprint(v.pub) }
func (v *vaultSigner) Public() *ecdsa.PublicKey { return v.pub }

func (v *vaultSigner) call(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.base+path, rd)
	if err != nil {
		return err
	}
	if v.tokenFile != "" {
		tok, err := ReadSecret(v.tokenFile)
		if err != nil {
			return fmt.Errorf("%w: token do Vault: %v", ErrRemote, err)
		}
		req.Header.Set("X-Vault-Token", tok)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRemote, err)
	}
	defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: leitura da resposta: %v", ErrRemote, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: Vault %d", ErrRemote, resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: resposta do Vault: %v", ErrRemote, err)
	}
	return nil
}

func (v *vaultSigner) loadPublic(ctx context.Context) error {
	var r struct {
		Data struct {
			Type          string                    `json:"type"`
			LatestVersion int                       `json:"latest_version"`
			Keys          map[string]map[string]any `json:"keys"`
		} `json:"data"`
	}
	if err := v.call(ctx, http.MethodGet, "/keys/"+url.PathEscape(v.key), nil, &r); err != nil {
		return err
	}
	if r.Data.Type != "ecdsa-p256" {
		return fmt.Errorf("%w: chave do Transit %q, esperado ecdsa-p256", ErrKey, r.Data.Type)
	}
	if v.version == 0 {
		v.version = r.Data.LatestVersion
	}
	pemKey, _ := r.Data.Keys[strconv.Itoa(v.version)]["public_key"].(string)
	block, _ := pem.Decode([]byte(pemKey))
	if block == nil {
		return fmt.Errorf("%w: versão %d sem chave pública", ErrKey, v.version)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKey, err)
	}
	v.pub, err = p256(pub)
	return err
}

func (v *vaultSigner) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	if err := checkDigest(d); err != nil {
		return nil, err
	}
	var r struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	body := map[string]any{"input": base64.StdEncoding.EncodeToString(d), "prehashed": true,
		"marshaling_algorithm": "jws", "key_version": v.version}
	if err := v.call(ctx, http.MethodPost, "/sign/"+url.PathEscape(v.key)+"/sha2-256", body, &r); err != nil {
		return nil, err
	}
	parts := strings.Split(r.Data.Signature, ":")
	if len(parts) != 3 || parts[0] != "vault" {
		return nil, fmt.Errorf("%w: assinatura do Vault malformada", ErrRemote)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: assinatura do Vault malformada", ErrRemote)
	}
	return verified(v.pub, d, sig)
}
