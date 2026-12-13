// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Azure Key Vault (cofre Premium: kty EC-HSM) e Azure Managed HSM (*.managedhsm.azure.net). A versão é fixa na
// referência. Chave exportável é recusada: o destino de uma migração precisa guardar a chave sem deixá-la sair.

var (
	azureIMDS       = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource="
	azureAPIVersion = "7.4"
	azureNameRE     = regexp.MustCompile(`^[A-Za-z0-9-]{1,127}$`)
	azureVersionRE  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

type azureSigner struct {
	base       string // https://<cofre>/keys/<nome>/<versão>
	auth       *bearer
	client     *http.Client
	pub        *ecdsa.PublicKey
	protection string
}

func openAzure(kv map[string]string, o Options) (Signer, error) {
	if err := onlyKeys(kv, "azurekv", "vault", "key", "version", "token-file", "require-hsm", "resource"); err != nil {
		return nil, err
	}
	u, err := httpsOnly(kv["vault"], "azurekv vault")
	if err != nil {
		return nil, err
	}
	if !azureNameRE.MatchString(kv["key"]) || !azureVersionRE.MatchString(kv["version"]) {
		return nil, fmt.Errorf("%w: azurekv exige key=<nome> e version=<32 hex> (versão fixa)", ErrSpec)
	}
	resource := kv["resource"]
	if resource == "" {
		switch {
		case strings.HasSuffix(u.Hostname(), ".managedhsm.azure.net"):
			resource = "https://managedhsm.azure.net"
		case strings.HasSuffix(u.Hostname(), ".vault.azure.net"):
			resource = "https://vault.azure.net"
		default:
			return nil, fmt.Errorf("%w: azurekv fora de *.vault.azure.net ou *.managedhsm.azure.net exige resource=", ErrSpec)
		}
	}
	a := &azureSigner{base: "https://" + u.Host + "/keys/" + url.PathEscape(kv["key"]) + "/" + kv["version"], client: o.HTTPClient,
		auth: &bearer{file: kv["token-file"], meta: azureIMDS + url.QueryEscape(resource), headers: map[string]string{"Metadata": "true"},
			client: o.HTTPClient, now: o.Now}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var r struct {
		Key struct {
			Kty    string   `json:"kty"`
			Crv    string   `json:"crv"`
			X      string   `json:"x"`
			Y      string   `json:"y"`
			KeyOps []string `json:"key_ops"`
		} `json:"key"`
		Attributes struct {
			Enabled    bool `json:"enabled"`
			Exportable bool `json:"exportable"`
		} `json:"attributes"`
	}
	if err := a.call(ctx, http.MethodGet, "", nil, &r); err != nil {
		return nil, err
	}
	if !r.Attributes.Enabled || r.Key.Crv != "P-256" {
		return nil, fmt.Errorf("%w: chave do Key Vault desabilitada ou curva %q, esperado P-256", ErrKey, r.Key.Crv)
	}
	if r.Attributes.Exportable {
		return nil, fmt.Errorf("%w: chave do Key Vault marcada como exportável; crie uma não exportável", ErrKey)
	}
	switch r.Key.Kty {
	case "EC-HSM":
		a.protection = ProtectionHSM
	case "EC":
		a.protection = ProtectionSoftware
	default:
		return nil, fmt.Errorf("%w: tipo %q, esperado EC ou EC-HSM", ErrKey, r.Key.Kty)
	}
	if err := requireHSM(kv, a.protection); err != nil {
		return nil, err
	}
	x, err1 := base64.RawURLEncoding.DecodeString(r.Key.X)
	y, err2 := base64.RawURLEncoding.DecodeString(r.Key.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, fmt.Errorf("%w: coordenadas da chave do Key Vault", ErrKey)
	}
	pub, err := x509.ParsePKIXPublicKey(pkixP256(x, y))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	if a.pub, err = p256(pub); err != nil {
		return nil, err
	}
	return a, nil
}

// pkixP256 monta o SubjectPublicKeyInfo de um ponto P-256 não comprimido (prefixo DER fixo de 26 bytes).
func pkixP256(x, y []byte) []byte {
	prefix := []byte{0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
		0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04}
	return append(append(append([]byte{}, prefix...), x...), y...)
}

func (a *azureSigner) KeyID() string            { return Thumbprint(a.pub) }
func (a *azureSigner) Public() *ecdsa.PublicKey { return a.pub }
func (a *azureSigner) Protection() string       { return a.protection }

func (a *azureSigner) call(ctx context.Context, method, suffix string, body, out any) error {
	tok, err := a.auth.get(ctx)
	if err != nil {
		return err
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+tok)
	return doJSON(ctx, a.client, method, a.base+suffix+"?api-version="+azureAPIVersion, hdr, body, out)
}

func (a *azureSigner) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	if err := checkDigest(d); err != nil {
		return nil, err
	}
	var r struct {
		Value string `json:"value"`
	}
	if err := a.call(ctx, http.MethodPost, "/sign", map[string]string{"alg": "ES256", "value": base64.RawURLEncoding.EncodeToString(d)}, &r); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(r.Value)
	if err != nil {
		return nil, fmt.Errorf("%w: assinatura do Key Vault", ErrRemote)
	}
	return verified(a.pub, d, raw)
}
