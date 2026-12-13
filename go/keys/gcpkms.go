// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Google Cloud KMS e Cloud HSM (protectionLevel HSM). A versão da chave é fixa no nome: trocar de versão é uma
// rotação feita pelo operador, nunca automática. Chave EC_SIGN_P256_SHA256; importada (importJob) é recusada.

var (
	gcpEndpoint    = "https://cloudkms.googleapis.com/v1/"
	gcpMetadataURL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
	gcpNameRE      = regexp.MustCompile(`^projects/[a-z0-9-]{6,30}/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63}/cryptoKeyVersions/[0-9]{1,9}$`)
)

type gcpSigner struct {
	name       string
	auth       *bearer
	client     *http.Client
	pub        *ecdsa.PublicKey
	protection string
}

func openGCP(kv map[string]string, o Options) (Signer, error) {
	if err := onlyKeys(kv, "gcpkms", "name", "token-file", "require-hsm"); err != nil {
		return nil, err
	}
	name := kv["name"]
	if !gcpNameRE.MatchString(name) {
		return nil, fmt.Errorf("%w: gcpkms exige name=projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<n>", ErrSpec)
	}
	g := &gcpSigner{name: name, client: o.HTTPClient,
		auth: &bearer{file: kv["token-file"], meta: gcpMetadataURL, headers: map[string]string{"Metadata-Flavor": "Google"}, client: o.HTTPClient, now: o.Now}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var v struct {
		State           string `json:"state"`
		Algorithm       string `json:"algorithm"`
		ProtectionLevel string `json:"protectionLevel"`
		ImportJob       string `json:"importJob"`
	}
	if err := g.call(ctx, http.MethodGet, g.name, nil, &v); err != nil {
		return nil, err
	}
	if v.State != "ENABLED" || v.Algorithm != "EC_SIGN_P256_SHA256" {
		return nil, fmt.Errorf("%w: versão %s/%s, esperado ENABLED/EC_SIGN_P256_SHA256", ErrKey, v.State, v.Algorithm)
	}
	switch {
	case v.ImportJob != "":
		g.protection = ProtectionImported
	case v.ProtectionLevel == "HSM":
		g.protection = ProtectionHSM
	case v.ProtectionLevel == "SOFTWARE":
		g.protection = ProtectionSoftware
	default:
		g.protection = ProtectionExternal
	}
	if g.protection == ProtectionImported {
		return nil, fmt.Errorf("%w: versão importada (importJob): chave que veio de fora não é aceita; gere uma nova no Cloud KMS", ErrKey)
	}
	if err := requireHSM(kv, g.protection); err != nil {
		return nil, err
	}
	var p struct {
		Pem       string `json:"pem"`
		Algorithm string `json:"algorithm"`
	}
	if err := g.call(ctx, http.MethodGet, g.name+"/publicKey", nil, &p); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(p.Pem))
	if block == nil {
		return nil, fmt.Errorf("%w: chave pública do Cloud KMS sem PEM", ErrKey)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	if g.pub, err = p256(pub); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *gcpSigner) KeyID() string            { return Thumbprint(g.pub) }
func (g *gcpSigner) Public() *ecdsa.PublicKey { return g.pub }
func (g *gcpSigner) Protection() string       { return g.protection }

func (g *gcpSigner) call(ctx context.Context, method, path string, body, out any) error {
	tok, err := g.auth.get(ctx)
	if err != nil {
		return err
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+tok)
	return doJSON(ctx, g.client, method, gcpEndpoint+strings.TrimPrefix(path, "/"), hdr, body, out)
}

func (g *gcpSigner) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	if err := checkDigest(d); err != nil {
		return nil, err
	}
	var r struct {
		Signature string `json:"signature"`
		Name      string `json:"name"`
	}
	body := map[string]any{"digest": map[string]string{"sha256": base64.StdEncoding.EncodeToString(d)}}
	if err := g.call(ctx, http.MethodPost, g.name+":asymmetricSign", body, &r); err != nil {
		return nil, err
	}
	if r.Name != "" && r.Name != g.name {
		return nil, fmt.Errorf("%w: assinatura de outra versão (%s)", ErrRemote, r.Name)
	}
	der, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return nil, fmt.Errorf("%w: assinatura do Cloud KMS", ErrRemote)
	}
	raw, err := rawFromDER(der)
	if err != nil {
		return nil, err
	}
	return verified(g.pub, d, raw)
}
