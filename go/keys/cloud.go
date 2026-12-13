// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Destinos de migração (S-0045, BK-KM10..KM19): Google Cloud KMS/Cloud HSM, Azure Key Vault/Managed HSM e OCI Vault,
// além do AWS KMS (awskms.go; CloudHSM entra como armazenamento de chaves personalizado do KMS). Só biblioteca
// padrão, sem SDK. A privada fica no provedor; o processo manda o digest e confere a assinatura com a pública.

// Protection é onde a chave está guardada, como o provedor informa.
const (
	ProtectionHSM      = "hsm"
	ProtectionSoftware = "software" // software do provedor (KMS sem HSM) ou o KMS virtual local
	ProtectionUnknown  = "unknown"  // o provedor não informa pela API usada
	ProtectionKMS      = "kms-fips" // AWS KMS: HSMs FIPS 140-3 do próprio serviço
	ProtectionExternal = "external" // chave externa ao provedor (OCI EXTERNAL)
	ProtectionImported = "imported" // material importado de fora: veio de software, rotacione
)

// ProtectionReporter é implementado pelos Signers que sabem onde a chave está.
type ProtectionReporter interface{ Protection() string }

// ProtectionOf devolve a proteção da chave do Signer.
func ProtectionOf(s Signer) string {
	if IsSoftware(s) {
		return ProtectionSoftware
	}
	if p, ok := s.(ProtectionReporter); ok {
		return p.Protection()
	}
	return ProtectionUnknown
}

func (k *kmsSigner) Protection() string { return ProtectionKMS }

// bearer obtém o token de acesso: de arquivo (sidecar, Vault, federação de identidade), relido a cada chamada,
// ou do serviço de metadados da nuvem (só pelo endereço fixo do provedor), guardado até 1 min antes de vencer.
type bearer struct {
	file    string
	meta    string            // URL do serviço de metadados
	headers map[string]string // cabeçalho obrigatório do serviço de metadados
	client  *http.Client
	now     func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (b *bearer) get(ctx context.Context) (string, error) {
	if b.file != "" {
		t, err := ReadSecret(b.file)
		if err != nil {
			return "", fmt.Errorf("%w: token: %v", ErrRemote, err)
		}
		return t, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.token != "" && b.now().Add(time.Minute).Before(b.expires) {
		return b.token, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.meta, nil)
	if err != nil {
		return "", err
	}
	for k, v := range b.headers {
		req.Header.Set(k, v)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: metadados: %v", ErrRemote, err)
	}
	defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: metadados %d", ErrRemote, resp.StatusCode)
	}
	var r struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"` // número no GCP, texto no Azure
	}
	if err := json.Unmarshal(data, &r); err != nil || r.AccessToken == "" {
		return "", fmt.Errorf("%w: token dos metadados malformado", ErrRemote)
	}
	secs := strings.Trim(string(r.ExpiresIn), `"`)
	d, err := time.ParseDuration(secs + "s")
	if err != nil || d <= 0 {
		d = 5 * time.Minute
	}
	b.token, b.expires = r.AccessToken, b.now().Add(d)
	return b.token, nil
}

// httpsOnly confere que o endereço é https com host.
func httpsOnly(raw, what string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("%w: %s só por https", ErrSpec, what)
	}
	return u, nil
}

// doJSON faz a chamada com o token e decodifica a resposta 200.
func doJSON(ctx context.Context, client *http.Client, method, u string, hdr http.Header, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return sendJSON(client, req, out)
}

// sendJSON envia a requisição pronta e decodifica a resposta 200 (até 1 MiB).
func sendJSON(client *http.Client, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRemote, err)
	}
	defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: leitura da resposta: %v", ErrRemote, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s %d", ErrRemote, req.URL.Host, resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: resposta de %s: %v", ErrRemote, req.URL.Host, err)
	}
	return nil
}

func onlyKeys(kv map[string]string, scheme string, allowed ...string) error {
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	for k := range kv {
		if !ok[k] {
			return fmt.Errorf("%w: %s não conhece %q", ErrSpec, scheme, k)
		}
	}
	return nil
}

func requireHSM(kv map[string]string, got string) error {
	if kv["require-hsm"] == "1" && got != ProtectionHSM {
		return fmt.Errorf("%w: require-hsm=1 e a chave está em %s", ErrKey, got)
	}
	return nil
}
