// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package fetch monta o diretório local de chaves de agentes (S-0058) a partir dos diretórios públicos que cada
// agente publica em /.well-known/http-message-signatures-directory. Roda fora do gate (possessio-agents fetch), só
// para os endereços que o operador aprovou, e nunca no caminho do pedido: o gate só lê o arquivo que sai daqui.
package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/botauth"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// WellKnown é o caminho do diretório de chaves do agente.
const WellKnown = "/.well-known/http-message-signatures-directory"

// MediaType é o tipo do diretório de chaves.
const MediaType = "application/http-message-signatures-directory+json"

// MaxBody é o teto da resposta de cada agente.
const MaxBody = 64 << 10

// Fetcher busca os diretórios. Só HTTPS, sem redirecionamento, sem endereço privado, 5 s por agente.
type Fetcher struct {
	client *http.Client
}

func noRedirect(*http.Request, []*http.Request) error { return errors.New("redirecionamento recusado") }

// publicIP diz se o endereço pode ser buscado: nada de loopback, rede privada, link-local, multicast, CGNAT nem
// não especificado (evita que um endereço aprovado aponte o gate para a rede interna).
func publicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 { // 100.64.0.0/10
		return false
	}
	return true
}

// New monta o buscador com a trava de endereço no próprio dialer (vale para o IP efetivamente conectado).
func New() *Fetcher {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil || !publicIP(net.ParseIP(host)) {
			return fmt.Errorf("endereço %s recusado", host)
		}
		return nil
	}}
	tr := &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxResponseHeaderBytes: 16 << 10, ForceAttemptHTTP2: true}
	return &Fetcher{client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: noRedirect}}
}

func (f *Fetcher) keys(agent string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, agent+WellKnown, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("accept", MediaType+", application/json")
	resp, err := f.client.Do(req) // endereço aprovado pelo operador, só HTTPS, IP público (dialer), sem redirecionamento
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s respondeu %d", agent, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBody {
		return nil, fmt.Errorf("%s: diretório acima de %d bytes", agent, MaxBody)
	}
	m, err := jsonstrict.ParseObject(string(body))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", agent, err)
	}
	list, ok := m["keys"].([]any)
	if !ok || len(list) == 0 || len(list) > botauth.MaxKeysPerAgent {
		return nil, fmt.Errorf("%s: keys ausente, vazio ou com mais de %d chaves", agent, botauth.MaxKeysPerAgent)
	}
	out := make([]string, 0, len(list))
	for _, k := range list {
		km, ok := k.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: chave que não é objeto", agent)
		}
		out = append(out, canonicalJWK(km))
	}
	return out, nil
}

// canonicalJWK reescreve só os campos que o diretório local usa; o resto da chave publicada fica de fora.
func canonicalJWK(m map[string]any) string {
	var parts []string
	for _, k := range []string{"kty", "crv", "x", "y", "kid", "alg", "d"} {
		if s, ok := m[k].(string); ok {
			parts = append(parts, server.Quote(k)+":"+server.Quote(s))
		}
	}
	for _, k := range []string{"nbf", "exp"} {
		if n, ok := m[k].(int64); ok {
			parts = append(parts, fmt.Sprintf("%s:%d", server.Quote(k), n))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// Directory busca cada agente aprovado e devolve o diretório local, já conferido por botauth.ParseDirectory.
// Qualquer falha recusa o arquivo inteiro: o gate segue com o último bom.
func (f *Fetcher) Directory(agents []string) (string, error) {
	var entries []string
	for _, raw := range agents {
		agent, err := botauth.NormalizeAgent(raw)
		if err != nil {
			return "", fmt.Errorf("%q: %w", raw, err)
		}
		keys, err := f.keys(agent)
		if err != nil {
			return "", err
		}
		entries = append(entries, `{"url":`+server.Quote(agent)+`,"keys":[`+strings.Join(keys, ",")+`]}`)
	}
	out := `{"agents":[` + strings.Join(entries, ",") + "]}\n"
	if _, err := botauth.ParseDirectory(out); err != nil {
		return "", err
	}
	return out, nil
}
