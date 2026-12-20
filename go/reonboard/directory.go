// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
)

// HTTPDirectory é o adaptador de diretório por API HTTP (reonboard.md §12 item 5): o gate pergunta pelo login
// canônico e a API do cliente responde com o e-mail cadastrado. Só leitura; sem redirecionamento; prazo e resposta
// limitados; HTTPS com certificado verificado (http só no loopback, para o laboratório).
//
//	POST <url>  {"login":"…"}   Authorization: Bearer <token>
//	200 {"found":true,"email":"…","previousEmail":"…","changedAt":"RFC 3339","disabled":false,"highValue":false}
//	200 {"found":false} ou 404: conta inexistente. Qualquer outra resposta é erro (diretório fora do ar).
type HTTPDirectory struct {
	url    string
	token  string
	client *http.Client
}

// ErrDirectory é a resposta do diretório fora do combinado; nunca traz o login.
var ErrDirectory = errors.New("reonboard: resposta do diretório inválida")

const maxDirectoryBody = 16 << 10

// NewHTTPDirectory monta o adaptador. rootCAs nil = raízes do sistema.
func NewHTTPDirectory(rawURL, token string, timeout time.Duration, rootCAs *x509.CertPool) (*HTTPDirectory, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || timeout <= 0 || !headerSafe(token) {
		return nil, ErrConfig
	}
	switch u.Scheme {
	case "https":
	case "http":
		if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return nil, ErrConfig
		}
	default:
		return nil, ErrConfig
	}
	tr := &http.Transport{TLSClientConfig: pqc.Prefer(&tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12}), Proxy: nil}
	return &HTTPDirectory{url: u.String(), token: token, client: &http.Client{Timeout: timeout, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Lookup implementa Directory.
func (d *HTTPDirectory) Lookup(ctx context.Context, login string) (DirEntry, bool, error) {
	body, err := json.Marshal(struct {
		Login string `json:"login"`
	}{login})
	if err != nil {
		return DirEntry{}, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(body))
	if err != nil {
		return DirEntry{}, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if d.token != "" {
		req.Header.Set("Authorization", "Bearer "+d.token)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return DirEntry{}, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDirectoryBody+1))
	if err != nil {
		return DirEntry{}, false, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return DirEntry{}, false, nil
	}
	if resp.StatusCode != http.StatusOK || len(raw) > maxDirectoryBody {
		return DirEntry{}, false, ErrDirectory
	}
	return parseDirEntry(raw)
}

func parseDirEntry(raw []byte) (DirEntry, bool, error) {
	obj, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return DirEntry{}, false, ErrDirectory
	}
	var e DirEntry
	found := false
	for k, v := range obj {
		ok := true
		switch k {
		case "found":
			found, ok = v.(bool)
		case "email":
			e.Email, ok = v.(string)
		case "previousEmail":
			e.PreviousEmail, ok = v.(string)
		case "disabled":
			e.Disabled, ok = v.(bool)
		case "highValue":
			e.HighValue, ok = v.(bool)
		case "changedAt":
			s, isStr := v.(string)
			ok = isStr
			if isStr && s != "" {
				t, err := time.Parse(time.RFC3339, s)
				ok = err == nil
				e.ChangedAt = t.UTC()
			}
		default:
			ok = false // membro desconhecido: falha fechado (o motor alarma directory_unavailable)
		}
		if !ok {
			return DirEntry{}, false, ErrDirectory
		}
	}
	if !found {
		return DirEntry{}, false, nil
	}
	return e, true, nil
}
