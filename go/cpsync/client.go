// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
)

// Fetcher busca o envelope do bundle.
type Fetcher interface {
	Fetch(ctx context.Context) ([]byte, error)
}

// HTTPFetcher puxa o bundle por HTTPS com mTLS (BK-R10): o gate se apresenta com o seu certificado da CA de
// infraestrutura (BK-A26) e confere o servidor contra a CA fixada. A organização vem do certificado do gate; a
// requisição é um GET sem corpo, sem parâmetro e sem cabeçalho que diga a org. Sem redirecionamento, 1 MiB no máximo.
type HTTPFetcher struct {
	url    string
	org    string
	client *http.Client
	// header, quando ligado, acrescenta um cabeçalho a cada GET (o token de licença para o serviço da Possessio,
	// licensing §6); valor vazio não manda nada.
	headerName  string
	headerValue func() string
}

// SetHeader acrescenta o cabeçalho name com o valor de value() a cada GET. Só o serviço do outro lado decide o que
// fazer com ele: o resultado do GET passa pela mesma verificação de sempre.
func (f *HTTPFetcher) SetHeader(name string, value func() string) {
	f.headerName, f.headerValue = name, value
}

// NewHTTPFetcher monta o cliente. serverCAs é a CA de infraestrutura que assina o servidor do control plane.
func NewHTTPFetcher(rawURL string, cert tls.Certificate, serverCAs *x509.CertPool) (*HTTPFetcher, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("cpsync: a URL do control plane precisa ser https://")
	}
	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, err
		}
	}
	org, err := OrgFromCertificate(leaf)
	if err != nil {
		return nil, err
	}
	if serverCAs == nil {
		return nil, errors.New("cpsync: falta a CA do servidor do control plane")
	}
	tr := &http.Transport{
		TLSClientConfig:       pqc.Strict(&tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: serverCAs}),
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		MaxIdleConns:          1,
		IdleConnTimeout:       90 * time.Second,
	}
	return &HTTPFetcher{url: u.String(), org: org, client: &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Org é a organização do certificado do gate.
func (f *HTTPFetcher) Org() string { return f.org }

// Fetch faz o GET.
func (f *HTTPFetcher) Fetch(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("accept", "application/jose+json")
	if f.headerValue != nil {
		if v := f.headerValue(); v != "" {
			req.Header.Set(f.headerName, v)
		}
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cpsync: control plane respondeu %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBundleBytes {
		return nil, errors.New("cpsync: bundle acima de 1 MiB")
	}
	return b, nil
}

// HTTPPusher envia a telemetria agregada (BK-R16) pelo mesmo mTLS. Só é montado com telemetry.enabled.
type HTTPPusher struct {
	url    string
	client *http.Client
}

// NewHTTPPusher monta o envio para rawURL (https://).
func NewHTTPPusher(rawURL string, cert tls.Certificate, serverCAs *x509.CertPool) (*HTTPPusher, error) {
	f, err := NewHTTPFetcher(rawURL, cert, serverCAs)
	if err != nil {
		return nil, err
	}
	return &HTTPPusher{url: f.url, client: f.client}, nil
}

// Push faz o POST do snapshot.
func (p *HTTPPusher) Push(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("cpsync: telemetria respondeu %d", resp.StatusCode)
	}
	return nil
}
