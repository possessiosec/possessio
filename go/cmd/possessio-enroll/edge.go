// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/url"
	"time"
)

// deviceCertHeader leva o certificado do aparelho que a borda validou no TLS do cliente (compose.devices.yaml): PEM
// codificado como URL, o %DOWNSTREAM_PEER_CERT% do Envoy. A borda apaga o que o cliente mandar com este nome antes de
// escrever o dela (apps.sh render, rota possessio_enroll).
const deviceCertHeader = "X-Possessio-Device-Cert"

// maxDeviceCertHeader limita o texto do cabeçalho: folha de até 4 KiB DER (BK-EX10), em PEM e codificada como URL.
const maxDeviceCertHeader = 16 << 10

// behindEdge põe o listener público atrás da borda (BK-CD78): só a borda conecta, com o certificado da CA interna e o
// SPIFFE ID dela, e o certificado do aparelho chega no cabeçalho. O serviço confere de novo esse certificado contra a
// CA de aparelhos, sem confiar só na borda, e a camada HTTP passa a enxergá-lo como se viesse do TLS. Sem cabeçalho,
// o pedido segue sem certificado de aparelho (a matrícula nasce assim).
type behindEdge struct {
	caller  string         // SPIFFE ID da borda
	devices *x509.CertPool // CA de aparelhos
	clock   func() time.Time
	next    http.Handler
}

func refuse(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"edge","reason":"` + reason + `"}`)) // resposta curta: nada a fazer se a conexão caiu
}

func hasURI(c *x509.Certificate, want string) bool {
	for _, u := range c.URIs {
		if u.String() == want {
			return true
		}
	}
	return false
}

func (e behindEdge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 || !hasURI(r.TLS.VerifiedChains[0][0], e.caller) {
		refuse(w, http.StatusForbidden, "caller")
		return
	}
	var raw []string
	for _, v := range r.Header.Values(deviceCertHeader) {
		// vazio ou "-": a borda não viu certificado de cliente; vale como sem certificado, nunca como um
		if v != "" && v != "-" {
			raw = append(raw, v)
		}
	}
	st := tls.ConnectionState{Version: r.TLS.Version, HandshakeComplete: r.TLS.HandshakeComplete, CipherSuite: r.TLS.CipherSuite,
		NegotiatedProtocol: r.TLS.NegotiatedProtocol, ServerName: r.TLS.ServerName}
	switch {
	case len(raw) > 1:
		refuse(w, http.StatusBadRequest, "device_certificate")
		return
	case len(raw) == 1:
		cert, chains, ok := e.verify(raw[0])
		if !ok {
			refuse(w, http.StatusUnauthorized, "device_certificate")
			return
		}
		st.PeerCertificates, st.VerifiedChains = []*x509.Certificate{cert}, chains
	}
	r2 := r.Clone(r.Context())
	r2.Header.Del(deviceCertHeader)
	r2.TLS = &st
	e.next.ServeHTTP(w, r2)
}

func (e behindEdge) verify(v string) (*x509.Certificate, [][]*x509.Certificate, bool) {
	if len(v) > maxDeviceCertHeader {
		return nil, nil, false
	}
	text, err := url.PathUnescape(v)
	if err != nil {
		return nil, nil, false
	}
	b, rest := pem.Decode([]byte(text))
	if b == nil || b.Type != "CERTIFICATE" || len(pemTrim(rest)) != 0 {
		return nil, nil, false
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, nil, false
	}
	chains, err := cert.Verify(x509.VerifyOptions{Roots: e.devices, CurrentTime: e.clock(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return nil, nil, false
	}
	return cert, chains, true
}

// pemTrim tira espaços e quebras que sobram depois do bloco PEM.
func pemTrim(b []byte) []byte {
	for len(b) > 0 && (b[0] == '\n' || b[0] == '\r' || b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

// edgeTLS é o TLS do listener público atrás da borda: TLS 1.3 e certificado de cliente obrigatório, da CA interna.
func edgeTLS(internal *x509.CertPool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: internal}
}
