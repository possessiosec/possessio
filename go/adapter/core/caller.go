// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"crypto/tls"
	"crypto/x509"
	"net"
)

// Callers resolve quem chamou o adaptador pelo transporte (BK-X20): com mTLS,
// a folha da cadeia VERIFICADA do chamador (BK-H50); sem TLS, só de loopback, o chamador declarado em Loopback
// (perfil A, o proxy no mesmo namespace de rede). Com TLS o endereço de rede nunca identifica ninguém. É borda só
// quem está em Edge (callers[].edge do gate).
type Callers struct {
	Edge     map[string]bool // id → borda, de gate.Config.Callers
	Loopback string          // chamador declarado para loopback sem TLS; vazio desliga
	// TLS: SAN verificado → chamador (POSSESSIO_GATE_TLS_CALLERS, "spiffe://..." ou "dns:<nome>"). Com o mapa,
	// SAN fora dele não é ninguém; sem o mapa, o id é o primeiro SAN URI ou o CN da folha verificada.
	TLS map[string]string
}

// Resolve devolve o chamador. Sem identidade, Caller{} (não é borda).
func (c Callers) Resolve(remote net.Addr, state *tls.ConnectionState) Caller {
	if state != nil {
		// só a cadeia verificada conta: certificado apresentado e não verificado não identifica ninguém
		if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
			return Caller{}
		}
		id := c.tlsID(state.VerifiedChains[0][0])
		if id == "" {
			return Caller{}
		}
		return Caller{ID: id, Edge: c.Edge[id]}
	}
	if c.Loopback == "" || !loopback(remote) {
		return Caller{}
	}
	return Caller{ID: c.Loopback, Edge: c.Edge[c.Loopback]}
}

func (c Callers) tlsID(leaf *x509.Certificate) string {
	if len(c.TLS) == 0 {
		return Identity(leaf)
	}
	for _, u := range leaf.URIs {
		if id, ok := c.TLS[u.String()]; ok {
			return id
		}
	}
	for _, d := range leaf.DNSNames {
		if id, ok := c.TLS["dns:"+d]; ok {
			return id
		}
	}
	return ""
}

// Identity é o primeiro SAN URI do certificado, ou o CN.
func Identity(c *x509.Certificate) string {
	if len(c.URIs) > 0 {
		return c.URIs[0].String()
	}
	return c.Subject.CommonName
}

func loopback(a net.Addr) bool {
	switch t := a.(type) {
	case *net.TCPAddr:
		return t.IP.IsLoopback()
	case *net.UnixAddr:
		return true // socket Unix: o controle é a permissão do arquivo
	}
	if a == nil {
		return false
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
