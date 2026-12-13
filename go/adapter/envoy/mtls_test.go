// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envoy

// Testes do mTLS do ext_authz (BK-H50) que estavam em go/gate/transport_test.go antes de o ext_authz sair do gate
// para o adaptador (S-0023): o chamador é o SAN da cadeia verificada mapeado em POSSESSIO_GATE_TLS_CALLERS, o
// endereço de rede não conta com TLS, e o servidor exige certificado de cliente.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/gate"
)

const pemKeyType = "PRIVATE" + " KEY"

type testPKI struct {
	dir    string
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caFile string
	serial int64
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "possessio infra CA (teste)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	p := &testPKI{dir: t.TempDir(), caCert: cert, caKey: key, serial: 10}
	p.caFile = filepath.Join(p.dir, "ca.crt")
	_ = os.WriteFile(p.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o400)
	return p
}

func (p *testPKI) issue(t *testing.T, name, spiffe string, dns ...string) gate.TLSFiles {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: dns,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if spiffe != "" {
		u, _ := url.Parse(spiffe)
		tpl.URIs = []*url.URL{u}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, p.caCert, &key.PublicKey, p.caKey)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	f := gate.TLSFiles{CA: p.caFile, Cert: filepath.Join(p.dir, name+".crt"), Key: filepath.Join(p.dir, name+".key")}
	_ = os.WriteFile(f.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o400)
	_ = os.WriteFile(f.Key, pem.EncodeToMemory(&pem.Block{Type: pemKeyType, Bytes: kder}), 0o400)
	return f
}

// servidor ext_authz em mTLS com o mapa de chamadores do perfil de produção; o loopback declarado está ligado de
// propósito, para provar que com TLS o endereço não identifica ninguém
func mtlsServer(t *testing.T, p *testPKI, f *fakeGate) string {
	t.Helper()
	cfg, err := gate.ServerTLS(p.issue(t, "gate-server", "spiffe://example.org/possessio/gate", "gate.test"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.MinVersion < tls.VersionTLS12 {
		t.Fatal("servidor do ext_authz sem exigir certificado de cliente")
	}
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	s := &ExtAuthz{Adapter: &core.Adapter{Gate: f}, Callers: core.Callers{Edge: map[string]bool{"edge-envoy": true}, Loopback: "edge-envoy",
		TLS: map[string]string{"spiffe://example.org/possessio/envoy": "edge-envoy"}}}
	go func() { _ = Serve(lis, s, grpc.Creds(credentials.NewTLS(cfg))) }()
	t.Cleanup(func() { _ = lis.Close() })
	return lis.Addr().String()
}

func mtlsCall(t *testing.T, p *testPKI, addr string, client *gate.TLSFiles) (*authv3.CheckResponse, error) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)
	tc := &tls.Config{RootCAs: pool, ServerName: "gate.test", MinVersion: tls.VersionTLS12}
	if client != nil {
		pair, err := tls.LoadX509KeyPair(client.Cert, client.Key)
		if err != nil {
			t.Fatal(err)
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return authv3.NewAuthorizationClient(conn).Check(ctx, check(map[string]string{"x-forwarded-client-cert": "Hash=ab"}, ""))
}

func TestExtAuthzKnowsTheEdgeByItsVerifiedSPIFFEID(t *testing.T) {
	p := newPKI(t)
	f := &fakeGate{d: gate.Decision{Forward: true, Kind: "allow", Status: 200, Mode: "enforce"}}
	addr := mtlsServer(t, p, f)
	envoyCert := p.issue(t, "envoy", "spiffe://example.org/possessio/envoy")
	if _, err := mtlsCall(t, p, addr, &envoyCert); err != nil {
		t.Fatal(err)
	}
	if !f.seen.EdgeCaller || f.seen.Caller != "edge-envoy" {
		t.Fatalf("Envoy com SVID declarado não reconhecido como borda: %+v", f.seen)
	}
	// outro SVID da mesma CA, vindo de 127.0.0.1 com o loopback declarado: com TLS o endereço não conta
	other := p.issue(t, "other", "spiffe://example.org/legacy/app")
	f.seen = nil
	if _, err := mtlsCall(t, p, addr, &other); err != nil {
		t.Fatal(err)
	}
	if f.seen.EdgeCaller || f.seen.Caller != "" || f.seen.Headers["x-forwarded-client-cert"] != nil {
		t.Fatalf("SVID fora do mapa virou chamador ou borda: %+v", f.seen)
	}
}

func TestServeTLSRequiresAClientCertificate(t *testing.T) {
	p := newPKI(t)
	f := &fakeGate{d: gate.Decision{Forward: true, Kind: "allow", Status: 200, Mode: "enforce"}}
	addr := mtlsServer(t, p, f)
	if _, err := mtlsCall(t, p, addr, nil); err == nil || f.seen != nil {
		t.Fatal("chamada sem certificado de cliente aceita")
	}
}

// Certificado apresentado mas sem cadeia verificada (TLS sem verificação de cliente) nunca identifica ninguém.
func TestUnverifiedPeerCertificateIsNobody(t *testing.T) {
	p := newPKI(t)
	files := p.issue(t, "envoy", "spiffe://example.org/possessio/envoy")
	pair, _ := tls.LoadX509KeyPair(files.Cert, files.Key)
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	cs := core.Callers{Edge: map[string]bool{"edge-envoy": true}, TLS: map[string]string{"spiffe://example.org/possessio/envoy": "edge-envoy"}}
	if c := cs.Resolve(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); c.Edge || c.ID != "" {
		t.Fatalf("folha não verificada virou chamador: %+v", c)
	}
	if c := cs.Resolve(nil, &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}); !c.Edge || c.ID != "edge-envoy" {
		t.Fatalf("folha verificada: %+v", c)
	}
	sem := core.Callers{Edge: map[string]bool{"spiffe://example.org/possessio/envoy": true}}
	if c := sem.Resolve(nil, &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}); !c.Edge {
		t.Fatalf("sem mapa, o SAN URI é o id: %+v", c)
	}
}
