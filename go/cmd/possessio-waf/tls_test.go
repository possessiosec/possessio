// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/waf"
)

// Envoy → possessio-waf em mTLS (BK-H50, S-0028): o mesmo padrão do ext_authz do gate. Certificado de cliente
// obrigatório, chamador pelo SPIFFE ID verificado, certificado do servidor recarregado quando o SPIRE renova.

type infraCA struct {
	dir  string
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	file string
}

var tlsSerial int64 = 100

func newInfraCA(t *testing.T) *infraCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "infra CA (teste)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	c, _ := x509.ParseCertificate(der)
	ca := &infraCA{dir: t.TempDir(), cert: c, key: key}
	ca.file = filepath.Join(ca.dir, "ca.crt")
	if err := os.WriteFile(ca.file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o400); err != nil {
		t.Fatal(err)
	}
	return ca
}

// issue grava <nome>.crt e <nome>.key (substituindo, como o SPIRE) e devolve os caminhos e o serial.
func (ca *infraCA) issue(t *testing.T, name, spiffe string) (gate.TLSFiles, int64) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSerial++
	u, _ := url.Parse(spiffe)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(tlsSerial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u},
		DNSNames: []string{"waf.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	f := gate.TLSFiles{CA: ca.file, Cert: filepath.Join(ca.dir, name+".crt"), Key: filepath.Join(ca.dir, name+".key")}
	_ = os.Remove(f.Cert)
	_ = os.Remove(f.Key)
	if err := os.WriteFile(f.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE" + " KEY", Bytes: kder}), 0o400); err != nil {
		t.Fatal(err)
	}
	// mtime distinto: a recarga compara o carimbo do arquivo
	later := time.Now().Add(time.Duration(tlsSerial) * time.Second)
	_ = os.Chtimes(f.Cert, later, later)
	_ = os.Chtimes(f.Key, later, later)
	return f, tlsSerial
}

func TestPlainTextOnlyOnLoopback(t *testing.T) {
	if err := planListen("127.0.0.1:9192", tlsFlags{}); err != nil {
		t.Fatalf("loopback sem TLS (laboratório) recusado: %v", err)
	}
	for _, addr := range []string{"0.0.0.0:9192", ":9192", "10.0.0.5:9192", "waf:9192"} {
		if err := planListen(addr, tlsFlags{}); err == nil {
			t.Errorf("%s sem TLS aceito: fora do loopback o WAF só atende em mTLS", addr)
		}
	}
	full := tlsFlags{cert: "c", key: "k", clientCA: "ca", callers: "spiffe://example.org/possessio/envoy"}
	if err := planListen("0.0.0.0:9192", full); err != nil {
		t.Fatalf("mTLS completo recusado: %v", err)
	}
	for name, f := range map[string]tlsFlags{
		"sem chave":           {cert: "c", clientCA: "ca", callers: "spiffe://x/envoy"},
		"sem CA":              {cert: "c", key: "k", callers: "spiffe://x/envoy"},
		"sem chamador":        {cert: "c", key: "k", clientCA: "ca"},
		"chamador não SPIFFE": {cert: "c", key: "k", clientCA: "ca", callers: "envoy"},
	} {
		if err := planListen("0.0.0.0:9192", f); err == nil {
			t.Errorf("%s: aceito", name)
		}
	}
}

func startTLS(t *testing.T, ca *infraCA, server gate.TLSFiles) string {
	t.Helper()
	cfg, err := gate.ServerTLS(server)
	if err != nil {
		t.Fatal(err)
	}
	in, err := waf.NewInspectorWithPatches(waf.Default(waf.ModeMonitor), log.New(io.Discard, "", 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// o grpc.Server do ServeTLS pode já ter fechado o listener; fora isso, erro no Close é falha do teste
	t.Cleanup(func() {
		if err := lis.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	go func() {
		_ = waf.ServeTLS(nil, lis, waf.NewExtProc(in), cfg, map[string]bool{"spiffe://example.org/possessio/envoy": true})
	}()
	return lis.Addr().String()
}

func call(t *testing.T, ca *infraCA, addr string, client *gate.TLSFiles) error {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	tc := &tls.Config{RootCAs: pool, ServerName: "waf.test", MinVersion: tls.VersionTLS12}
	if client != nil {
		pair, err := tls.LoadX509KeyPair(client.Cert, client.Key)
		if err != nil {
			t.Fatal(err)
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		return err
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx)
	if err != nil {
		return err
	}
	err = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{EndOfStream: true, Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
			{Key: ":method", RawValue: []byte("GET")}, {Key: ":path", RawValue: []byte("/v1/accounts")},
			{Key: ":authority", RawValue: []byte("api.example.com")}, {Key: "x-request-id", RawValue: []byte("t-1")}}}}}})
	// Send pode observar o fechamento antes dos trailers de recusa do servidor.
	// Nesse caso, Recv devolve o status gRPC definitivo (por exemplo, PermissionDenied).
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	_, err = st.Recv()
	return err
}

func TestWafOverMutualTLSKnowsEnvoyByItsSPIFFEID(t *testing.T) {
	ca := newInfraCA(t)
	server, _ := ca.issue(t, "waf", "spiffe://example.org/possessio/waf")
	addr := startTLS(t, ca, server)

	envoy, _ := ca.issue(t, "envoy", "spiffe://example.org/possessio/envoy")
	if err := call(t, ca, addr, &envoy); err != nil {
		t.Fatalf("Envoy com SVID declarado recusado: %v", err)
	}
	other, _ := ca.issue(t, "other", "spiffe://example.org/legacy/app")
	if err := call(t, ca, addr, &other); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("SVID não declarado: %v, esperado PermissionDenied", err)
	}
	if err := call(t, ca, addr, nil); err == nil {
		t.Fatal("cliente sem certificado aceito")
	}
}

func TestWafServerCertificateIsReloadedWhenRotated(t *testing.T) {
	ca := newInfraCA(t)
	server, first := ca.issue(t, "waf", "spiffe://example.org/possessio/waf")
	addr := startTLS(t, ca, server)
	envoy, _ := ca.issue(t, "envoy", "spiffe://example.org/possessio/envoy")
	served := func() int64 {
		pool := x509.NewCertPool()
		pool.AddCert(ca.cert)
		pair, _ := tls.LoadX509KeyPair(envoy.Cert, envoy.Key)
		c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "waf.test", NextProtos: []string{"h2"},
			Certificates: []tls.Certificate{pair}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := c.Close(); err != nil {
				t.Error(err)
			}
		}()
		return c.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	}
	if got := served(); got != first {
		t.Fatalf("serial %d, esperado %d", got, first)
	}
	_, rotated := ca.issue(t, "waf", "spiffe://example.org/possessio/waf") // mesmo caminho, par novo
	if got := served(); got != rotated {
		t.Fatalf("certificado renovado não foi recarregado: serial %d, esperado %d", got, rotated)
	}
}
