// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
)

func envOf(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// production devolve um ambiente de produção completo (arquivos vazios bastam: aqui nada conecta).
func production(t *testing.T) map[string]string {
	d := t.TempDir()
	f := func(n string) string { p := filepath.Join(d, n); _ = os.WriteFile(p, []byte("x\n"), 0o400); return p }
	// Par autoassinado válido: o plano abre a configuração TLS, sem conectar.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	pemf := func(n, typ string, b []byte) string {
		p := filepath.Join(d, n)
		_ = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), 0o400)
		return p
	}
	crt, k := pemf("c.crt", "CERTIFICATE", der), pemf("c.key", "PRIVATE"+" KEY", kd)
	return map[string]string{
		"POSSESSIO_GATE_TLS_CERT_FILE":      crt,
		"POSSESSIO_GATE_TLS_KEY_FILE":       k,
		"POSSESSIO_GATE_TLS_CLIENT_CA_FILE": crt,
		"POSSESSIO_GATE_TLS_CALLERS":        "spiffe://example.org/possessio/envoy=edge-envoy",
		"POSSESSIO_REDIS_URL":               "rediss://possessio-gate@redis:6379",
		"POSSESSIO_REDIS_PASSWORD_FILE":     f("redis-password"),
		"POSSESSIO_REDIS_TLS_CA_FILE":       crt,
		"POSSESSIO_REDIS_TLS_CERT_FILE":     crt,
		"POSSESSIO_REDIS_TLS_KEY_FILE":      k,
		"POSSESSIO_REGISTRY_JDBC_URL":       "jdbc:postgresql://postgres:5432/possessio?user=possessio_gate&sslmode=verify-full&sslrootcert=/t/ca.crt&sslcert=/t/g.crt&sslkey=/t/g.key",
		"POSSESSIO_REGISTRY_PASSWORD_FILE":  f("pg-password"),
	}
}

func TestProductionPlanIsAccepted(t *testing.T) {
	p, err := plan(envOf(production(t)))
	if err != nil {
		t.Fatal(err)
	}
	if p.lab || !p.tls || p.listen != "127.0.0.1" || p.callers["spiffe://example.org/possessio/envoy"] != "edge-envoy" {
		t.Fatalf("%+v", p)
	}
}

// BK-H50: no perfil de produção o gate não sobe sem TLS até o Redis, o PostgreSQL e o Envoy.
func TestProductionRefusesPlaintextHops(t *testing.T) {
	cases := map[string]func(m map[string]string){
		"Redis sem TLS": func(m map[string]string) { m["POSSESSIO_REDIS_URL"] = "redis://possessio-gate@redis:6379" },
		"PostgreSQL sem TLS": func(m map[string]string) {
			m["POSSESSIO_REGISTRY_JDBC_URL"] = strings.Replace(m["POSSESSIO_REGISTRY_JDBC_URL"], "verify-full", "disable", 1)
		},
		"ext_authz sem TLS":     func(m map[string]string) { delete(m, "POSSESSIO_GATE_TLS_CERT_FILE") },
		"ext_authz sem CA":      func(m map[string]string) { delete(m, "POSSESSIO_GATE_TLS_CLIENT_CA_FILE") },
		"sem chamadores TLS":    func(m map[string]string) { delete(m, "POSSESSIO_GATE_TLS_CALLERS") },
		"replay em memória":     func(m map[string]string) { m["POSSESSIO_REPLAY"] = "memory" },
		"cadastro em memória":   func(m map[string]string) { m["POSSESSIO_REGISTRY"] = "memory" },
		"senha do Redis na URL": func(m map[string]string) { m["POSSESSIO_REDIS_URL"] = "rediss://possessio-gate:x@redis:6379" },
		"chamador por loopback": func(m map[string]string) { m["POSSESSIO_GATE_LOOPBACK_CALLER"] = "edge-envoy" },
	}
	for name, edit := range cases {
		m := production(t)
		edit(m)
		if _, err := plan(envOf(m)); err == nil {
			t.Errorf("%s: aceito em produção", name)
		}
	}
}

func TestLabKeepsTheProfileA(t *testing.T) {
	p, err := plan(envOf(map[string]string{"POSSESSIO_GATE_LAB": "true", "POSSESSIO_REPLAY": "memory", "POSSESSIO_REGISTRY": "memory",
		"POSSESSIO_GATE_LOOPBACK_CALLER": "edge-envoy"}))
	if err != nil || !p.lab || p.tls {
		t.Fatalf("%+v %v", p, err)
	}
	// Sem TLS, o ext_authz não escuta fora do loopback.
	if _, err := plan(envOf(map[string]string{"POSSESSIO_GATE_LAB": "true", "POSSESSIO_REPLAY": "memory", "POSSESSIO_REGISTRY": "memory",
		"POSSESSIO_GATE_LISTEN": "0.0.0.0"})); err == nil {
		t.Fatal("ext_authz em texto claro fora do loopback")
	}
}

// BK-EX12: com rota dpop+device+mtls, produção exige a CA de aparelhos; nunca o pool do sistema.
func TestDeviceCARequiredForMutualTLSRoutesInProduction(t *testing.T) {
	mtls := &gate.Config{Routes: []*gate.Route{{ID: "r", Require: "dpop+device+mtls"}}}
	plain := &gate.Config{Routes: []*gate.Route{{ID: "r", Require: "dpop+device"}}}
	if _, err := deviceCAPolicy(mtls, "", true, time.Now); err == nil {
		t.Fatal("produção com rota mTLS subiu sem POSSESSIO_GATE_DEVICE_CA_FILE")
	}
	if p, err := deviceCAPolicy(plain, "", true, time.Now); err != nil || p != nil {
		t.Fatalf("sem rota mTLS a CA é opcional: %v %v", p, err)
	}
	if p, err := deviceCAPolicy(mtls, "", false, time.Now); err != nil || p != nil {
		t.Fatalf("laboratório sem CA fica só com a forma do certificado: %v %v", p, err)
	}
	ca := production(t)["POSSESSIO_GATE_TLS_CERT_FILE"] // autoassinado com CA:TRUE
	if p, err := deviceCAPolicy(mtls, ca, true, time.Now); err != nil || p == nil {
		t.Fatalf("CA válida recusada: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(bad, []byte("não é PEM"), 0o400)
	if _, err := deviceCAPolicy(plain, bad, false, time.Now); err == nil {
		t.Fatal("CA ilegível aceita")
	}
}

// S-0057 (BK-PQ04, BK-PQ05, ST-739): o listener interno (JWKS e ligação do aparelho) segue o ext_authz por padrão;
// só ele pode ir a prefer, para um IdP cuja pilha TLS ainda não tem ML-KEM, sem afrouxar o ext_authz.
func TestInternalListenerPQPolicy(t *testing.T) {
	m := production(t)
	p, err := plan(envOf(m))
	if err != nil || p.serverTLS.PQ != "strict" || p.internalPQ != "strict" {
		t.Fatalf("padrão: %+v %v", p, err)
	}
	m["POSSESSIO_GATE_INTERNAL_TLS_PQ"] = "prefer"
	if p, err = plan(envOf(m)); err != nil || p.serverTLS.PQ != "strict" || p.internalPQ != "prefer" {
		t.Fatalf("interno prefer: %+v %v", p, err)
	}
	m["POSSESSIO_GATE_INTERNAL_TLS_PQ"] = "off"
	if _, err = plan(envOf(m)); err == nil {
		t.Fatal("valor desconhecido aceito")
	}
	delete(m, "POSSESSIO_GATE_INTERNAL_TLS_PQ")
	m["POSSESSIO_GATE_TLS_PQ"] = "prefer"
	if p, err = plan(envOf(m)); err != nil || p.internalPQ != "prefer" {
		t.Fatalf("interno herda: %+v %v", p, err)
	}
}
