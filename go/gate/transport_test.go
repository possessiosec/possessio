// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pki de teste: uma CA de infraestrutura (BK-A26/BK-H50) e certificados com SAN DNS, IP e URI SPIFFE.
type testPKI struct {
	dir    string
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caFile string
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "possessio infra CA (teste)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	p := &testPKI{dir: t.TempDir(), caCert: cert, caKey: key}
	p.caFile = filepath.Join(p.dir, "ca.crt")
	_ = os.WriteFile(p.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o400)
	return p
}

var serial int64 = 10

// issue escreve <nome>.crt e <nome>.key e devolve os caminhos.
func (p *testPKI) issue(t *testing.T, name, spiffe string, dns ...string) TLSFiles {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: dns,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if spiffe != "" {
		u, _ := url.Parse(spiffe)
		tpl.URIs = []*url.URL{u}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, p.caCert, &key.PublicKey, p.caKey)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	f := TLSFiles{CA: p.caFile, Cert: filepath.Join(p.dir, name+".crt"), Key: filepath.Join(p.dir, name+".key")}
	_ = os.Remove(f.Cert) // renovação: arquivo novo no mesmo caminho
	_ = os.Remove(f.Key)
	_ = os.WriteFile(f.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o400)
	_ = os.WriteFile(f.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o400)
	return f
}

func secretFile(t *testing.T, v string) string {
	p := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(p, []byte(v+"\n"), 0o400)
	return p
}

// ---------------------------------------------------------------- recusas do perfil de produção

func TestProductionRedisRequiresMutualTLS(t *testing.T) {
	p := newPKI(t)
	files := p.issue(t, "gate", "spiffe://example.org/possessio/gate")
	pass := secretFile(t, "senha")
	refused := map[string]RedisSettings{
		"redis:// sem TLS":           {URL: "redis://possessio-gate@redis:6379", PasswordFile: pass, TLS: files, Production: true},
		"senha na URL":               {URL: redisURLWithPassword("senha"), TLS: files, Production: true},
		"sem CA":                     {URL: "rediss://possessio-gate@redis:6379", PasswordFile: pass, TLS: TLSFiles{Cert: files.Cert, Key: files.Key}, Production: true},
		"sem certificado de cliente": {URL: "rediss://possessio-gate@redis:6379", PasswordFile: pass, TLS: TLSFiles{CA: files.CA}, Production: true},
		"sem usuário da ACL":         {URL: "rediss://redis:6379", PasswordFile: pass, TLS: files, Production: true},
	}
	for name, s := range refused {
		if _, err := OpenRedis(s); !errors.Is(err, ErrTransport) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := OpenRedis(RedisSettings{URL: "rediss://possessio-gate@redis:6379", PasswordFile: pass, TLS: files, Production: true}); err != nil {
		t.Fatal(err)
	}
	// Laboratório: texto claro e senha na URL continuam aceitos (deploy/lab).
	if _, err := OpenRedis(RedisSettings{URL: "redis://:lab-redis@redis:6379"}); err != nil {
		t.Fatal(err)
	}
}

func TestProductionPostgresRequiresVerifyFullWithClientCertificate(t *testing.T) {
	pass := secretFile(t, "s3nha")
	base := "jdbc:postgresql://postgres:5432/possessio?user=possessio_gate"
	files := "&sslrootcert=/tls/ca.crt&sslcert=/tls/gate.crt&sslkey=/tls/gate.key"
	for name, jdbc := range map[string]string{
		"disable":         base + "&sslmode=disable" + files,
		"require":         base + "&sslmode=require" + files,
		"verify-ca":       base + "&sslmode=verify-ca" + files,
		"sem sslmode":     base + files,
		"sem sslcert":     base + "&sslmode=verify-full&sslrootcert=/tls/ca.crt&sslkey=/tls/gate.key",
		"sem sslrootcert": base + "&sslmode=verify-full&sslcert=/tls/gate.crt&sslkey=/tls/gate.key",
		"senha na URL":    base + "&password=x&sslmode=verify-full" + files,
	} {
		if _, err := PostgresURL(PostgresSettings{JDBC: jdbc, PasswordFile: pass, Production: true}); !errors.Is(err, ErrTransport) {
			t.Errorf("%s: %v", name, err)
		}
	}
	got, err := PostgresURL(PostgresSettings{JDBC: base + "&sslmode=verify-full" + files, PasswordFile: pass, Production: true})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(got)
	if pw, _ := u.User.Password(); pw != "s3nha" || u.User.Username() != "possessio_gate" || u.Query().Get("sslmode") != "verify-full" ||
		u.Query().Get("sslcert") != "/tls/gate.crt" {
		t.Fatalf("URL do pgx: %s", got)
	}
	if _, err := PostgresURL(PostgresSettings{JDBC: base + "&password=lab&sslmode=disable"}); err != nil {
		t.Fatalf("laboratório: %v", err)
	}
}

// BK-H50: o pgx usa o último valor de um parâmetro repetido e a checagem lia o primeiro; em produção qualquer
// parâmetro repetido (ou query malformada) é recusado.
func TestProductionPostgresRefusesRepeatedParameters(t *testing.T) {
	pass := secretFile(t, "s3nha")
	base := "jdbc:postgresql://postgres:5432/possessio?user=possessio_gate&sslmode=verify-full"
	files := "&sslrootcert=/tls/ca.crt&sslcert=/tls/gate.crt&sslkey=/tls/gate.key"
	for name, jdbc := range map[string]string{
		"sslmode disable":  base + files + "&sslmode=disable",
		"sslmode prefer":   base + files + "&sslmode=prefer",
		"sslmode igual":    base + files + "&sslmode=verify-full",
		"sslrootcert":      base + files + "&sslrootcert=/tmp/outra.crt",
		"sslcert":          base + files + "&sslcert=/tmp/outro.crt",
		"sslkey":           base + files + "&sslkey=/tmp/outra.key",
		"sslpassword":      base + files + "&sslpassword=a&sslpassword=b",
		"host":             base + files + "&host=a&host=b",
		"user":             base + files + "&user=outro",
		"query malformada": base + files + "&x=1;sslmode=disable",
		"host na query":    base + files + "&host=/var/run/postgresql",
		"hostaddr":         base + files + "&hostaddr=10.0.0.9",
		"service":          base + files + "&service=outro",
	} {
		if _, err := PostgresURL(PostgresSettings{JDBC: jdbc, PasswordFile: pass, Production: true}); !errors.Is(err, ErrTransport) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := PostgresURL(PostgresSettings{JDBC: base + files, PasswordFile: pass, Production: true}); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------- Redis de verdade sobre mTLS

// fakeRedis atende AUTH <usuário> <senha> e SET k 1 NX PX ttl sobre o listener dado.
func fakeRedis(t *testing.T, lis net.Listener, user, pass string) {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]bool{}
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() {
					if err := c.Close(); err != nil {
						t.Error(err)
					}
				}()
				r := bufio.NewReader(c)
				authed := false
				for {
					args, err := readRESP(r)
					if err != nil {
						return
					}
					switch strings.ToUpper(args[0]) {
					case "AUTH":
						if len(args) == 3 && args[1] == user && args[2] == pass {
							authed = true
							_, _ = c.Write([]byte("+OK\r\n"))
						} else {
							_, _ = c.Write([]byte("-WRONGPASS invalid username-password pair\r\n"))
						}
					case "SET":
						if !authed {
							_, _ = c.Write([]byte("-NOAUTH Authentication required.\r\n"))
							continue
						}
						mu.Lock()
						dup := seen[args[1]]
						seen[args[1]] = true
						mu.Unlock()
						if dup {
							_, _ = c.Write([]byte("$-1\r\n"))
						} else {
							_, _ = c.Write([]byte("+OK\r\n"))
						}
					default:
						_, _ = c.Write([]byte("-ERR\r\n"))
					}
				}
			}(c)
		}
	}()
}

func readRESP(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil || len(line) < 3 || line[0] != '*' {
		return nil, errors.New("resp")
	}
	var n int
	for _, ch := range strings.TrimSpace(line[1:]) {
		n = n*10 + int(ch-'0')
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		l, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		var size int
		for _, ch := range strings.TrimSpace(l[1:]) {
			size = size*10 + int(ch-'0')
		}
		buf := make([]byte, size+2)
		if _, err := ioReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf[:size]))
	}
	return out, nil
}

func ioReadFull(r *bufio.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := r.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func tlsRedis(t *testing.T, p *testPKI) (net.Listener, TLSFiles) {
	t.Helper()
	srv := p.issue(t, "redis", "", "redis.test")
	cert, _ := tls.LoadX509KeyPair(srv.Cert, srv.Key)
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)
	lis, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lis.Close(); err != nil {
			t.Error(err)
		}
	})
	return lis, srv
}

func TestRedisReplayCacheOverMutualTLSWithACLUser(t *testing.T) {
	p := newPKI(t)
	lis, _ := tlsRedis(t, p)
	fakeRedis(t, lis, "possessio-gate", "senha-da-acl")
	files := p.issue(t, "gate", "spiffe://example.org/possessio/gate")
	r, err := OpenRedis(RedisSettings{URL: "rediss://possessio-gate@" + lis.Addr().String(), PasswordFile: secretFile(t, "senha-da-acl"),
		TLS: files, Production: true})
	if err != nil {
		t.Fatal(err)
	}
	r.Timeout = 2 * time.Second
	first, err := r.FirstSeen("jkt", "jti-1", time.Minute)
	if err != nil || !first {
		t.Fatalf("primeira vez: %v %v", first, err)
	}
	again, err := r.FirstSeen("jkt", "jti-1", time.Minute)
	if err != nil || again {
		t.Fatalf("replay não detectado: %v %v", again, err)
	}
}

// BK-E44, ST-33: duas instâncias do gate usam o mesmo cache de replay; o jti visto por uma é replay na outra.
func TestTwoGateInstancesShareTheReplayCache(t *testing.T) {
	p := newPKI(t)
	lis, _ := tlsRedis(t, p)
	fakeRedis(t, lis, "possessio-gate", "senha-da-acl")
	open := func(name string) *RedisReplayCache {
		files := p.issue(t, name, "spiffe://example.org/possessio/"+name)
		r, err := OpenRedis(RedisSettings{URL: "rediss://possessio-gate@" + lis.Addr().String(),
			PasswordFile: secretFile(t, "senha-da-acl"), TLS: files, Production: true})
		if err != nil {
			t.Fatal(err)
		}
		r.Timeout = 2 * time.Second
		return r
	}
	a, b := open("gate-a"), open("gate-b")
	first, err := a.FirstSeen("jkt", "jti-compartilhado", time.Minute)
	if err != nil || !first {
		t.Fatalf("primeira vez na instância A: %v %v", first, err)
	}
	again, err := b.FirstSeen("jkt", "jti-compartilhado", time.Minute)
	if err != nil || again {
		t.Fatalf("a instância B não viu o replay da A: %v %v", again, err)
	}
}

func TestRedisWithoutClientCertificateIsUnavailable(t *testing.T) {
	p := newPKI(t)
	lis, _ := tlsRedis(t, p)
	fakeRedis(t, lis, "possessio-gate", "x")
	cfg, err := ClientTLS(TLSFiles{CA: p.caFile}, "")
	if err != nil {
		t.Fatal(err)
	}
	r := NewRedisReplayCache(lis.Addr().String(), "x", 1)
	r.Username, r.TLS, r.Timeout = "possessio-gate", cfg, 2*time.Second
	if _, err := r.FirstSeen("jkt", "jti", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("sem certificado de cliente: %v", err)
	}
}

func TestRedisTLSNeverFallsBackToPlaintext(t *testing.T) {
	p := newPKI(t)
	plain, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() {
		if err := plain.Close(); err != nil {
			t.Error(err)
		}
	}()
	fakeRedis(t, plain, "possessio-gate", "x")
	files := p.issue(t, "gate", "spiffe://example.org/possessio/gate")
	r, err := OpenRedis(RedisSettings{URL: "rediss://possessio-gate@" + plain.Addr().String(), PasswordFile: secretFile(t, "x"), TLS: files, Production: true})
	if err != nil {
		t.Fatal(err)
	}
	r.Timeout = 500 * time.Millisecond
	if _, err := r.FirstSeen("jkt", "jti", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Redis em texto claro aceito: %v", err)
	}
}

func TestClientCertificateIsReloadedWhenRotated(t *testing.T) {
	p := newPKI(t)
	files := p.issue(t, "gate", "spiffe://example.org/possessio/gate")
	cfg, err := ClientTLS(files, "redis.test")
	if err != nil {
		t.Fatal(err)
	}
	c1, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	rotated := p.issue(t, "gate", "spiffe://example.org/possessio/gate") // mesmo caminho, novo par (SPIRE renova)
	_ = rotated
	future := time.Now().Add(time.Second)
	_ = os.Chtimes(files.Cert, future, future)
	c2, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if string(c1.Certificate[0]) == string(c2.Certificate[0]) {
		t.Fatal("certificado renovado não foi recarregado")
	}
}

// ---------------------------------------------------------------- ext_authz com mTLS (Envoy → gate)

func TestParseTLSCallers(t *testing.T) {
	m, err := ParseTLSCallers("spiffe://example.org/possessio/envoy=edge-envoy, dns:edge.example.com=edge-2")
	if err != nil || m["spiffe://example.org/possessio/envoy"] != "edge-envoy" || m["dns:edge.example.com"] != "edge-2" {
		t.Fatalf("%v %v", m, err)
	}
	if _, err := ParseTLSCallers("sem-igual"); err == nil {
		t.Fatal("entrada malformada aceita")
	}
}

// redisURLWithPassword monta a URL com a senha embutida que o teste quer ver recusada, em tempo de
// execução: um literal com senha no código seria tratado como credencial pelo gosec (G101).
func redisURLWithPassword(pw string) string {
	u := url.URL{Scheme: "rediss", User: url.UserPassword("possessio-gate", pw), Host: "redis:6379"}
	return u.String()
}

// BK-E44: o endereço do Redis pode ser um nome (localhost resolve para mais de um IP; o listener só ouve no IPv4, então o
// cliente tenta cada IP em ordem) e uma porta fora da faixa é recusada antes de qualquer conexão.
func TestRedisAddrByNameAndPortOutOfRange(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fakeRedis(t, lis, "possessio-gate", "x")
	_, port, _ := net.SplitHostPort(lis.Addr().String())
	r := NewRedisReplayCache(net.JoinHostPort("localhost", port), "x", 1)
	r.Username, r.Timeout = "possessio-gate", 2*time.Second
	if first, err := r.FirstSeen("jkt", "jti-nome", time.Minute); err != nil || !first {
		t.Fatalf("por nome: %v %v", first, err)
	}
	for _, addr := range []string{"127.0.0.1:70000", "127.0.0.1:0", "127.0.0.1:http"} {
		bad := NewRedisReplayCache(addr, "x", 1)
		if _, err := bad.FirstSeen("jkt", "jti", time.Minute); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "porta do Redis inválida") {
			t.Fatalf("%s: %v", addr, err)
		}
	}
}
