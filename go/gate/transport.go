// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/keys"
)

// ErrTransport — configuração de transporte recusada (BK-H50: todo salto interno em mTLS no perfil de produção).
var ErrTransport = errors.New("transporte recusado")

// TLSFiles são os arquivos de uma identidade X.509 (SVID do SPIRE ou certificado da CA de infraestrutura). PQ escolhe a política pós-quântica do servidor (S-0057):
// vazio ou "strict" exige troca de chaves híbrida e TLS 1.3 e recusa o resto (BK-PQ01, BK-PQ04); "prefer" só vale
// quando o chamador é um gateway de terceiro que ainda não fala híbrido (BK-PQ05) e fica visível na partida.
type TLSFiles struct{ CA, Cert, Key, PQ string }

// ErrPQPolicy recusa valor desconhecido em TLSFiles.PQ (falha fechada).
var ErrPQPolicy = errors.New("gate: política pós-quântica de TLS desconhecida (use strict ou prefer)")

// keyPair recarrega o par quando o certificado ou a chave mudam no disco (o SPIRE renova o SVID sem reinício).
type keyPair struct {
	files TLSFiles
	mu    sync.Mutex
	stamp string
	pair  *tls.Certificate
}

func (k *keyPair) get() (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	c, err1 := os.Stat(k.files.Cert)
	p, err2 := os.Stat(k.files.Key)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("%w: certificado ou chave ausente", ErrTransport)
	}
	stamp := c.ModTime().String() + "|" + p.ModTime().String()
	if k.pair != nil && stamp == k.stamp {
		return k.pair, nil
	}
	pair, err := tls.LoadX509KeyPair(k.files.Cert, k.files.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	k.pair, k.stamp = &pair, stamp
	return k.pair, nil
}

func pool(file string) (*x509.CertPool, error) {
	// file é o CA da configuração do operador (TransportFiles), não entrada de requisição
	b, err := os.ReadFile(filepath.Clean(file))
	if err != nil {
		return nil, fmt.Errorf("%w: CA: %v", ErrTransport, err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%w: CA %s sem certificado", ErrTransport, file)
	}
	return p, nil
}

// ClientTLS — TLS 1.2+, híbrido pós-quântico preferido (o Redis é de terceiro, BK-PQ05), servidor verificado pela CA dada e, se houver Cert e Key, certificado de cliente recarregável.
func ClientTLS(f TLSFiles, serverName string) (*tls.Config, error) {
	if f.CA == "" {
		return nil, fmt.Errorf("%w: TLS sem CA", ErrTransport)
	}
	roots, err := pool(f.CA)
	if err != nil {
		return nil, err
	}
	cfg := pqc.Prefer(&tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12})
	if f.Cert != "" || f.Key != "" {
		kp := &keyPair{files: f}
		if _, err := kp.get(); err != nil {
			return nil, err
		}
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return kp.get() }
	}
	return cfg, nil
}

// ServerTLS — política PQ de f.PQ (padrão estrita: TLS 1.3 e só grupos híbridos), certificado do gate recarregável e certificado de cliente obrigatório, verificado pela CA.
func ServerTLS(f TLSFiles) (*tls.Config, error) {
	if f.CA == "" || f.Cert == "" || f.Key == "" {
		return nil, fmt.Errorf("%w: ext_authz em TLS exige certificado, chave e CA de clientes", ErrTransport)
	}
	clients, err := pool(f.CA)
	if err != nil {
		return nil, err
	}
	kp := &keyPair{files: f}
	if _, err := kp.get(); err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
		NextProtos:     []string{"h2"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return kp.get() }}
	switch f.PQ {
	case "", "strict":
		return pqc.Strict(cfg), nil
	case "prefer":
		return pqc.Prefer(cfg), nil
	}
	return nil, ErrPQPolicy
}

// ---------------------------------------------------------------- Redis

// RedisSettings do cache de replay.
type RedisSettings struct {
	URL          string // redis://[usuário[:senha]@]host:porta (lab) ou rediss://usuário@host:porta
	PasswordFile string // senha do usuário da ACL, em arquivo (BK-H41)
	TLS          TLSFiles
	Production   bool
}

// OpenRedis monta o cache. Em produção: rediss://, CA e certificado de cliente (mTLS), usuário da ACL e senha só
// de arquivo; nunca texto claro.
func OpenRedis(s RedisSettings) (*RedisReplayCache, error) {
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" || (u.Scheme != "redis" && u.Scheme != "rediss") {
		return nil, fmt.Errorf("%w: POSSESSIO_REDIS_URL", ErrTransport)
	}
	user := u.User.Username()
	pass, inURL := u.User.Password()
	if s.Production {
		if u.Scheme != "rediss" {
			return nil, fmt.Errorf("%w: Redis sem TLS (use rediss://)", ErrTransport)
		}
		if inURL {
			return nil, fmt.Errorf("%w: senha do Redis na URL; use POSSESSIO_REDIS_PASSWORD_FILE", ErrTransport)
		}
		if user == "" {
			return nil, fmt.Errorf("%w: Redis sem usuário da ACL", ErrTransport)
		}
		if s.TLS.CA == "" || s.TLS.Cert == "" || s.TLS.Key == "" {
			return nil, fmt.Errorf("%w: Redis exige mTLS (CA, certificado e chave do gate)", ErrTransport)
		}
		if s.PasswordFile == "" {
			return nil, fmt.Errorf("%w: Redis sem POSSESSIO_REDIS_PASSWORD_FILE", ErrTransport)
		}
	}
	if s.PasswordFile != "" {
		if pass, err = keys.ReadSecret(s.PasswordFile); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrTransport, err)
		}
	}
	r := NewRedisReplayCache(u.Host, pass, 16)
	r.Username = user
	if u.Scheme == "rediss" {
		host, _, _ := net.SplitHostPort(u.Host)
		if r.TLS, err = ClientTLS(s.TLS, host); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// ---------------------------------------------------------------- PostgreSQL

// PostgresSettings do cadastro.
type PostgresSettings struct {
	JDBC         string // jdbc:postgresql://host:5432/db?user=..&sslmode=..&sslrootcert=..&sslcert=..&sslkey=..
	PasswordFile string
	Production   bool
}

// PostgresURL converte a URL JDBC na URL do pgx. Em produção: sslmode=verify-full com sslrootcert, sslcert e sslkey
// (certificado de cliente) e senha só de arquivo.
func PostgresURL(s PostgresSettings) (string, error) {
	u, err := url.Parse(strings.TrimPrefix(s.JDBC, "jdbc:"))
	if err != nil || u.Scheme != "postgresql" || u.Host == "" {
		return "", fmt.Errorf("%w: POSSESSIO_REGISTRY_JDBC_URL", ErrTransport)
	}
	q, qerr := url.ParseQuery(u.RawQuery)
	user, pass := q.Get("user"), q.Get("password")
	if s.Production {
		// o pgx usa o último valor de um parâmetro repetido e esta checagem lê o primeiro (BK-H50): repetição ou
		// query que não se lê inteira é recusada, para o valor conferido ser o único que chega ao pgx
		if qerr != nil {
			return "", fmt.Errorf("%w: query da POSSESSIO_REGISTRY_JDBC_URL malformada", ErrTransport)
		}
		for k, vs := range q {
			if len(vs) > 1 {
				return "", fmt.Errorf("%w: parâmetro %s repetido na URL do PostgreSQL", ErrTransport, k)
			}
		}
		// host, hostaddr e service na query trocam o destino (socket unix, outro IP, outro serviço do pg_service.conf) e
		// podem tirar o TLS: o destino é só o da URL
		for _, k := range []string{"host", "hostaddr", "service", "servicefile"} {
			if q.Has(k) {
				return "", fmt.Errorf("%w: %s na query da URL do PostgreSQL", ErrTransport, k)
			}
		}
		if q.Has("password") {
			return "", fmt.Errorf("%w: senha do PostgreSQL na URL; use POSSESSIO_REGISTRY_PASSWORD_FILE", ErrTransport)
		}
		if q.Get("sslmode") != "verify-full" {
			return "", fmt.Errorf("%w: PostgreSQL exige sslmode=verify-full", ErrTransport)
		}
		for _, k := range []string{"sslrootcert", "sslcert", "sslkey"} {
			if q.Get(k) == "" {
				return "", fmt.Errorf("%w: PostgreSQL sem %s (mTLS)", ErrTransport, k)
			}
		}
		if s.PasswordFile == "" {
			return "", fmt.Errorf("%w: PostgreSQL sem POSSESSIO_REGISTRY_PASSWORD_FILE", ErrTransport)
		}
	}
	if s.PasswordFile != "" {
		if pass, err = keys.ReadSecret(s.PasswordFile); err != nil {
			return "", fmt.Errorf("%w: %v", ErrTransport, err)
		}
	}
	if user != "" {
		u.User = url.UserPassword(user, pass)
	}
	q.Del("user")
	q.Del("password")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ---------------------------------------------------------------- ext_authz com mTLS

// ParseTLSCallers lê "spiffe://.../envoy=edge-envoy,dns:edge.example.com=edge-2": SAN verificado → chamador.
func ParseTLSCallers(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		i := strings.LastIndex(part, "=")
		if i <= 0 || i == len(part)-1 {
			return nil, fmt.Errorf("%w: chamador TLS %q", ErrTransport, part)
		}
		out[part[:i]] = part[i+1:]
	}
	return out, nil
}
