// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// smtpServer é um servidor SMTP mínimo só para os testes, em 127.0.0.1.
type smtpServer struct {
	ln       net.Listener
	cert     tls.Certificate
	starttls bool
	implicit bool
	auth     bool
	mu       sync.Mutex
	data     []string
	authSeen []bool // AUTH recebido depois do TLS?
}

func selfSigned(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

func startSMTP(t *testing.T, cert tls.Certificate, starttls, implicit, auth bool) *smtpServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpServer{ln: ln, cert: cert, starttls: starttls, implicit: implicit, auth: auth}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpServer) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	isTLS := false
	if s.implicit {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{s.cert}, MinVersion: tls.VersionTLS12})
		if tc.Handshake() != nil {
			return
		}
		c, isTLS = tc, true
	}
	r := bufio.NewReader(c)
	w := func(l string) { _, _ = c.Write([]byte(l + "\r\n")) }
	w("220 relay.example.com ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			ext := []string{"250-relay.example.com"}
			if s.starttls && !isTLS {
				ext = append(ext, "250-STARTTLS")
			}
			if s.auth {
				ext = append(ext, "250-AUTH PLAIN")
			}
			ext = append(ext, "250 8BITMIME")
			for _, l := range ext {
				w(l)
			}
		case cmd == "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{s.cert}, MinVersion: tls.VersionTLS12})
			if tc.Handshake() != nil {
				return
			}
			c, isTLS = tc, true
			r = bufio.NewReader(c)
		case strings.HasPrefix(cmd, "AUTH"):
			s.mu.Lock()
			s.authSeen = append(s.authSeen, isTLS)
			s.mu.Unlock()
			w("235 ok")
		case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
			w("250 ok")
		case cmd == "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.data = append(s.data, b.String())
			s.mu.Unlock()
			w("250 queued")
		case cmd == "QUIT":
			w("221 bye")
			return
		default:
			w("502 no")
		}
	}
}

func relayFor(s *smtpServer, pool *x509.CertPool, implicit bool) *SMTPRelay {
	return &SMTPRelay{Addr: s.ln.Addr().String(), ServerName: "relay.example.com", Implicit: implicit, Username: "gate",
		Password: "secret", From: "no-reply@example.com", RootCAs: pool, Timeout: 3 * time.Second}
}

var msg = Message{To: "alice@example.com", Subject: "Example App: código", Text: "Seu código é 12345678.", Lang: "pt-BR", Kind: "code"}

func TestSMTPStartTLSAndImplicitTLS(t *testing.T) { // BK-O32
	cert, pool := selfSigned(t, "relay.example.com")
	for _, implicit := range []bool{false, true} {
		s := startSMTP(t, cert, !implicit, implicit, true)
		if err := relayFor(s, pool, implicit).Send(context.Background(), msg); err != nil {
			t.Fatalf("implicit=%v: %v", implicit, err)
		}
		s.mu.Lock()
		if len(s.data) != 1 || len(s.authSeen) != 1 || !s.authSeen[0] {
			t.Fatalf("implicit=%v: data %d, auth sobre TLS %v", implicit, len(s.data), s.authSeen)
		}
		if !strings.Contains(s.data[0], "To: <alice@example.com>") || !strings.Contains(s.data[0], "Content-Transfer-Encoding: base64") {
			t.Fatalf("mensagem: %q", s.data[0])
		}
		s.mu.Unlock()
	}
}

func TestSMTPRefusesWithoutTLSOrBadCertificate(t *testing.T) { // BK-O32, OT-18
	cert, pool := selfSigned(t, "relay.example.com")
	_, otherPool := selfSigned(t, "relay.example.com")
	plain := startSMTP(t, cert, false, false, true)
	if err := relayFor(plain, pool, false).Send(context.Background(), msg); !errors.Is(err, ErrRelayTLS) {
		t.Fatalf("sem STARTTLS: %v", err)
	}
	if len(plain.authSeen) != 0 || len(plain.data) != 0 {
		t.Fatal("credencial ou mensagem enviada sem TLS")
	}
	bad := startSMTP(t, cert, true, false, true)
	if err := relayFor(bad, otherPool, false).Send(context.Background(), msg); !errors.Is(err, ErrRelayTLS) {
		t.Fatalf("certificado não confiável: %v", err)
	}
	wrongName := relayFor(bad, pool, false)
	wrongName.ServerName = "other.example.com"
	if err := wrongName.Send(context.Background(), msg); !errors.Is(err, ErrRelayTLS) {
		t.Fatalf("nome errado: %v", err)
	}
	noAuth := startSMTP(t, cert, true, false, false)
	if err := relayFor(noAuth, pool, false).Send(context.Background(), msg); !errors.Is(err, ErrRelayAuth) {
		t.Fatalf("sem AUTH: %v", err)
	}
	if len(bad.data)+len(noAuth.data) != 0 {
		t.Fatal("mensagem enviada")
	}
}

func TestSMTPHeaderInjectionRefused(t *testing.T) {
	cert, pool := selfSigned(t, "relay.example.com")
	s := startSMTP(t, cert, true, false, true)
	for _, m := range []Message{
		{To: "alice@example.com\r\nBcc: x@example.net", Subject: "s", Text: "t"},
		{To: "alice@example.com", Subject: "s\r\nBcc: x@example.net", Text: "t"},
		{To: "not-an-address", Subject: "s", Text: "t"},
	} {
		if err := relayFor(s, pool, false).Send(context.Background(), m); !errors.Is(err, ErrRelayMessage) {
			t.Errorf("%q: %v", m.To, err)
		}
	}
}

func TestRetryRelay(t *testing.T) { // BK-O34
	f := &flaky{fail: 2}
	var slept []time.Duration
	r := &RetryRelay{Relay: f, Attempts: 3, Backoff: time.Second, Sleep: func(_ context.Context, d time.Duration) { slept = append(slept, d) }}
	if err := r.Send(context.Background(), msg); err != nil || f.calls != 3 || len(slept) != 2 || slept[1] != 2*time.Second {
		t.Fatalf("%v calls=%d slept=%v", err, f.calls, slept)
	}
	f2 := &flaky{fail: 9}
	if err := (&RetryRelay{Relay: f2, Attempts: 3, Backoff: time.Second, Sleep: func(context.Context, time.Duration) {}}).Send(context.Background(), msg); err == nil || f2.calls != 3 {
		t.Fatalf("esgotou: %v %d", err, f2.calls)
	}
}

type flaky struct{ fail, calls int }

func (f *flaky) Send(context.Context, Message) error {
	f.calls++
	if f.calls <= f.fail {
		return errors.New("temporário")
	}
	return nil
}

func TestMessagesHaveNoLinkInAnyLanguage(t *testing.T) { // BK-O31, OT-17
	for _, l := range languages {
		s, b := renderCode(l, "Example App", "app.example.com", "12345678", "BR", t0)
		ns, nb := renderNotice(l, "Example App", "RPT123", "BR", t0)
		for _, x := range []string{s, b, ns, nb} {
			if strings.Contains(x, "://") || strings.Contains(x, "{") {
				t.Errorf("%s: %q", l, x)
			}
		}
		if !strings.Contains(b, "12345678") || !strings.Contains(b, "app.example.com") || !strings.Contains(nb, "RPT123") {
			t.Errorf("%s: faltam dados", l)
		}
	}
}
