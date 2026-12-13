// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package alert

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"mime/quotedprintable"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP is a tiny SMTP server: EHLO, STARTTLS, AUTH PLAIN, MAIL, RCPT,
// DATA, QUIT. It records what it received.
type fakeSMTP struct {
	ln       net.Listener
	tls      *tls.Config
	implicit bool
	starttls bool
	mu       sync.Mutex
	data     string
	auth     string
	rcpt     []string
	sawTLS   bool
}

func certFor(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtp.test"},
		DNSNames: []string{"smtp.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

func startFake(t *testing.T, implicit, starttls bool) (*fakeSMTP, *x509.CertPool) {
	t.Helper()
	cert, pool := certFor(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, tls: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, implicit: implicit, starttls: starttls}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f, pool
}

func (f *fakeSMTP) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSMTP) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	inTLS := false
	if f.implicit {
		c = tls.Server(c, f.tls)
		inTLS = true
	}
	r := bufio.NewReader(c)
	w := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	w("220 smtp.test ESMTP")
	for {
		ln, err := r.ReadString('\n')
		if err != nil {
			return
		}
		ln = strings.TrimRight(ln, "\r\n")
		cmd := strings.ToUpper(strings.SplitN(ln, " ", 2)[0])
		switch cmd {
		case "EHLO":
			w("250-smtp.test")
			if f.starttls && !inTLS {
				w("250-STARTTLS")
			}
			if inTLS {
				w("250-AUTH PLAIN")
			}
			w("250 8BITMIME")
		case "STARTTLS":
			w("220 go")
			tc := tls.Server(c, f.tls)
			if tc.Handshake() != nil {
				return
			}
			c, r, inTLS = tc, bufio.NewReader(tc), true
			f.mu.Lock()
			f.sawTLS = true
			f.mu.Unlock()
		case "AUTH":
			parts := strings.Fields(ln)
			b, _ := base64.StdEncoding.DecodeString(parts[len(parts)-1])
			f.mu.Lock()
			f.auth = string(b)
			f.mu.Unlock()
			w("235 ok")
		case "MAIL":
			w("250 ok")
		case "RCPT":
			f.mu.Lock()
			f.rcpt = append(f.rcpt, ln)
			f.mu.Unlock()
			w("250 ok")
		case "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			if inTLS {
				f.sawTLS = true
			}
			f.mu.Unlock()
			w("250 queued")
		case "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func cfg(f *fakeSMTP, mode string, pool *x509.CertPool) *SMTPConfig {
	_, port, _ := net.SplitHostPort(f.ln.Addr().String())
	p := 0
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	return &SMTPConfig{Host: "127.0.0.1", Port: p, Mode: mode, ServerName: "smtp.test", RootCAs: pool,
		From: "possessio@empresa.test", To: []string{"ops@empresa.test", "noc@empresa.test"}, Timeout: 20 * time.Second}
}

func decodeBody(t *testing.T, raw string) string {
	t.Helper()
	i := strings.Index(raw, "\r\n\r\n")
	b, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(raw[i+4:])))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// BK-OP20: STARTTLS with AUTH, implicit TLS (SMTPS), and a plain internal relay.
func TestSendModes(t *testing.T) {
	msg := Message{Subject: "disco: 3% livre", Body: "Disco quase cheio.\nAção: girar pcap."}
	f, pool := startFake(t, false, true)
	c := cfg(f, ModeStartTLS, pool)
	c.Username, c.Password = "ops", "segredo"
	if err := c.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	if !f.sawTLS || f.auth != "\x00ops\x00segredo" || len(f.rcpt) != 2 {
		t.Fatalf("tls=%v auth=%q rcpt=%v", f.sawTLS, f.auth, f.rcpt)
	}
	if body := decodeBody(t, f.data); !strings.Contains(body, "Ação: girar pcap.") {
		t.Fatalf("%q", body)
	}

	g, pool2 := startFake(t, true, false)
	if err := cfg(g, ModeTLS, pool2).Send(context.Background(), msg); err != nil || !g.sawTLS {
		t.Fatalf("smtps: %v", err)
	}

	h, _ := startFake(t, false, false)
	if err := cfg(h, ModePlainRelay, nil).Send(context.Background(), msg); err != nil || h.data == "" {
		t.Fatalf("relay interno: %v", err)
	}
}

// BK-OP21: STARTTLS mode never falls back to clear text; a wrong certificate
// fails; plain-relay refuses public addresses and passwords.
func TestSendRefusals(t *testing.T) {
	msg := Message{Subject: "x", Body: "y"}
	f, pool := startFake(t, false, false) // no STARTTLS offered
	if err := cfg(f, ModeStartTLS, pool).Send(context.Background(), msg); err == nil || f.data != "" {
		t.Fatal("enviou em claro sem STARTTLS")
	}
	g, _ := startFake(t, true, false)
	if err := cfg(g, ModeTLS, x509.NewCertPool()).Send(context.Background(), msg); err == nil {
		t.Fatal("aceitou certificado não confiável")
	}
	h, _ := startFake(t, false, false)
	c := cfg(h, ModePlainRelay, nil)
	c.Host = "relay.empresa.test"
	c.Resolve = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil }
	if err := c.Send(context.Background(), msg); err == nil || !strings.Contains(err.Error(), "público") {
		t.Fatalf("relay público aceito: %v", err)
	}
	c = cfg(h, ModePlainRelay, nil)
	c.Username, c.Password = "a", "b"
	if c.Validate() == nil {
		t.Fatal("senha em relay sem TLS aceita")
	}
	for _, bad := range []string{"a@b\r\nBcc: x@y", "sem-arroba", ""} {
		c := cfg(h, ModeStartTLS, nil)
		c.To = []string{bad}
		if c.Validate() == nil {
			t.Errorf("destinatário %q aceito", bad)
		}
	}
}

// BK-OP24: alarm text cannot inject headers.
func TestRenderNoHeaderInjection(t *testing.T) {
	raw, err := Render("a@b.test", []string{"c@d.test"}, Message{Subject: "x\r\nBcc: e@f.test", Body: "corpo\r\n.\r\nRCPT TO:<z@z>"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	head := string(raw[:strings.Index(string(raw), "\r\n\r\n")])
	if strings.Contains(head, "\r\nBcc:") {
		t.Fatalf("cabeçalho injetado:\n%s", head)
	}
}

// BK-OP22/23: start, reminder, escalation, recovery, and the hourly cap.
func TestNotifier(t *testing.T) {
	n := &Notifier{Host: "prot-01", Repeat: time.Hour, MaxPerHour: 2}
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	disk := Alarm{Key: "disk.free", Severity: Warn, Title: "Disco", Detail: "12% livre"}
	m := n.Update(t0, []Alarm{disk})
	if m == nil || !strings.Contains(m.Body, "Novos:") || !strings.Contains(m.Subject, "aviso") {
		t.Fatalf("%+v", m)
	}
	if m := n.Update(t0.Add(time.Minute), []Alarm{disk}); m != nil {
		t.Fatal("repetiu antes do tempo")
	}
	disk.Severity = Critical
	m = n.Update(t0.Add(2*time.Minute), []Alarm{disk})
	if m == nil || !strings.Contains(m.Subject, "CRÍTICO") || !strings.Contains(m.Body, "Agravados:") {
		t.Fatalf("%+v", m)
	}
	// Cap of 2 per hour reached: recovery waits and is then told with the count.
	if m := n.Update(t0.Add(3*time.Minute), nil); m != nil {
		t.Fatal("passou do limite por hora")
	}
	if len(n.Active()) != 0 {
		t.Fatal("alarme resolvido continua ativo")
	}
	lat := Alarm{Key: "latency.p99", Severity: Warn, Title: "Latência", Detail: "p99 900 ms"}
	m = n.Update(t0.Add(61*time.Minute), []Alarm{lat})
	if m == nil || !strings.Contains(m.Body, "deixaram de sair") || !strings.Contains(m.Body, "Resolvidos:\n  [CRÍTICO] Disco") {
		t.Fatalf("%+v", m)
	}
	m = n.Update(t0.Add(122*time.Minute), []Alarm{lat})
	if m == nil || !strings.Contains(m.Body, "Ainda ativos:") {
		t.Fatalf("lembrete: %+v", m)
	}
	m = n.Update(t0.Add(123*time.Minute), nil)
	if m == nil || !strings.Contains(m.Subject, "normalizado") || !strings.Contains(m.Body, "Resolvidos:") {
		t.Fatalf("%+v", m)
	}
}
