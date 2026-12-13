// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
)

// Erros do relay. Nunca trazem credencial nem destinatário.
var (
	ErrRelayTLS     = errors.New("reonboard: relay sem TLS válido (sem fallback em texto claro)")
	ErrRelayAuth    = errors.New("reonboard: relay sem autenticação")
	ErrRelayMessage = errors.New("reonboard: mensagem inválida")
)

// SMTPRelay é o relay por submissão SMTP (BK-O32): 587 com STARTTLS ou 465 com TLS implícito, sempre com
// certificado verificado e autenticação; não há fallback em texto claro. Usuário e senha vêm do KMS/Vault.
type SMTPRelay struct {
	Addr               string // host:porta
	ServerName         string // nome conferido no certificado
	Implicit           bool   // 465
	Username, Password string
	From               string
	RootCAs            *x509.CertPool // nil = raízes do sistema
	Timeout            time.Duration
}

func (s *SMTPRelay) tlsConfig() *tls.Config {
	// Relay de e-mail é de terceiro: híbrido primeiro, clássico aceito (BK-PQ05).
	return pqc.Prefer(&tls.Config{ServerName: s.ServerName, RootCAs: s.RootCAs, MinVersion: tls.VersionTLS12})
}

func headerSafe(v string) bool { return !strings.ContainsAny(v, "\r\n\x00") }

// Send entrega uma mensagem.
func (s *SMTPRelay) Send(ctx context.Context, m Message) error {
	to, err := mail.ParseAddress(m.To)
	from, ferr := mail.ParseAddress(s.From)
	if err != nil || ferr != nil || !headerSafe(m.To) || !headerSafe(m.Subject) || to.Name != "" {
		return ErrRelayMessage
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if s.Implicit {
		tc := tls.Client(conn, s.tlsConfig())
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return ErrRelayTLS
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, s.ServerName)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.Hello("possessio-gate"); err != nil {
		return err
	}
	if !s.Implicit {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return ErrRelayTLS
		}
		if err := c.StartTLS(s.tlsConfig()); err != nil {
			return ErrRelayTLS
		}
	}
	if st, ok := c.TLSConnectionState(); !ok || !st.HandshakeComplete {
		return ErrRelayTLS
	}
	if ok, _ := c.Extension("AUTH"); !ok {
		return ErrRelayAuth
	}
	if err := c.Auth(smtp.PlainAuth("", s.Username, s.Password, s.ServerName)); err != nil {
		return ErrRelayAuth
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to.Address); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	body := base64.StdEncoding.EncodeToString([]byte(m.Text))
	var b strings.Builder
	fmt.Fprintf(&b, "From: <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\n", from.Address, to.Address,
		mime.BEncoding.Encode("utf-8", m.Subject), time.Now().UTC().Format(time.RFC1123Z))
	if m.Lang != "" && headerSafe(m.Lang) {
		fmt.Fprintf(&b, "Content-Language: %s\r\n", m.Lang)
	}
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	for len(body) > 76 {
		b.WriteString(body[:76] + "\r\n")
		body = body[76:]
	}
	b.WriteString(body + "\r\n")
	if _, err := w.Write([]byte(b.String())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// RetryRelay tenta de novo com espera exponencial (BK-O34); depois da última tentativa devolve o erro.
type RetryRelay struct {
	Relay    Relay
	Attempts int
	Backoff  time.Duration
	Sleep    func(ctx context.Context, d time.Duration)
}

// Send implementa Relay.
func (r *RetryRelay) Send(ctx context.Context, m Message) error {
	attempts := max(r.Attempts, 1)
	wait := r.Backoff
	var err error
	for i := 0; i < attempts; i++ {
		if err = r.Relay.Send(ctx, m); err == nil {
			return nil
		}
		if errors.Is(err, ErrRelayMessage) || i == attempts-1 {
			break
		}
		if r.Sleep != nil {
			r.Sleep(ctx, wait)
		}
		wait *= 2
	}
	return err
}
