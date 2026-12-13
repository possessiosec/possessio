// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package alert sends alarms and reports by e-mail (S-0047, BK-OP20..OP29)
// and decides when an alarm deserves a message.
package alert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// SMTP modes.
const (
	// ModeStartTLS connects in clear and requires STARTTLS before anything
	// else (port 587 or an internal relay on 25 that offers it).
	ModeStartTLS = "starttls"
	// ModeTLS is SMTPS: TLS from the first byte (port 465).
	ModeTLS = "tls"
	// ModePlainRelay sends without TLS. Accepted only to a loopback or
	// private address, for an internal relay that offers no TLS; never with
	// a password.
	ModePlainRelay = "plain-relay"
)

// SMTPConfig is the mail transport.
type SMTPConfig struct {
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	Mode       string   `json:"mode"`
	ServerName string   `json:"server_name,omitempty"` // TLS name when Host is an address
	From       string   `json:"from"`
	To         []string `json:"to"`
	Username   string   `json:"username,omitempty"`
	// Password comes from a file the daemon reads; never from the config.
	Password string         `json:"-"`
	RootCAs  *x509.CertPool `json:"-"`
	Timeout  time.Duration  `json:"-"`
	// Dial is replaced in tests; nil uses net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
	// Resolve is replaced in tests; nil uses the system resolver.
	Resolve func(ctx context.Context, host string) ([]net.IP, error) `json:"-"`
}

func cleanAddr(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || strings.ContainsAny(a.Address, "\r\n<>") {
		return "", fmt.Errorf("alert: endereço inválido %q", s)
	}
	return a.Address, nil
}

// Validate checks the configuration before the daemon starts.
func (c *SMTPConfig) Validate() error {
	if c.Host == "" || strings.ContainsAny(c.Host, " /\r\n") {
		return errors.New("alert: host SMTP inválido")
	}
	if c.Port <= 0 || c.Port > 65535 {
		return errors.New("alert: porta SMTP inválida")
	}
	switch c.Mode {
	case ModeStartTLS, ModeTLS:
	case ModePlainRelay:
		if c.Username != "" || c.Password != "" {
			return errors.New("alert: plain-relay não aceita senha: a senha iria em claro")
		}
	default:
		return fmt.Errorf("alert: modo SMTP %q inválido (starttls, tls ou plain-relay)", c.Mode)
	}
	if _, err := cleanAddr(c.From); err != nil {
		return err
	}
	if len(c.To) == 0 || len(c.To) > 50 {
		return errors.New("alert: informe de 1 a 50 destinatários")
	}
	for _, t := range c.To {
		if _, err := cleanAddr(t); err != nil {
			return err
		}
	}
	return nil
}

func (c *SMTPConfig) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 30 * time.Second
}

// privateOnly refuses a plain relay that resolves to a public address.
func (c *SMTPConfig) privateOnly(ctx context.Context) error {
	resolve := c.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]net.IP, error) {
			if ip := net.ParseIP(h); ip != nil {
				return []net.IP{ip}, nil
			}
			return net.DefaultResolver.LookupIP(ctx, "ip", h)
		}
	}
	ips, err := resolve(ctx, c.Host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return errors.New("alert: relay sem endereço")
	}
	for _, ip := range ips {
		if !ip.IsLoopback() && !ip.IsPrivate() {
			return fmt.Errorf("alert: plain-relay só para relay interno; %s resolve para %s, endereço público", c.Host, ip)
		}
	}
	return nil
}

// Message is a plain-text mail.
type Message struct {
	Subject string
	Body    string
}

func headerSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 && r != '\t' {
			return ' '
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Render builds the RFC 5322 message. Header values cannot carry line
// breaks, so an alarm text can never inject a header or a recipient.
func Render(from string, to []string, m Message, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	domain := "possessio.local"
	if i := strings.LastIndexByte(from, '@'); i > 0 {
		domain = from[i+1:]
	}
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", headerSafe(m.Subject)))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(id), domain)
	b.WriteString("Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	body := strings.ReplaceAll(m.Body, "\r\n", "\n")
	if _, err := qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n"))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	b.WriteString("\r\n")
	return b.Bytes(), nil
}

// Send delivers one message to every recipient.
func (c *SMTPConfig) Send(ctx context.Context, m Message) error {
	if err := c.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	if c.Mode == ModePlainRelay {
		if err := c.privateOnly(ctx); err != nil {
			return err
		}
	}
	from, _ := cleanAddr(c.From)
	var to []string
	for _, t := range c.To {
		a, _ := cleanAddr(t)
		to = append(to, a)
	}
	raw, err := Render(from, to, m, time.Now())
	if err != nil {
		return err
	}
	dial := c.Dial
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("alert: conectar a %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	name := c.ServerName
	if name == "" {
		name = c.Host
	}
	tc := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12, RootCAs: c.RootCAs}
	if c.Mode == ModeTLS {
		tconn := tls.Client(conn, tc)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("alert: TLS com %s: %w", addr, err)
		}
		conn = tconn
	}
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("alert: SMTP %s: %w", addr, err)
	}
	defer func() { _ = cl.Close() }()
	if err := cl.Hello("possessio-ops"); err != nil {
		return err
	}
	if c.Mode == ModeStartTLS {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return fmt.Errorf("alert: %s não oferece STARTTLS; use plain-relay só se for um relay interno", addr)
		}
		if err := cl.StartTLS(tc); err != nil {
			return fmt.Errorf("alert: STARTTLS com %s: %w", addr, err)
		}
	}
	if c.Username != "" {
		if ok, _ := cl.Extension("AUTH"); !ok {
			return fmt.Errorf("alert: %s não oferece AUTH", addr)
		}
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.Host)); err != nil {
			return fmt.Errorf("alert: autenticação SMTP: %w", err)
		}
	}
	if err := cl.Mail(from); err != nil {
		return err
	}
	for _, t := range to {
		if err := cl.Rcpt(t); err != nil {
			return fmt.Errorf("alert: destinatário %s recusado: %w", t, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}
