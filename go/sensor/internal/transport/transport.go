// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package transport ships envelopes to the collector over outbound mTLS with
// the collector pinned by the SHA-256 of its public key (BK-N62).
package transport

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"possessio/sensor/internal/spool"
)

// Client posts to one URL.
type Client struct {
	url  string
	cert tls.Certificate
	pin  []byte
	http *http.Client

	rejected int64
}

// RefusedError is a collector refusal of one envelope (HTTP 422).
type RefusedError struct{ Body string }

func (e *RefusedError) Error() string { return "transport: collector refused envelope: " + e.Body }

// Rejected counts envelopes the collector refused and the sensor dropped.
func (c *Client) Rejected() int64 { return c.rejected }

// New returns a client with a client certificate and a collector key pin.
func New(rawURL string, cert tls.Certificate, pinSHA256 []byte) *Client {
	c := &Client{url: rawURL, cert: cert, pin: pinSHA256}
	c.http = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     c.tlsConfig(),
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns:        1,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

var errPin = errors.New("transport: collector key does not match the pin")

func (c *Client) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{c.cert},
		// The chain is not used: the collector is identified by its key pin,
		// which also works on hosts whose system trust store is decades old.
		// VerifyConnection (not VerifyPeerCertificate) also runs on resumed sessions.
		InsecureSkipVerify: true, // a identidade é o pin da chave, conferido em VerifyConnection logo abaixo
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errPin
			}
			leaf := cs.PeerCertificates[0]
			h := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			if len(c.pin) != len(h) || subtle.ConstantTimeCompare(h[:], c.pin) != 1 {
				return errPin
			}
			return nil
		},
	}
}

// Send posts one envelope and expects 200.
func (c *Client) Send(w []byte) error {
	u, err := url.Parse(c.url)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("transport: collector URL must be https")
	}
	resp, err := c.http.Post(c.url, "application/json", bytes.NewReader(w))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // corpo lido até o limite abaixo
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		return fmt.Errorf("transport: reading the collector answer: %w", err)
	}
	if resp.StatusCode == http.StatusUnprocessableEntity {
		return &RefusedError{Body: string(bytes.TrimSpace(body))}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("transport: collector answered %d", resp.StatusCode)
	}
	return nil
}

// Flush ships the spool in order and acknowledges each accepted envelope. It
// stops at the first failure and leaves the rest in the spool (BK-N23).
func Flush(sp *spool.Spool, c *Client) (int, error) {
	n := 0
	for {
		id, w, ok := sp.Oldest()
		if !ok {
			return n, nil
		}
		if err := c.Send(w); err != nil {
			var ref *RefusedError
			if !errors.As(err, &ref) {
				return n, err
			}
			c.rejected++ // dropped so it never blocks the rest (BK-N63)
			if err := sp.Ack(id); err != nil {
				return n, err
			}
			continue
		}
		if err := sp.Ack(id); err != nil {
			return n, err
		}
		n++
	}
}

// MaxGet bounds a GET body.
const MaxGet = 1 << 20

// Get fetches rawURL with the same certificate and pin. A 204 returns no
// body and no error.
func (c *Client) Get(rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("transport: URL must be https")
	}
	resp, err := c.http.Get(rawURL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // corpo já lido até o limite
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxGet+1))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNoContent:
		return nil, nil
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("transport: control plane answered %d", resp.StatusCode)
	case len(body) > MaxGet:
		return nil, errors.New("transport: answer too large")
	}
	return body, nil
}

// HTTP returns the pinned HTTP client. Agent enrollment (S-0042) uses it with
// an empty certificate, before the sensor has one.
func (c *Client) HTTP() *http.Client { return c.http }
