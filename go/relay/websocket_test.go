// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pcontext"
	"possessiosec.com/possessio/go/server"
)

// BK-WS04, ST-1301: a WebSocket of an application with a relay passes through it and outlives the relay's
// ReadTimeout (60 s in possessio-relay, 1 s here): the edge's idle and duration limits govern the connection, not a
// deadline left on the hijacked connection.
func TestRelayCarriesWebSocketPastReadTimeout(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "upgrade expected", http.StatusBadRequest)
			return
		}
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(c, brw) // echo
	}))
	t.Cleanup(app.Close)
	up, _ := url.Parse(app.URL)
	now := time.Unix(1_800_000_000, 0)
	clock := server.Clock(func() time.Time { return now })
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := server.AssertionKey{Kid: "k1", Priv: priv}.PublicJWKS()
	h, err := New(Config{Verifier: &pcontext.Verifier{Keys: server.NewJwksResolver(func() (string, error) { return jwks, nil }, time.Minute, clock),
		Issuer: issuer, Audience: audience, Clock: clock, Replay: server.NewMemoryReplayCache(clock)},
		Origin: origin, Upstream: up, Mode: Observe, Log: log.New(&bytes.Buffer{}, "", 0), Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewUnstartedServer(h)
	front.Config.ReadTimeout = time.Second
	front.Start()
	t.Cleanup(front.Close)

	c, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "GET /socket.io/?EIO=4&transport=websocket HTTP/1.1\r\nHost: app.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("handshake through the relay: %v %v", resp, err)
	}
	time.Sleep(1500 * time.Millisecond)
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c, "ping")
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Fatalf("WebSocket cut after the relay's ReadTimeout: %q %v", got, err)
	}
}
