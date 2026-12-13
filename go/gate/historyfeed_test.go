// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/server"
)

// BK-DH19, ST-400: o feed de histórico leva só o caminho normalizado e os nomes da query, nunca valores; a decisão
// é a mesma com e sem feed; o log de decisão continua sem caminho (BK-S4).
func TestHistoryFeedCarriesOnlyNormalizedPath(t *testing.T) {
	cfgText := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[]}`
	cfg, err := ParseConfig(cfgText, time.Unix(1_800_000_000, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	req := func() *CheckRequest {
		return &CheckRequest{RequestID: "r-77", Method: "GET", RawPath: "/v1/contas/12345678/extrato?inicio=2026-01-01&token=segredo",
			Headers: map[string][]string{"authorization": {"Bearer eyJ.eyJzdWIiOiJ1c2VyLTEifQ.x"}}}
	}
	plain := NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{}, Options{Audit: &memLog{}})
	var feedBuf, logBuf bytes.Buffer
	feed := NewHistoryFeed(&feedBuf, 16)
	dl := NewJSONDecisionLog(&logBuf, 16, cfg.Hash)
	fed := NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{}, Options{Audit: dl, HistoryFeed: feed})
	a, b := plain.Check(req()), fed.Check(req())
	feed.Close()
	dl.Close()
	if a.Kind != b.Kind || a.Status != b.Status || a.Reason != b.Reason {
		t.Fatalf("o feed mudou a decisão: %+v × %+v", a, b)
	}
	line := strings.TrimSpace(feedBuf.String())
	f, err := history.ParseFeed(line)
	if err != nil || f.RID != "r-77" || f.Path != "/v1/contas/#/extrato" || strings.Join(f.Params, ",") != "inicio,token" {
		t.Fatalf("feed %q: %+v %v", line, f, err)
	}
	for _, bad := range []string{"12345678", "segredo", "2026-01-01", "eyJ"} {
		if strings.Contains(line, bad) {
			t.Fatalf("feed com %q: %s", bad, line)
		}
	}
	if strings.Contains(logBuf.String(), "/v1/contas") || strings.Contains(logBuf.String(), `"path"`) {
		t.Fatalf("o log de decisão ganhou caminho: %s", logBuf.String())
	}
}

// BK-DH19: fila cheia descarta e conta, nunca bloqueia o pedido.
func TestHistoryFeedNeverBlocks(t *testing.T) {
	f := &HistoryFeed{ch: make(chan string), done: make(chan struct{})} // fila sem espaço e sem leitor
	done := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			f.Offer("r", "/x", nil)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Offer bloqueou com a fila cheia")
	}
	if f.Dropped.Load() != 50 {
		t.Fatalf("50 descartes contados, li %d", f.Dropped.Load())
	}
}
