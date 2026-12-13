// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"possessiosec.com/possessio/go/audit"
)

// MaxTimeline é o maior número de entradas numa resposta do endpoint administrativo.
const MaxTimeline = 10000

// NewAdminServer devolve o servidor do endpoint administrativo, só leitura (§6, BK-DH16). Quem chama põe o
// TLSConfig com ClientAuth RequireAndVerifyClientCert e a CA dos clientes; allowed são os nomes comuns aceitos.
func NewAdminServer(s *Store, allowed []string, maxEntries int) *http.Server {
	if maxEntries <= 0 || maxEntries > MaxTimeline {
		maxEntries = MaxTimeline
	}
	a := &admin{s: s, allowed: map[string]bool{}, max: maxEntries}
	for _, n := range allowed {
		a.allowed[n] = true
	}
	return &http.Server{Handler: a, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
}

type admin struct {
	s       *Store
	allowed map[string]bool
	max     int
}

func (a *admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client := ""
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		client = r.TLS.VerifiedChains[0][0].Subject.CommonName
	}
	status, body, subject, count := a.answer(r, client)
	// o acesso entra na trilha antes da resposta; sem trilha, não há resposta (BK-DH16)
	if _, err := a.s.access.Append("history.access", []audit.Field{{K: "client", V: clip(client)}, {K: "method", V: clip(r.Method)},
		{K: "route", V: clip(r.URL.Path)}, {K: "subject", V: subject}, {K: "count", V: count}, {K: "status", V: status}}); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("x-content-type-options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body) // JSON com escape de HTML; cliente que fecha no meio: nada a fazer
}

func clip(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func errBody(code string) any { return map[string]string{"error": code} }

// answer decide a resposta; nunca escreve nada.
func (a *admin) answer(r *http.Request, client string) (status int, body any, subject string, count int) {
	if !a.allowed[client] {
		return http.StatusForbidden, errBody("forbidden"), "", 0
	}
	if r.Method != http.MethodGet {
		return http.StatusMethodNotAllowed, errBody("read_only"), "", 0
	}
	if r.URL.RawPath != "" { // caminho com escape: só a forma crua exata vale
		return http.StatusNotFound, errBody("not_found"), "", 0
	}
	out := func(v any, n int) (int, any, string, int) { return http.StatusOK, v, subject, n }
	switch p := r.URL.Path; {
	case p == "/v1/timeline":
		q := r.URL.Query()
		subject = q.Get("subject")
		if subject == "" {
			subject = q.Get("session")
		}
		if !IsPseudonym(subject) || len(q) != 1 {
			return http.StatusBadRequest, errBody("pseudonym_required"), "", 0
		}
		lines := a.s.Timeline(subject, time.Time{}, a.max)
		raw := make([]json.RawMessage, len(lines))
		for i, l := range lines {
			raw[i] = json.RawMessage(l)
		}
		return out(raw, len(lines))
	case p == "/v1/subjects":
		subs := a.s.Subjects(200)
		return out(subs, len(subs))
	case p == "/v1/holds":
		hs, err := a.s.holds.List()
		if err != nil {
			return http.StatusInternalServerError, errBody("internal"), "", 0
		}
		return out(hs, len(hs))
	case strings.HasPrefix(p, "/v1/holds/"):
		pkg, err := a.s.holds.Get(strings.TrimPrefix(p, "/v1/holds/"))
		if err != nil {
			return http.StatusNotFound, errBody("not_found"), "", 0
		}
		subject = pkg.Subject
		return http.StatusOK, pkg, subject, len(pkg.Lines)
	case p == "/v1/verify":
		rep := a.s.Verify()
		return out(map[string]any{"lines": rep.Lines, "checkpoints": rep.Checkpoints, "broken_at": rep.BrokenAt, "error": rep.Err,
			"starts_after_retention": rep.StartsAfterRetention, "last_hash": rep.LastHash}, rep.Lines)
	}
	return http.StatusNotFound, errBody("not_found"), "", 0
}
