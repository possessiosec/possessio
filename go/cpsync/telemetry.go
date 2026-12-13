// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"context"
	"log"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/gate"
)

// Telemetry conta decisões por rota, decisão e motivo para a telemetria upstream opt-in (BK-R16). É um
// gate.DecisionLog que lê de cada registro só esses três campos; token, proof, cookie, certificado, jkt, aparelho,
// usuário, rid e chamador nem entram no contador. Rota ou motivo fora do padrão de identificador opaco vira "other".
type Telemetry struct {
	mu     sync.Mutex
	from   time.Time
	counts map[[3]string]int64
}

// NewTelemetry começa a janela em from.
func NewTelemetry(from time.Time) *Telemetry {
	return &Telemetry{from: from, counts: map[[3]string]int64{}}
}

var opaqueRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

var decisions = set("allow", "monitor-allow", "deny", "challenge", "respond")

func opaque(s string, empty bool) string {
	if s == "" && empty {
		return ""
	}
	if opaqueRe.MatchString(s) {
		return s
	}
	return "other"
}

// Record conta uma decisão.
func (t *Telemetry) Record(r gate.DecisionRecord) {
	d := r.Decision
	if !decisions[d] {
		d = "other"
	}
	k := [3]string{opaque(r.Route, false), d, opaque(r.Reason, true)}
	t.mu.Lock()
	t.counts[k]++
	t.mu.Unlock()
}

// Snapshot devolve a janela como JSON canônico e começa outra em to:
// {"counts":[{"decision","n","reason","route"}],"from":s,"to":s,"v":1}.
func (t *Telemetry) Snapshot(to time.Time) []byte {
	t.mu.Lock()
	counts, from := t.counts, t.from
	t.counts, t.from = map[[3]string]int64{}, to
	t.mu.Unlock()
	keys := make([][3]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return strings.Join(keys[i][:], "\x00") < strings.Join(keys[j][:], "\x00") })
	list := make([]any, 0, len(keys))
	for _, k := range keys {
		list = append(list, map[string]any{"route": k[0], "decision": k[1], "reason": k[2], "n": counts[k]})
	}
	s, _ := Canonical(map[string]any{"v": int64(1), "from": from.Unix(), "to": to.Unix(), "counts": list})
	return []byte(s)
}

// Pusher envia um snapshot.
type Pusher interface {
	Push(ctx context.Context, body []byte) error
}

// RunTelemetry envia um snapshot a cada interval. Falha no envio perde a janela: telemetria nunca vira fila.
func RunTelemetry(ctx context.Context, t *Telemetry, p Pusher, interval time.Duration, clock func() time.Time) {
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			if err := p.Push(ctx, t.Snapshot(clock())); err != nil {
				log.Printf("cpsync: telemetria não enviada: %v", err)
			}
		}
	}
}

type tee []gate.DecisionLog

func (t tee) Record(r gate.DecisionRecord) {
	for _, l := range t {
		l.Record(r)
	}
}

// Tee repassa cada decisão a todos os logs (nil é ignorado).
func Tee(logs ...gate.DecisionLog) gate.DecisionLog {
	var t tee
	for _, l := range logs {
		if l != nil {
			t = append(t, l)
		}
	}
	return t
}

// CRLExtension recusa, depois do núcleo, a requisição cujo certificado de cliente está na CRL do bundle aplicado.
// É uma gate.DecisionExtension: só restringe, e o gate garante isso.
type CRLExtension struct {
	mu      sync.RWMutex
	revoked map[string]bool
}

// NewCRLExtension começa vazia.
func NewCRLExtension() *CRLExtension { return &CRLExtension{revoked: map[string]bool{}} }

// Set troca a lista inteira.
func (c *CRLExtension) Set(x5ts []string) {
	m := make(map[string]bool, len(x5ts))
	for _, x := range x5ts {
		m[x] = true
	}
	c.mu.Lock()
	c.revoked = m
	c.mu.Unlock()
}

// Revoked diz se x5t#S256 está revogado.
func (c *CRLExtension) Revoked(x5t string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.revoked[x5t]
}

// Name é o nome da extensão.
func (c *CRLExtension) Name() string { return "cpsync-crl" }

// Review recusa com 403 mtls.REVOKED uma decisão que deixaria passar um certificado revogado.
func (c *CRLExtension) Review(ctx *gate.Context, proposed gate.Decision) (*gate.Decision, error) {
	if !proposed.Forward || ctx.X5tS256 == nil || !c.Revoked(*ctx.X5tS256) {
		return nil, nil
	}
	return &gate.Decision{Kind: "deny", Status: 403, Reason: "mtls.REVOKED", Mode: proposed.Mode, RouteID: proposed.RouteID,
		Remove: proposed.Remove, Body: `{"error":"forbidden","reason":"mtls.REVOKED"}`}, nil
}
