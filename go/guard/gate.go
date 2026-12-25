// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"sort"

	"possessiosec.com/possessio/go/gate"
)

// GateExtension liga o guard ao gate como extensão que só restringe (BK-E21, S-0014): o gate chama depois de
// identidade e posse, e o guard só pode trocar uma permissão por recusa.
type GateExtension struct{ Service *Service }

// Name é o nome curto para log e métricas.
func (GateExtension) Name() string { return "guard" }

// FromGate converte o pedido do gate. Sem BodySeen o adaptador não viu o corpo, e o guard aplica só cabeçalhos,
// caminho, query e tamanho declarado (e patch de corpo em enforce recusa, A1).
func FromGate(q *gate.CheckRequest) *Request {
	r := NewRequest(q.Method, q.RawPath)
	names := make([]string, 0, len(q.Headers))
	for k := range q.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range q.Headers[k] {
			r.Header(k, v)
		}
	}
	if q.BodySeen {
		r.Body(q.Body)
	} else {
		r.HeadersOnly()
		r.cut = len(q.Body) > 0
	}
	return r
}

// Review mantém a permissão que o guard aceita e troca pela recusa tipada a que ele recusa; nunca solta uma recusa.
func (x GateExtension) Review(ctx *gate.Context, proposed gate.Decision) (*gate.Decision, error) {
	if !proposed.Forward {
		return nil, nil
	}
	d := x.Service.Evaluate(FromGate(ctx.Request))
	if d.Forwards() {
		return nil, nil
	}
	return refusal(d, proposed), nil
}

func refusal(d Decision, proposed gate.Decision) *gate.Decision {
	kind := "deny"
	if d.Action == StepUp {
		kind = "challenge"
	}
	return &gate.Decision{Kind: kind, Status: d.Status, Reason: d.GateReason(), Mode: proposed.Mode, RouteID: proposed.RouteID,
		Remove: proposed.Remove, ResponseHeaders: map[string]string{"content-type": "application/json"}, Body: d.ResponseBody()}
}
