// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gatetest

import (
	"encoding/json"
	"testing"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/adapter/envoy"
	"possessiosec.com/possessio/go/adapter/httpapi"
	"possessiosec.com/possessio/go/gate"
)

// BK-X30: todo adaptador passa pelos mesmos casos do gate com os mesmos motivos. Cada caso de
// spec/contract/gate-cases.json roda com o gate real atrás de um adaptador, e o veredito que o gateway
// aplicaria é comparado com o esperado do contrato, como no TestGateContract.

type path struct {
	name string
	run  func(a *core.Adapter, r core.Request) gate.Decision
}

func fromVerdict(v core.Verdict) gate.Decision {
	return gate.Decision{Forward: v.Forward, Kind: v.Kind, Status: v.Status, Reason: v.Reason, Mode: v.Mode, RouteID: v.RouteID,
		Set: v.UpstreamSet, Remove: v.UpstreamRemove, ResponseHeaders: v.ResponseHeaders, Body: v.Body}
}

var paths = []path{
	{"core", func(a *core.Adapter, r core.Request) gate.Decision { return fromVerdict(a.Check(r)) }},
	{"envoy-grpc", func(a *core.Adapter, r core.Request) gate.Decision {
		// o que o Envoy aplica: cabeçalhos escritos e removidos (sem os escritos), ou status, cabeçalhos e corpo
		v := a.Check(r)
		resp := envoy.Response(v)
		if ok := resp.GetOkResponse(); ok != nil {
			set := map[string]string{}
			for _, h := range ok.Headers {
				set[h.Header.Key] = h.Header.Value
			}
			for _, h := range ok.HeadersToRemove {
				if _, both := set[h]; both {
					panic("ext_authz removeria o que acabou de escrever: " + h)
				}
			}
			// o ext_authz não leva tipo, motivo nem modo; o "remove" do contrato inclui o que é escrito por cima
			return gate.Decision{Forward: true, Kind: v.Kind, Status: 200, Reason: v.Reason, Mode: v.Mode, RouteID: v.RouteID,
				Set: set, Remove: append(ok.HeadersToRemove, keys(set)...)}
		}
		den := resp.GetDeniedResponse()
		hs := map[string]string{}
		for _, h := range den.Headers {
			hs[h.Header.Key] = h.Header.Value
		}
		// recusa não chega ao backend: a remoção esperada pelo contrato vale trivialmente
		return gate.Decision{Kind: v.Kind, Status: int(den.Status.Code), Reason: v.Reason, Mode: v.Mode, RouteID: v.RouteID,
			Remove: v.UpstreamRemove, ResponseHeaders: hs, Body: den.Body}
	}},
	{"check-api", func(a *core.Adapter, r core.Request) gate.Decision {
		// pedido e resposta pelo JSON do /v1/check
		hs := map[string][]string{}
		for k, v := range r.Headers {
			hs[k] = v
		}
		in, _ := json.Marshal(map[string]any{"requestId": r.RequestID, "method": r.Method, "path": r.Path, "authority": r.Authority, "headers": hs})
		req, err := httpapi.ParseCheck(string(in), r.Caller)
		if err != nil {
			panic(err)
		}
		var out struct {
			Decision string
			Status   int
			Reason   *string
			Mode     *string
			Route    *string
			Upstream struct {
				Set    map[string]string
				Remove []string
			}
			Response struct {
				Headers map[string]string
				Body    *string
			}
		}
		if err := json.Unmarshal([]byte(httpapi.CheckJSON(a.Check(req))), &out); err != nil {
			panic(err)
		}
		s := func(p *string) string {
			if p == nil {
				return ""
			}
			return *p
		}
		return gate.Decision{Forward: out.Decision == "allow" || out.Decision == "monitor-allow", Kind: out.Decision, Status: out.Status,
			Reason: s(out.Reason), Mode: s(out.Mode), RouteID: s(out.Route), Set: out.Upstream.Set, Remove: out.Upstream.Remove,
			ResponseHeaders: out.Response.Headers, Body: s(out.Response.Body)}
	}},
}

func TestGateContractThroughAdapters(t *testing.T) {
	cases := ContractCases(t, "gate")
	if len(cases) < 57 {
		t.Fatalf("esperava ao menos 57 casos gate, li %d", len(cases))
	}
	for _, p := range paths {
		for _, c := range cases {
			id := c["id"].(string)
			t.Run(p.name+"/"+id, func(t *testing.T) {
				h, err := NewHarness(t, c)
				if err != nil {
					t.Fatalf("configuração recusada: %v", err)
				}
				a := &core.Adapter{Gate: core.InProcess{Gate: h.Gate()}, CertificateSource: h.Config().CertificateSource, CertificateHeader: h.Config().CertificateHeader}
				for i, s := range c["steps"].([]any) {
					step := s.(map[string]any)
					r := step["request"].(map[string]any)
					if d, ok := r["devices"]; ok {
						h.SetDevices(d)
					}
					cr := h.Request(r)
					req := core.Request{RequestID: cr.RequestID, Method: cr.Method, Path: cr.RawPath, Authority: cr.Authority,
						Headers: cr.Headers, Caller: core.Caller{ID: cr.Caller, Edge: cr.EdgeCaller}}
					for _, f := range h.Compare(r, step["expect"].(map[string]any), p.run(a, req)) {
						t.Errorf("passo %d: %s", i+1, f)
					}
				}
			})
		}
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
