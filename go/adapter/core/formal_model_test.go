// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/internal/formalobs"
	"possessiosec.com/possessio/go/internal/seeded"
)

// Ligação do adaptador com o modelo formal (formal/PossessioFormal/Suite/Adapter.lean, adapter).
//
// Pedidos com cabeçalhos sorteados (de identidade, com os prefixos reservados, do desafio e de sinal de risco,
// fingerprint TLS, XFCC, o cabeçalho de certificado da borda e cabeçalhos comuns), em caixa variada, de chamador
// de borda ou não, com ou sem certificado declarado à parte, com ou sem cabeçalho de certificado configurado, e
// um gate que decide qualquer coisa, falha ou não existe. O teste grava os nomes que chegaram ao gate, a remoção
// para o backend (os dois como conjunto) e a decisão do veredito.

func TestAdapterFormalModel(t *testing.T) {
	rnd := seeded.New(20261209)
	pass := append(append([]string{}, challenge.Headers...), challenge.SignalHeaders...)
	pool := append(append(append([]string{}, gate.IdentityHeaders...), pass...),
		"possessio-deceive-session", "x-possessio-tenant", "possessio-x", XFCC, ClientCertHeader, ClientCertChainHeader, "x-client-cert",
		"authorization", "dpop", "accept", "content-type", "x-request-id")
	kinds := []string{"allow", "monitor-allow", "deny", "challenge", "respond"}
	modes := []string{"enforce", "monitor", "off"}
	caseOf := func(h string) string {
		switch rnd.IntN(3) {
		case 0:
			return strings.ToUpper(h)
		case 1:
			parts := strings.Split(h, "-")
			for i, p := range parts {
				if p != "" {
					parts[i] = strings.ToUpper(p[:1]) + p[1:]
				}
			}
			return strings.Join(parts, "-")
		}
		return h
	}
	var lines []formalobs.Line
	for n := 0; n < 1500; n++ {
		r := Request{Method: "GET", Path: "/x", Headers: map[string][]string{}, Caller: Caller{ID: "c", Edge: rnd.IntN(2) == 0}}
		for k := rnd.IntN(8); k > 0; k-- {
			r.Headers[caseOf(pool[rnd.IntN(len(pool))])] = []string{"v"}
		}
		switch rnd.IntN(5) {
		case 1:
			r.Cert = &ClientCert{SHA256: "AB01"}
		case 2:
			r.Cert = &ClientCert{}
		case 3:
			r.Cert = &ClientCert{PEM: "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n"}
		}
		a := &Adapter{}
		if rnd.IntN(2) == 0 {
			a.CertificateHeader = "X-Client-Cert"
		}
		// fonte: vazia (segue a regra do gate), padrão, xfcc ou header (S-0062)
		a.CertificateSource = []string{"", gate.CertSourceRFC9440, gate.CertSourceXFCC, gate.CertSourceHeader}[rnd.IntN(4)]
		fg := &fakeGate{}
		obsGate := map[string]any{"available": true}
		switch rnd.IntN(6) {
		case 0:
			obsGate = map[string]any{"available": false}
		case 1:
			fg.err = errors.New("tempo esgotado")
			obsGate = map[string]any{"available": false}
			a.Gate = fg
		default:
			d := gate.Decision{Forward: rnd.IntN(2) == 0, Kind: kinds[rnd.IntN(len(kinds))], Status: []int{200, 401, 403, 429, 503}[rnd.IntN(5)],
				Mode: modes[rnd.IntN(3)]}
			var remove []string
			for k := rnd.IntN(4); k > 0; k-- {
				h := pool[rnd.IntN(len(pool))]
				d.Remove = append(d.Remove, caseOf(h))
				remove = append(remove, h)
			}
			fg.d = d
			a.Gate = fg
			obsGate = map[string]any{"available": true, "forward": d.Forward, "kind": d.Kind, "status": d.Status, "mode": d.Mode, "remove": orEmpty(remove)}
		}
		var names []string
		for k := range r.Headers {
			names = append(names, strings.ToLower(k))
		}
		sort.Strings(names)
		declared := []string{}
		if r.Cert != nil {
			for k := range r.Cert.declared(a.source(), strings.ToLower(a.CertificateHeader)) {
				declared = append(declared, k)
			}
			sort.Strings(declared)
		}
		_, activeSet := a.certNames()
		active := []string{}
		for k := range activeSet {
			active = append(active, k)
		}
		sort.Strings(active)
		cr, _ := a.Translate(r)
		v := a.Check(r)
		var toGate []string
		for k := range cr.Headers {
			toGate = append(toGate, k)
		}
		mode := v.Mode
		if mode == "" {
			mode = "-"
		}
		lines = append(lines, formalobs.Line{ID: fmt.Sprintf("adapter-%04d", n), Obs: map[string]any{
			"pass": pass, "fp": challenge.HeaderTLSFingerprint, "fixed": gate.IdentityHeaders, "certHeader": strings.ToLower(a.CertificateHeader),
			"headers": orEmpty(names), "edge": r.Caller.Edge, "certDeclared": r.Cert != nil, "declared": declared, "active": active, "gate": obsGate,
		}, Code: map[string]any{"kind": fmt.Sprintf("%t:%s:%d:%s", v.Forward, v.Kind, v.Status, mode),
			"reason": setString(toGate) + "|" + setString(v.UpstreamRemove)}})
	}
	formalobs.Check(t, 3, "adapter-observations.json", "go/adapter/core/formal_model_test.go (TestAdapterFormalModel)", lines, 1000)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// setString escreve os nomes como conjunto: sem repetição, em ordem, separados por vírgula.
func setString(s []string) string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}
