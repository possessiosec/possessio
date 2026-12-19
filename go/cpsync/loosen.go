// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"reflect"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/server"
)

// Ordem de força do require (control-plane-sync §5.1). dpop e dbsc não se comparam.
var requireRank = map[string]int{"dbsc-or-dpop": 0, "dpop": 1, "dpop+device": 2, "dpop+device+mtls": 3}

func stronger(n, o string) bool {
	if n == o {
		return true
	}
	// dbsc-or-dpop aceita sessão presa ao aparelho ou DPoP. mtls e dpop-or-mtls aceitam token preso ao certificado sem
	// nenhum dos dois, que a rota antiga recusava: não são "ao menos tão fortes" (Suite/RequireOrder.lean,
	// before_misses_cert_only).
	if o == "dbsc-or-dpop" {
		return n == "dbsc" || n == "dpop" || n == "dpop+device" || n == "dpop+device+mtls"
	}
	// S-0063: mtls (token preso ao certificado) e dpop não se comparam; dpop-or-mtls aceita qualquer um dos dois e é
	// mais fraco que cada um; só dpop+device+mtls é mais forte que mtls.
	switch {
	case o == "dpop-or-mtls":
		return n == "dpop" || n == "mtls" || n == "dpop+device" || n == "dpop+device+mtls"
	case o == "mtls":
		return n == "dpop+device+mtls"
	case n == "mtls" || n == "dpop-or-mtls":
		return false
	}
	rn, okN := requireRank[n]
	ro, okO := requireRank[o]
	return okN && okO && n != "dbsc" && o != "dbsc" && rn >= ro
}

var modeRank = map[string]int{"off": 0, "monitor": 1, "enforce": 2}

func superset(n, o []string) bool {
	have := map[string]bool{}
	for _, s := range n {
		have[s] = true
	}
	for _, s := range o {
		if !have[s] {
			return false
		}
	}
	return true
}

func sameSet(a, b []string) bool { return superset(a, b) && superset(b, a) }

func asStrict(n, o *RouteSpec) bool {
	return stronger(n.Require, o.Require) && superset(n.StepUp, o.StepUp) && (o.ACR == "" || n.ACR == o.ACR)
}

func relaxed(mode string) bool { return mode == "monitor" || mode == "off" }

// routeKey é a chave de casamento do gate: sem caixa e sem barra final.
func routeKey(base string) string {
	k := strings.ToLower(base)
	if len(k) > 1 && strings.HasSuffix(k, "/") {
		k = k[:len(k)-1]
	}
	if k == "" {
		k = "/"
	}
	return k
}

func pathOf(r *RouteSpec) (key string, prefix bool) {
	if strings.HasSuffix(r.Match, "/**") {
		return routeKey(strings.TrimSuffix(r.Match, "/**")), true
	}
	return routeKey(r.Match), false
}

func under(x, p string) bool { return p == "/" || x == p || strings.HasPrefix(x, p+"/") }

func overlaps(a, b *RouteSpec) bool {
	if len(a.Methods) > 0 && len(b.Methods) > 0 {
		common := false
		for _, m := range a.Methods {
			for _, n := range b.Methods {
				common = common || m == n
			}
		}
		if !common {
			return false
		}
	}
	ka, pa := pathOf(a)
	kb, pb := pathOf(b)
	switch {
	case pa && pb:
		return under(ka, kb) || under(kb, ka)
	case pa:
		return under(kb, ka)
	case pb:
		return under(ka, kb)
	}
	return ka == kb
}

// coversRoute comprova que uma rota anterior abrange todos os métodos e caminhos da nova.
func coversRoute(old, next *RouteSpec) bool {
	if len(old.Methods) > 0 && (len(next.Methods) == 0 || !superset(old.Methods, next.Methods)) {
		return false
	}
	okey, oprefix := pathOf(old)
	nkey, nprefix := pathOf(next)
	if oprefix {
		return under(nkey, okey)
	}
	return !nprefix && okey == nkey
}

var defaultRoute = RouteSpec{ID: "default", Match: "/**", Require: "dpop", Mode: "enforce"}

// Loosenings mostra mudanças que afrouxam ou cuja segurança não foi comprovada (control-plane-sync §5.1).
func Loosenings(st *State, b *Bundle) []string {
	out, _ := classifyPolicyChange(st, b)
	return out
}

// classifyPolicyChange distingue a mudança comprovadamente permissiva da mudança indeterminada.
// A exceção de emergência só vale para mudanças classificadas, não para evidência inconclusiva.
func classifyPolicyChange(st *State, b *Bundle) (out []string, indeterminate bool) {
	unproven := func(reason string) {
		indeterminate = true
		out = append(out, reason)
	}
	old := map[string]*RouteSpec{}
	for i := range st.Policy.Routes {
		old[st.Policy.Routes[i].ID] = &st.Policy.Routes[i]
	}
	now := map[string]*RouteSpec{}
	for i := range b.Policy.Routes {
		now[b.Policy.Routes[i].ID] = &b.Policy.Routes[i]
	}
	for _, o := range st.Policy.Routes {
		n := now[o.ID]
		id := "route " + o.ID
		if n == nil {
			out = append(out, id+": removed")
			continue
		}
		if n.Match != o.Match || !sameSet(n.Methods, o.Methods) || n.Origin != o.Origin || backendOf(n) != backendOf(&o) {
			out = append(out, id+": match")
		}
		if !stronger(n.Require, o.Require) {
			out = append(out, id+": require "+o.Require+" -> "+n.Require)
		}
		if !superset(n.StepUp, o.StepUp) {
			out = append(out, id+": stepUp")
		}
		if o.ACR != "" && n.ACR != o.ACR {
			out = append(out, id+": acr")
		}
		if modeRank[n.Mode] < modeRank[o.Mode] {
			out = append(out, id+": mode "+o.Mode+" -> "+n.Mode)
		} else if relaxed(n.Mode) && relaxed(o.Mode) && n.ExpiresAt.After(o.ExpiresAt) {
			out = append(out, id+": "+n.Mode+" extended")
		}
	}
	// O gate escolhe a rota pelo host quando há mais de uma origem (RouteForHost). Se nenhuma rota antiga era da origem
	// padrão, a primeira que for declara um host novo: nos outros caminhos dele, e nos hosts que ninguém declara, o
	// pedido deixa de seguir as rotas antigas e cai na rota padrão, que pode ser mais fraca. Rota nova com origem
	// escrita já pede a assinatura local mais abaixo.
	defaultOriginKnown := len(st.Policy.Routes) == 0
	for _, o := range st.Policy.Routes {
		defaultOriginKnown = defaultOriginKnown || o.Origin == ""
	}
	for i := range b.Policy.Routes {
		n := &b.Policy.Routes[i]
		if old[n.ID] != nil {
			continue
		}
		id := "route " + n.ID
		if n.Origin == "" && !defaultOriginKnown {
			unproven(id + ": first route on the default origin changes host selection")
		}
		isRelaxed := relaxed(n.Mode)
		if isRelaxed {
			out = append(out, id+": new in "+n.Mode)
		}
		weaker := !asStrict(n, &defaultRoute)
		redirects := false
		destinationProven := false
		overlapsAny := false
		for _, o := range st.Policy.Routes {
			o := o
			overlapsAny = overlapsAny || overlaps(n, &o)
			if overlaps(n, &o) && !asStrict(n, &o) {
				weaker = true
			}
			// Rota nova por cima de uma existente, com outra origem ou outro backend, muda para onde vai o
			// tráfego que a existente protegia: é a mesma mudança que "match" numa rota que já existe.
			if overlaps(n, &o) {
				sameDestination := n.Origin == o.Origin && backendOf(n) == backendOf(&o)
				redirects = redirects || !sameDestination
				destinationProven = destinationProven || (sameDestination && coversRoute(&o, n))
			}
		}
		// Fora de qualquer rota existente, o tráfego era da rota padrão: só é o mesmo destino com a origem padrão e
		// o backend "default" escrito. O backend implícito é o id da rota (como no gate), nunca "nenhum".
		if !overlapsAny && n.Origin == "" && backendOf(n) == defaultRoute.ID {
			destinationProven = true
		}
		if !destinationProven {
			// O estado de sync não contém a origem da rota padrão. Não presumir equivalência.
			unproven(id + ": default destination equivalence unknown")
		}
		if redirects && !isRelaxed {
			out = append(out, id+": new and redirects an overlapping route")
		}
		if weaker && !isRelaxed {
			out = append(out, id+": new and weaker than an overlapping route")
		}
	}
	for k := range b.Trust.DeviceCASet {
		if !st.Trust.DeviceCASet[k] {
			out = append(out, "deviceCa: added")
			break
		}
	}
	for k := range b.Trust.JWKSSet {
		if !st.Trust.JWKSSet[k] {
			out = append(out, "jwks: added")
			break
		}
	}
	if unknownJWKSBindings(st.Trust, b.Trust) {
		unproven("jwks: retained key binding equivalence unknown")
	}
	if st.Policy.Posture.Paranoia() && !b.Policy.Posture.Paranoia() {
		out = append(out, "posture: paranoia -> normal") // sair de paranoia afrouxa (BK-O11)
	}
	if st.Policy.Posture.Paranoia() && b.Policy.Posture.Paranoia() && crsOf(b.Policy.Posture) < crsOf(st.Policy.Posture) {
		out = append(out, "posture: crs level lowered") // BK-O14
	}
	out = append(out, reonboardLoosenings(st.Policy.Reonboard, b.Policy.Reonboard)...)
	if st.Trust.HasDeviceCA && !b.Trust.HasDeviceCA {
		out = append(out, "deviceCa: dropped")
	}
	if st.Trust.HasJWKS && !b.Trust.HasJWKS {
		out = append(out, "jwks: dropped")
	}
	if st.Trust.HasCRL && !b.Trust.HasCRL {
		out = append(out, "crl: dropped")
	}
	// Tirar um certificado da lista de revogados devolve a ele o acesso: é afrouxamento, como largar a lista.
	if st.Trust.HasCRL && b.Trust.HasCRL {
		kept := map[string]bool{}
		for _, x := range b.Trust.Revoked {
			kept[x] = true
		}
		for _, x := range st.Trust.Revoked {
			if !kept[x] {
				out = append(out, "crl: entry removed")
				break
			}
		}
	}
	sort.Strings(out)
	return out, indeterminate
}

func crsOf(p PostureSpec) int64 {
	if p.CRSLevel == 0 {
		return 2
	}
	return p.CRSLevel
}

// reonboardLoosenings compara a política de aparelho (BK-O56..O58), com os padrões preenchidos: tipo mais frouxo,
// tetos maiores, regra do aparelho mais frouxa ou modo mais frouxo afrouxam e pedem a segunda assinatura.
func reonboardLoosenings(oldSpec, nextSpec ReonboardSpec) []string {
	o, n := oldSpec.Normal(), nextSpec.Normal()
	var out []string
	if cardinalityRank[n.Cardinality] > cardinalityRank[o.Cardinality] {
		out = append(out, "reonboard: cardinality "+o.Cardinality+" -> "+n.Cardinality)
	}
	if n.MaxPasskeysPerAccount > o.MaxPasskeysPerAccount {
		out = append(out, "reonboard: more passkeys per account")
	}
	if n.MaxAccountsPerPasskey > o.MaxAccountsPerPasskey {
		out = append(out, "reonboard: more accounts per passkey")
	}
	if deviceLockRank[n.DeviceLock] < deviceLockRank[o.DeviceLock] {
		out = append(out, "reonboard: device lock "+o.DeviceLock+" -> "+n.DeviceLock)
	}
	if dbscRank[n.DBSC] < dbscRank[o.DBSC] {
		out = append(out, "reonboard: dbsc "+o.DBSC+" -> "+n.DBSC)
	}
	if bindingRank[n.Binding] < bindingRank[o.Binding] {
		out = append(out, "reonboard: binding "+o.Binding+" -> "+n.Binding)
	}
	if n.PresumeDays < o.PresumeDays {
		out = append(out, "reonboard: shorter presumption under attack")
	}
	prev := map[string]GrantSpec{}
	for _, g := range o.Grants {
		prev[g.ID] = g
	}
	for _, g := range n.Grants {
		if p, ok := prev[g.ID]; !ok || p.wider(g) {
			out = append(out, "reonboard: grant "+g.ID)
		}
	}
	if modeRank[n.Mode] < modeRank[o.Mode] {
		out = append(out, "reonboard: mode "+o.Mode+" -> "+n.Mode)
	}
	return out
}

// O thumbprint identifica o material da chave, mas não o vínculo publicado (kid e metadados).
// Uma alteração nesses dados não é uma remoção comprovadamente restritiva nem a mesma política.
func unknownJWKSBindings(old, next Trust) bool {
	before := make(map[string]map[string]bool)
	for _, k := range old.JWKS {
		tp, err := server.Thumbprint(k)
		entry, canonErr := Canonical(k)
		if err != nil || canonErr != nil {
			return true
		}
		if before[tp] == nil {
			before[tp] = make(map[string]bool)
		}
		before[tp][entry] = true
	}
	for _, k := range next.JWKS {
		tp, err := server.Thumbprint(k)
		entry, canonErr := Canonical(k)
		if err != nil || canonErr != nil {
			return true
		}
		if bindings := before[tp]; bindings != nil && !bindings[entry] {
			return true
		}
	}
	return false
}

// DiffSummary resume a mudança para o registro local e o SIEM (BK-R15): +id rota nova, -id removida, ~id mudada,
// e contagens das listas. Sem conteúdo de chave ou certificado.
func DiffSummary(st *State, b *Bundle) string {
	old := map[string]RouteSpec{}
	for _, r := range st.Policy.Routes {
		old[r.ID] = r
	}
	var parts []string
	seen := map[string]bool{}
	for _, n := range b.Policy.Routes {
		seen[n.ID] = true
		o, had := old[n.ID]
		switch {
		case !had:
			parts = append(parts, "+"+n.ID)
		case canonOf(o.raw) != canonOf(n.raw):
			parts = append(parts, "~"+n.ID)
		}
	}
	for _, o := range st.Policy.Routes {
		if !seen[o.ID] {
			parts = append(parts, "-"+o.ID)
		}
	}
	sort.Strings(parts)
	s := "routes " + strings.Join(parts, " ")
	if len(parts) == 0 {
		s = "routes ="
	}
	s += " crl " + itoa(int64(len(st.Trust.Revoked))) + "->" + itoa(int64(len(b.Trust.Revoked)))
	s += " deviceCa " + itoa(int64(len(st.Trust.DeviceCA))) + "->" + itoa(int64(len(b.Trust.DeviceCA)))
	s += " jwks " + itoa(int64(len(st.Trust.JWKS))) + "->" + itoa(int64(len(b.Trust.JWKS)))
	if postureOf(st.Policy.Posture) != postureOf(b.Policy.Posture) {
		s += " posture " + postureOf(st.Policy.Posture) + "->" + postureOf(b.Policy.Posture)
	}
	if o, n := st.Policy.Reonboard.Normal(), b.Policy.Reonboard.Normal(); !reflect.DeepEqual(o, n) {
		s += " reonboard " + o.Cardinality + "/" + o.DeviceLock + "->" + n.Cardinality + "/" + n.DeviceLock
		if len(o.Grants) != len(n.Grants) {
			s += " grants " + itoa(int64(len(o.Grants))) + "->" + itoa(int64(len(n.Grants)))
		}
	}
	return s
}

func canonOf(m map[string]any) string {
	s, _ := Canonical(m)
	return s
}

func postureOf(p PostureSpec) string {
	if p.Paranoia() {
		return "paranoia"
	}
	return "normal"
}

// PolicyChanges previews a proposed policy against the current state (the
// console's Protections screen, S-0041): it validates the policy with the same
// schema as a bundle and returns loosenings or changes not proven equivalent
// (BK-R14). The verifier always requires a local signature for the latter.
func PolicyChanges(cur *State, policy map[string]any) ([]string, error) {
	if unknownMembers(map[string]any{"policy": policy}) {
		return nil, errUnknown
	}
	p, err := parsePolicy(policy)
	if err != nil {
		return nil, err
	}
	if !p.AntiDowngrade {
		return nil, errMalformed
	}
	return Loosenings(cur, &Bundle{Policy: p, Trust: cur.Trust}), nil
}

// backendOf é o backend efetivo da rota: sem o campo, o gate usa o id da rota (gate/config.go), e é esse o
// destino que vai para a asserção e para a exceção de cabeçalhos em claro.
func backendOf(r *RouteSpec) string {
	if r.Backend != "" {
		return r.Backend
	}
	return r.ID
}

// wider diz se next alarga a liberação g: mais contas, mais tempo, sujeito mais largo ou função de operador.
func (g GrantSpec) wider(next GrantSpec) bool {
	return next.Accounts > g.Accounts || next.Until.After(g.Until) || next.CreatedAt.Before(g.CreatedAt) ||
		g.Passkey != "" && next.Passkey != g.Passkey || g.Device != "" && next.Device != g.Device || next.Role != g.Role
}
