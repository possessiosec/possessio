// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"net/http"
	"time"
)

// Aparelho preso a uma conta (BK-O57, BK-O58) e desvio para o engano (BK-O64..O66).
//
// O aparelho de um navegador é a chave DBSC provada no pedido: é o que o atacante não copia junto com um cookie. Com a
// regra "um aparelho, uma conta" ligada, a primeira conta que a chave abre com passkey fica sendo a dela; outra conta
// na mesma chave é suspeita. Apagar a chave e registrar outra dá um aparelho novo, que precisa de passkey de novo: a
// regra não troca a passkey por nada mais fraco, ela impede que um aparelho autenticado sirva a várias contas.
//
// Desviar é responder ao aparelho suspeito com a zona de engano em vez da aplicação, inclusive depois de um login
// bem-sucedido. A conta real segue protegida como antes (credencial suspensa, sessão encerrada, aviso ao dono); o
// desvio só troca a recusa visível por respostas falsas, para que o atacante não saiba que foi visto. O desvio nunca
// encaminha à aplicação: um pedido desviado só recebe a zona ou, sem zona, a recusa de sempre.

// Prazos do desvio e do step-up da exceção por função.
const (
	divertFor      = 24 * time.Hour
	newDeviceGrace = 15 * time.Minute // o aparelho que acabou de matricular a passkey não gera aviso de aparelho novo
	operatorStep   = 5 * time.Minute
)

type diversion struct {
	id    string
	sig   Signal
	until time.Time
}

// DeviceLink é a associação de um aparelho (BK-O57, BK-O59): com Acct vazio, o aparelho provou a passkey Cred; com
// Acct, o aparelho fez login bem-sucedido nessa conta. First é a primeira vez, Confirmed quando o dono provou a conta
// ou uma liberação humana a gravou, Grant a liberação.
type DeviceLink struct {
	Device, Cred, Acct string
	First, LastSeen    time.Time
	Confirmed          time.Time
	Grant              string
}

// DeviceID é o id do aparelho a partir da chave provada: "dbsc:"+jkt no navegador, "dpop:"+jkt no app nativo.
func DeviceID(key string) string {
	if key == "" {
		return ""
	}
	return HashID("dev", []byte(key))
}

// Chaves de desvio: a chave DBSC do aparelho e a sessão de passkey dele.
func dbscKey(jkt string) string { return "dbsc:" + jkt }
func pkKey(id string) string    { return "pk:" + id }

// paranoid e locked leem a postura e a política com e.mu travado.
func (e *Engine) locked() bool { return e.policy.Locked(e.posture.Paranoid()) }

// strict: o navegador precisa de DBSC em toda rota protegida: por padrão (BK-O75), e sempre em paranoia ou com o
// aparelho preso (BK-O70, BK-O57), mesmo que o administrador tenha desligado o DBSC com duas assinaturas.
func (e *Engine) strict() bool { return e.policy.NeedsDBSC() || e.posture.Paranoid() || e.locked() }

// deviceKey é a chave do aparelho da sessão: a DBSC no navegador, a DPoP no app nativo.
func deviceKey(s *pkSession) string {
	if s.dbsc != "" {
		return "dbsc:" + s.dbsc
	}
	return s.native
}

// linkDevice grava (ou renova) a associação do aparelho à passkey. Devolve a associação e se é nova. Com e.mu.
func (e *Engine) linkDevice(dev, cred string, now time.Time) (DeviceLink, bool) {
	links, _ := e.d.Store.DeviceLinks(dev)
	for _, l := range links {
		if l.Cred == cred && l.Acct == "" {
			l.LastSeen = now
			_ = e.d.Store.PutDeviceLink(l)
			return l, false
		}
	}
	l := DeviceLink{Device: dev, Cred: cred, First: now, LastSeen: now}
	_ = e.d.Store.PutDeviceLink(l)
	e.d.Sink.Audit("device_linked", map[string]string{"device": dev, "cred": cred})
	return l, true
}

// reachResult é a decisão do conjunto de contas para um login legado numa sessão de passkey.
type reachResult struct {
	decision LinkDecision
	grant    *Grant
	reason   string // recent, new_device, device, outside
}

// reach decide se a sessão alcança a conta (BK-O51, BK-O57, BK-O59, BK-O67, BK-O68). Com e.mu.
//
// O lado da passkey é a política de correlação sobre as arestas. Com o aparelho preso, entra o lado do aparelho
// conforme a ligação; sob ataque, conta de aresta recente (menos de PresumeDays, sem confirmação depois da
// ativação) e aparelho associado há menos de PresumeDays ficam sob suspeita e pedem o código do e-mail da
// conta. Uma liberação humana em vigor abre o que a política recusaria.
func (e *Engine) reach(s *pkSession, dev, acct string, edges []Edge, now time.Time) reachResult {
	paranoid := e.posture.Paranoid()
	pol := e.policy.Effective(paranoid)
	locked := e.locked()
	suspicious := paranoid && locked
	cut := now.Add(-pol.presume())
	presumed := func(first, confirmed time.Time) bool {
		return !suspicious || first.Before(cut) || !confirmed.IsZero() && !confirmed.Before(e.posture.ActivatedAt)
	}
	devID := DeviceID(dev)
	var pk, own *DeviceLink
	if locked && devID != "" {
		links, _ := e.d.Store.DeviceLinks(devID)
		for i := range links {
			l := &links[i]
			if l.Acct == "" && l.Cred == s.cred {
				pk = l
			}
			if l.Acct == acct {
				own = l
			}
		}
	}
	ownOK := own != nil && presumed(own.First, own.Confirmed)
	out := reachResult{decision: pol.Evaluate(edges, s.cred, acct), reason: "outside"}
	switch {
	case locked && pol.binding() == BindDevice && ownOK:
		// o conjunto mora no aparelho: a conta que ele já tem vale, mesmo fora das arestas da passkey
		out.decision, out.reason = LinkAllowed, ""
	case out.decision == LinkPending:
		out.reason = "pending"
	case out.decision == LinkAllowed && acct != s.acct:
		for _, ed := range edges {
			if ed.Acct == acct && !presumed(ed.First, ed.Confirmed) {
				out.decision, out.reason = LinkPending, "recent"
			}
		}
		if out.decision == LinkAllowed && locked && !ownOK {
			switch pol.binding() {
			case BindPasskey:
				// o aparelho herda as contas da passkey; sob ataque, aparelho novo só a conta principal (decisão A)
				if pk == nil || !presumed(pk.First, pk.Confirmed) {
					out.decision, out.reason = LinkPending, "new_device"
				}
			default:
				out.decision, out.reason = LinkPending, "device"
			}
		}
	}
	if out.decision == LinkAllowed {
		return out
	}
	for i := range pol.Grants {
		g := pol.Grants[i]
		if !g.covers(s.cred, devID, now) {
			continue
		}
		if g.Role != RoleOperator && e.grantUsed(g, edges, devID) >= g.Accounts {
			continue
		}
		out.decision, out.grant = LinkAllowed, &g
		return out
	}
	return out
}

// grantUsed conta as contas que a liberação já gravou. Com e.mu.
func (e *Engine) grantUsed(g Grant, edges []Edge, devID string) int {
	seen := map[string]bool{}
	for _, ed := range edges {
		if ed.Grant == g.ID {
			seen[ed.Acct] = true
		}
	}
	links, _ := e.d.Store.DeviceLinks(devID)
	for _, l := range links {
		if l.Grant == g.ID && l.Acct != "" {
			seen[l.Acct] = true
		}
	}
	return len(seen)
}

// recordAccess grava, depois do login bem-sucedido (HTTP 200 com a sessão da aplicação), a conta no conjunto: na
// aresta da passkey quando a liberação a abriu, e na associação do aparelho com a regra ligada. Devolve se o aparelho
// entrou nesta conta pela primeira vez. Com e.mu.
func (e *Engine) recordAccess(s *pkSession, dev, acct string, edges []Edge, g *Grant, now time.Time) bool {
	if g != nil && g.Role == RoleOperator {
		e.d.Sink.Audit("role_access", map[string]string{"grant": g.ID, "cred": s.cred, "acct": acct, "device": DeviceID(dev)})
		return false
	}
	found := false
	for _, ed := range edges {
		if ed.Acct == acct {
			found = true
			ed.LastSeen, ed.Count = now, ed.Count+1
			_ = e.d.Store.PutEdge(ed)
		}
	}
	if !found && g != nil && (g.Passkey != "" || e.policy.binding() != BindDevice) {
		_ = e.d.Store.PutEdge(Edge{Cred: s.cred, Acct: acct, Status: EdgeActive, First: now, LastSeen: now, Count: 1, Confirmed: now, Grant: g.ID})
		e.d.Sink.Audit("account_linked", map[string]string{"grant": g.ID, "cred": s.cred, "acct": acct, "device": DeviceID(dev)})
	}
	if dev == "" { // sem chave de aparelho (DBSC desligado e navegador legado) não há o que gravar
		return false
	}
	links, _ := e.d.Store.DeviceLinks(DeviceID(dev))
	for _, l := range links {
		if l.Acct == acct {
			l.LastSeen = now
			_ = e.d.Store.PutDeviceLink(l)
			return false
		}
	}
	l := DeviceLink{Device: DeviceID(dev), Cred: s.cred, Acct: acct, First: now, LastSeen: now}
	if g != nil {
		l.Confirmed, l.Grant = now, g.ID
	}
	_ = e.d.Store.PutDeviceLink(l)
	e.d.Sink.Audit("device_account", map[string]string{"device": l.Device, "cred": s.cred, "acct": acct, "grant": l.Grant})
	return true
}

func (e *Engine) purgeDiversions(now time.Time) {
	for k, d := range e.diverted {
		if !now.Before(d.until) {
			delete(e.diverted, k)
		}
	}
}

// markDivert desvia o aparelho pelas chaves dadas ("" ignoradas) e devolve o id do desvio. Com e.mu travado.
func (e *Engine) markDivert(sig Signal, acct string, keys ...string) string {
	now := e.d.Clock.Now()
	id := ""
	for _, k := range keys {
		if k == "dbsc:" || k == "pk:" || k == "" {
			continue
		}
		if d := e.diverted[k]; d != nil && now.Before(d.until) {
			id = d.id
		}
	}
	if id == "" {
		id = e.id()
	}
	n := 0
	for _, k := range keys {
		if k == "dbsc:" || k == "pk:" || k == "" {
			continue
		}
		e.diverted[k] = &diversion{id: id, sig: sig, until: now.Add(divertFor)}
		n++
	}
	if n == 0 {
		return ""
	}
	e.count("device_diverted")
	e.d.Sink.Audit("device_diverted", map[string]string{"divert": id, "signal": string(sig), "acct": acct})
	return id
}

// divertedOf devolve o desvio em vigor para o aparelho do pedido. Com e.mu travado.
func (e *Engine) divertedOf(r Request) *diversion {
	now := e.d.Clock.Now()
	keys := []string{}
	if r.DBSC != "" {
		keys = append(keys, dbscKey(r.DBSC))
	}
	if id, ok := cookie(r.Header, CookiePK); ok {
		keys = append(keys, pkKey(id))
	}
	for _, k := range keys {
		d := e.diverted[k]
		if d == nil {
			continue
		}
		if !now.Before(d.until) {
			delete(e.diverted, k)
			continue
		}
		return d
	}
	return nil
}

// diverted marca a resposta como desvio; fallback é a recusa que vale quando o host não tem zona de engano.
func diverted(id string, sig Signal, fallback Response) Response {
	if fallback.Header == nil {
		fallback.Header = http.Header{}
	}
	fallback.Divert, fallback.DivertID, fallback.DivertSignal = true, id, sig
	fallback.Forwarded, fallback.Deferred = false, false
	return fallback
}

// lockSweep roda quando a regra do aparelho passa a valer (política ou postura): sessão de passkey sem chave de
// aparelho acaba; as outras associam o aparelho à passkey (BK-O58).
func (e *Engine) lockSweep() {
	now := e.d.Clock.Now()
	for _, s := range e.pk {
		dev := deviceKey(s)
		if dev == "" {
			e.endSession(s)
			continue
		}
		e.linkDevice(DeviceID(dev), s.cred, now)
	}
	e.d.Sink.Audit("device_lock_on", map[string]string{"sessions": itoa(len(e.pk))})
}

// ReleaseDiversion tira o aparelho do engano (falso positivo), com o operador na auditoria.
func (e *Engine) ReleaseDiversion(id, operator string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	found := false
	for k, d := range e.diverted {
		if d.id == id {
			delete(e.diverted, k)
			found = true
		}
	}
	if found {
		e.d.Sink.Audit("device_released", map[string]string{"divert": id, "operator": operator})
	}
	return found
}

// Policy devolve a política de correlação aplicada.
func (e *Engine) Policy() Policy {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.policy
}
