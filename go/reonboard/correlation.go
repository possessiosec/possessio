// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import "time"

// Cardinality é o tipo de política de correlação (BK-O51).
type Cardinality string

// Políticas.
const (
	OneToOne   Cardinality = "one_to_one"
	OneToMany  Cardinality = "one_to_many"
	ManyToMany Cardinality = "many_to_many"
)

var cardRank = map[Cardinality]int{OneToOne: 0, OneToMany: 1, ManyToMany: 2}

// DeviceLock é a regra "um aparelho, uma conta" (BK-O57): o aparelho autenticado, a passkey somada à chave DBSC do
// navegador, só entra numa conta. Liga sozinha (always) ou junto com a postura paranoia, o modo "estou sob ataque"
// (under-attack). Desligar ou trocar always por under-attack afrouxa e pede a segunda assinatura local.
type DeviceLock string

// Valores de DeviceLock, do mais frouxo ao mais apertado.
const (
	LockOff         DeviceLock = "off"
	LockUnderAttack DeviceLock = "under-attack"
	LockAlways      DeviceLock = "always"
)

var lockRank = map[DeviceLock]int{LockOff: 0, LockUnderAttack: 1, LockAlways: 2}

// DBSCMode diz se o navegador precisa de sessão presa ao aparelho (DBSC) fora da paranoia (BK-O75). Vem ligado por
// padrão; desligar é afrouxar e exige a segunda assinatura. Em paranoia, e com o aparelho preso a uma conta, o DBSC é
// exigido de qualquer forma.
type DBSCMode string

// Valores de DBSCMode. "" vale required.
const (
	DBSCRequired DBSCMode = "required"
	DBSCOff      DBSCMode = "off"
)

var dbscRank = map[DBSCMode]int{DBSCOff: 0, DBSCRequired: 1}

// Binding diz onde mora o conjunto de contas com o aparelho preso (BK-O59). Com "passkey" (padrão) as contas são da
// passkey e todo aparelho que a prova herda todas; com "device" cada aparelho tem as suas e o novo só alcança a conta
// da passkey; com "both" a conta tem de estar nos dois. Do mais frouxo ao mais apertado.
type Binding string

// Valores de Binding. "" vale passkey.
const (
	BindPasskey Binding = "passkey"
	BindDevice  Binding = "device"
	BindBoth    Binding = "both"
)

var bindRank = map[Binding]int{BindPasskey: 0, BindDevice: 1, BindBoth: 2}

// Prazos da liberação humana e da presunção sob ataque (BK-O67, BK-O68).
const (
	DefaultPresumeDays = 30
	MaxPresumeDays     = 180
	MaxGrantFor        = 90 * 24 * time.Hour
	MaxGrants          = 64
	RoleOperator       = "operator"
)

// Grant é uma liberação humana temporária (BK-O67): enquanto vale, o sujeito (a passkey, o aparelho, ou os dois) entra
// em até Accounts contas fora do conjunto, e cada login bem-sucedido grava a conta no conjunto, que fica depois de a
// liberação vencer. Role "operator" é a exceção por função: não grava contas, pede passkey recente (step-up) e
// registra cada acesso. Criar ou alargar uma liberação é afrouxar: duas assinaturas.
type Grant struct {
	ID       string
	Passkey  string // hash da credencial; "" = qualquer
	Device   string // id do aparelho (DeviceID); "" = qualquer
	Accounts int
	Role     string
	Created  time.Time
	Until    time.Time
}

func (g Grant) valid() bool {
	return g.ID != "" && len(g.ID) <= 64 && (g.Passkey != "" || g.Device != "") && (g.Role == "" || g.Role == RoleOperator) &&
		(g.Role == RoleOperator || g.Accounts >= 1 && g.Accounts <= 20) && !g.Created.IsZero() && g.Until.After(g.Created) &&
		g.Until.Sub(g.Created) <= MaxGrantFor
}

// covers diz se a liberação vale para o par (passkey, aparelho) agora.
func (g Grant) covers(cred, dev string, now time.Time) bool {
	return now.Before(g.Until) && !now.Before(g.Created) && (g.Passkey == "" || g.Passkey == cred) && (g.Device == "" || g.Device == dev)
}

// wider diz se next alarga g: mais contas, mais tempo, sujeito mais largo ou função de operador.
func (g Grant) wider(next Grant) bool {
	return next.Accounts > g.Accounts || next.Until.After(g.Until) || next.Created.Before(g.Created) ||
		g.Passkey != "" && next.Passkey != g.Passkey || g.Device != "" && next.Device != g.Device || next.Role != g.Role
}

// Policy é a política de correlação. Groups mapeia o pseudônimo da conta ao grupo compartilhado.
type Policy struct {
	Kind                  Cardinality
	MaxPasskeysPerAccount int
	MaxAccountsPerPasskey int // só em many_to_many
	Groups                map[string]string
	Mode                  Mode       // normal: enforce por padrão; paranoia: sempre enforce (BK-O53)
	DeviceLock            DeviceLock // "" = off (BK-O57)
	DBSC                  DBSCMode   // "" = required (BK-O75)
	Binding               Binding    // "" = passkey (BK-O59)
	PresumeDays           int        // 0 = 30; sob ataque, só contas com login há mais que isso são presumidas (BK-O68)
	Grants                []Grant    // liberações humanas temporárias (BK-O67)
}

// DefaultPolicy é a política padrão: 1 passkey → 1 conta, 1 conta → até 5 passkeys, sem a regra de um aparelho, com
// DBSC exigido do navegador.
func DefaultPolicy() Policy {
	return Policy{Kind: OneToMany, MaxPasskeysPerAccount: 5, Mode: ModeEnforce, DeviceLock: LockOff, DBSC: DBSCRequired}
}

func (p Policy) binding() Binding {
	if p.Binding == "" {
		return BindPasskey
	}
	return p.Binding
}

func (p Policy) presume() time.Duration {
	if p.PresumeDays == 0 {
		return DefaultPresumeDays * 24 * time.Hour
	}
	return time.Duration(p.PresumeDays) * 24 * time.Hour
}

func (p Policy) dbsc() DBSCMode {
	if p.DBSC == "" {
		return DBSCRequired
	}
	return p.DBSC
}

// NeedsDBSC diz se a política exige DBSC do navegador fora da paranoia (BK-O75).
func (p Policy) NeedsDBSC() bool { return p.dbsc() == DBSCRequired }

func (p Policy) lock() DeviceLock {
	if p.DeviceLock == "" {
		return LockOff
	}
	return p.DeviceLock
}

// Locked diz se a regra "um aparelho, uma conta" vale na postura dada (BK-O57, BK-O58).
func (p Policy) Locked(paranoid bool) bool {
	l := p.lock()
	return l == LockAlways || l == LockUnderAttack && paranoid
}

// Effective é a política que vale na postura dada: com o aparelho preso, a passkey também só entra numa conta,
// mesmo que o tipo seja many_to_many (BK-O57).
func (p Policy) Effective(paranoid bool) Policy {
	if p.Locked(paranoid) && p.Kind == ManyToMany {
		p.Kind = OneToMany
	}
	return p
}

// Valid confere os valores: tipo, tetos, modo e regra do aparelho conhecidos.
func (p Policy) Valid() bool {
	_, kind := cardRank[p.Kind]
	_, lock := lockRank[p.lock()]
	_, dbsc := dbscRank[p.dbsc()]
	_, bind := bindRank[p.binding()]
	if !bind || p.PresumeDays != 0 && (p.PresumeDays < DefaultPresumeDays || p.PresumeDays > MaxPresumeDays) || len(p.Grants) > MaxGrants {
		return false
	}
	ids := map[string]bool{}
	for _, g := range p.Grants {
		if !g.valid() || ids[g.ID] {
			return false
		}
		ids[g.ID] = true
	}
	return kind && lock && dbsc && p.MaxPasskeysPerAccount >= 0 && p.MaxPasskeysPerAccount <= 20 && p.MaxAccountsPerPasskey >= 0 &&
		p.MaxAccountsPerPasskey <= 20 && (p.Mode == "" || p.Mode == ModeEnforce || p.Mode == ModeMonitor || p.Mode == ModeOff)
}

func (p Policy) passkeyCap() int {
	switch {
	case p.Kind == OneToOne:
		return 1
	case p.MaxPasskeysPerAccount <= 0:
		return 5
	}
	return p.MaxPasskeysPerAccount
}

func (p Policy) accountCap() int {
	if p.Kind != ManyToMany {
		return 1
	}
	if p.MaxAccountsPerPasskey <= 0 {
		return 3
	}
	return p.MaxAccountsPerPasskey
}

// Estados de aresta.
const (
	EdgeActive    = "active"
	EdgePending   = "pending"
	EdgeSuspended = "suspended"
)

// Edge é uma aresta (hash da credencial, pseudônimo da conta) (BK-O50). Confirmed é quando o dono provou a conta
// (código do e-mail dela) ou a liberação humana a gravou; sob ataque, conta presumida é a de aresta antiga ou
// confirmada depois da ativação (BK-O68). Grant é a liberação que a gravou.
type Edge struct {
	Cred, Acct      string
	Status          string
	First, LastSeen time.Time
	Count           int
	Confirmed       time.Time
	Grant           string
}

// LinkDecision é o resultado da política para um login legado dentro de uma sessão de passkey.
type LinkDecision int

// Decisões.
const (
	LinkAllowed LinkDecision = iota
	LinkPending
	LinkViolation
)

// Evaluate decide se a credencial pode entrar na conta (BK-O51, BK-O52). As arestas registram o que
// aconteceu; nunca concedem além da política.
func (p Policy) Evaluate(edges []Edge, cred, acct string) LinkDecision {
	var mine []Edge
	for _, e := range edges {
		if e.Cred == cred && e.Status != EdgeSuspended {
			mine = append(mine, e)
		}
	}
	accounts := 0
	var group string
	for _, e := range mine {
		if e.Acct == acct {
			if e.Status == EdgeActive {
				return LinkAllowed
			}
			return LinkPending
		}
		if e.Status == EdgeActive {
			accounts++
			if group == "" {
				group = p.Groups[e.Acct]
			}
		}
	}
	if accounts == 0 || p.Kind != ManyToMany {
		return LinkViolation
	}
	if g := p.Groups[acct]; g == "" || g != group || accounts >= p.accountCap() {
		return LinkViolation
	}
	return LinkPending
}

// Loosens diz se next afrouxa old (BK-O51, BK-O57): tipo mais frouxo, tetos maiores, grupo novo ou maior, modo
// saindo de enforce, a regra do aparelho mais frouxa, o DBSC desligado (BK-O75), a ligação mais frouxa (BK-O59), a
// presunção sob ataque mais curta (BK-O68), ou uma liberação nova ou mais larga (BK-O67). Tirar uma liberação aperta.
func Loosens(old, next Policy) bool {
	loosen := cardRank[next.Kind] > cardRank[old.Kind] ||
		next.passkeyCap() > old.passkeyCap() || next.accountCap() > old.accountCap() ||
		(next.Mode == ModeMonitor || next.Mode == ModeOff) && old.mode() == ModeEnforce ||
		next.Mode == ModeOff && old.mode() == ModeMonitor ||
		lockRank[next.lock()] < lockRank[old.lock()] ||
		dbscRank[next.dbsc()] < dbscRank[old.dbsc()] ||
		bindRank[next.binding()] < bindRank[old.binding()] || next.presume() < old.presume()
	prev := map[string]Grant{}
	for _, g := range old.Grants {
		prev[g.ID] = g
	}
	for _, g := range next.Grants {
		if o, ok := prev[g.ID]; !ok || o.wider(g) {
			loosen = true
		}
	}
	for acct, g := range next.Groups {
		if old.Groups[acct] != g {
			loosen = true
		}
	}
	return loosen
}

// CheckPolicyChange exige a segunda assinatura local para afrouxar (BK-O51, BK-O57); apertar vale com uma.
func CheckPolicyChange(old, next Policy, signers []Signer) error {
	n, twoParty := distinct(signers)
	if n == 0 {
		return ErrNoSignature
	}
	if !next.Valid() {
		return ErrPosture
	}
	if Loosens(old, next) && !twoParty {
		return ErrSecondSignature
	}
	return nil
}

func (p Policy) mode() Mode {
	if p.Mode == "" {
		return ModeEnforce
	}
	return p.Mode
}
