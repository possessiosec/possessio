// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package reonboard implementa o re-onboarding com passkey para aplicações legadas sem MFA e a postura
// `paranoia` (spec/suite/reonboard.md, S-0018 variante 1A): postura assinada que só aperta, cadastro com
// login legado + código por e-mail + passkey, sessão da passkey presa ao DBSC, cookie da aplicação preso à
// sessão da passkey, política de correlação passkey ↔ conta e sinais de suspeita com novo desafio.
//
// O pacote decide; quem o hospeda (o gate) entrega as requisições já com o resultado do DBSC (S-0009) e do
// aparelho nativo (DPoP + cadastro), e encaminha à aplicação pelo Upstream. Nenhuma decisão fica no painel.
package reonboard

import (
	"errors"
	"net/url"
	"strings"
	"time"
)

// Posture é a postura de uma aplicação protegida (BK-O10).
type Posture string

// Posturas.
const (
	Normal   Posture = "normal"
	Paranoia Posture = "paranoia"
)

// Mode é o modo de uma rota (S-0003).
type Mode string

// Modos de rota.
const (
	ModeOff     Mode = "off"
	ModeMonitor Mode = "monitor"
	ModeEnforce Mode = "enforce"
)

// Papéis de assinatura, os mesmos do cpsync (BK-R14).
const (
	RoleControl = "control"
	RoleLocal   = "local"
)

// Signer é uma assinatura já conferida pelo sync do plano de controle (S-0024).
type Signer struct{ Role, Kid string }

// Valores padrão.
const (
	DefaultLookback = 14 * 24 * time.Hour
	MaxLookback     = 90 * 24 * time.Hour
	MaxReview       = 30 * 24 * time.Hour
	DefaultCRSLevel = 2
)

// AlarmReviewOverdue é o alarme da paranoia com a revisão vencida (BK-O15).
const AlarmReviewOverdue = "paranoia_review_overdue"

// Erros da postura e de mudanças de política.
var (
	ErrPosture         = errors.New("reonboard: postura inválida")
	ErrNoSignature     = errors.New("reonboard: mudança sem assinatura")
	ErrSecondSignature = errors.New("reonboard: afrouxar exige a segunda assinatura local (BK-R14)")
)

// PostureChange é o que o bundle verificado traz sobre a postura. Posture vazio é `normal`.
type PostureChange struct {
	Posture  Posture
	Owner    string
	ReviewBy time.Time
	Lookback time.Duration // 0 = 14 dias
	CRSLevel int           // 0 = 2
	Signers  []Signer
}

// PostureState é a postura aplicada.
type PostureState struct {
	Posture     Posture
	Owner       string
	ReviewBy    time.Time
	ActivatedAt time.Time
	EpochStart  time.Time
	CRSLevel    int
}

func (s PostureState) posture() Posture {
	if s.Posture == "" {
		return Normal
	}
	return s.Posture
}

// Paranoid diz se a postura é paranoia.
func (s PostureState) Paranoid() bool { return s.posture() == Paranoia }

// distinct conta assinaturas por kid e diz se há uma local e uma de outro kid.
func distinct(signers []Signer) (n int, twoParty bool) {
	seen := map[string]string{}
	for _, s := range signers {
		if s.Kid != "" && (s.Role == RoleControl || s.Role == RoleLocal) {
			seen[s.Kid] = s.Role
		}
	}
	hasLocal := false
	for _, r := range seen {
		if r == RoleLocal {
			hasLocal = true
		}
	}
	return len(seen), hasLocal && len(seen) >= 2
}

// ApplyPosture aplica uma mudança de postura (BK-O10, BK-O11, BK-O14, BK-O15). Entrar ou apertar: uma
// assinatura. Sair, ou baixar o nível do CRS: duas, uma delas local. A paranoia nunca expira sozinha.
func ApplyPosture(cur PostureState, ch PostureChange, now time.Time) (PostureState, error) {
	n, twoParty := distinct(ch.Signers)
	if n == 0 {
		return cur, ErrNoSignature
	}
	target := ch.Posture
	if target == "" {
		target = Normal
	}
	switch target {
	case Normal:
		if cur.Paranoid() && !twoParty {
			return cur, ErrSecondSignature
		}
		return PostureState{Posture: Normal}, nil
	case Paranoia:
	default:
		return cur, ErrPosture
	}
	if strings.TrimSpace(ch.Owner) == "" || !ch.ReviewBy.After(now) || ch.ReviewBy.Sub(now) > MaxReview {
		return cur, ErrPosture
	}
	lookback := ch.Lookback
	if lookback == 0 {
		lookback = DefaultLookback
	}
	crs := ch.CRSLevel
	if crs == 0 {
		crs = DefaultCRSLevel
	}
	if lookback < 0 || lookback > MaxLookback || crs < 1 || crs > 4 {
		return cur, ErrPosture
	}
	if cur.Paranoid() {
		if crs < cur.CRSLevel && !twoParty {
			return cur, ErrSecondSignature
		}
		next := cur
		next.Owner, next.ReviewBy, next.CRSLevel = ch.Owner, ch.ReviewBy, crs
		return next, nil
	}
	return PostureState{Posture: Paranoia, Owner: ch.Owner, ReviewBy: ch.ReviewBy, ActivatedAt: now,
		EpochStart: now.Add(-lookback), CRSLevel: crs}, nil
}

// Alarms devolve os alarmes da postura no instante dado (BK-O15).
func (s PostureState) Alarms(now time.Time) []string {
	if s.Paranoid() && !now.Before(s.ReviewBy) {
		return []string{AlarmReviewOverdue}
	}
	return nil
}

// RouteMode é o modo efetivo de uma rota: em paranoia toda rota protegida é enforce (BK-O13).
func (s PostureState) RouteMode(configured Mode, public bool) Mode {
	if s.Paranoid() && !public {
		return ModeEnforce
	}
	return configured
}

// PathSet são os caminhos públicos declarados (BK-O16): exatos ou com sufixo `/**`.
type PathSet struct {
	exact    map[string]bool
	prefixes []string
}

// NewPathSet valida e monta a lista.
func NewPathSet(paths []string) (PathSet, error) {
	ps := PathSet{exact: map[string]bool{}}
	for _, p := range paths {
		base, prefix := strings.CutSuffix(p, "/**")
		if !cleanPath(base) && !(prefix && base == "") {
			return PathSet{}, errors.New("reonboard: caminho público inválido")
		}
		if prefix {
			ps.prefixes = append(ps.prefixes, base+"/")
		} else {
			ps.exact[base] = true
		}
	}
	return ps, nil
}

// cleanPath aceita só caminhos absolutos sem segmentos vazios, `.` ou `..`, sem barra invertida e sem
// escape que codifique `/`, `\`, `.` ou `%`. Qualquer outra forma é tratada como protegida.
func cleanPath(p string) bool {
	if p == "" || p[0] != '/' || strings.ContainsAny(p, "\\?#\x00") {
		return false
	}
	low := strings.ToLower(p)
	for _, bad := range []string{"%2f", "%5c", "%2e", "%25", "%00"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	if p == "/" {
		return true
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	_, err := url.PathUnescape(p)
	return err == nil
}

// Public diz se o caminho é público. Caminho fora da lista, ou numa forma ambígua, é protegido.
func (ps PathSet) Public(p string) bool {
	if !cleanPath(p) {
		return false
	}
	if ps.exact[p] {
		return true
	}
	for _, pre := range ps.prefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}
