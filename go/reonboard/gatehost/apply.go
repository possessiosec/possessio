// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gatehost

import (
	"errors"
	"reflect"
	"strings"
	"time"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/reonboard"
)

// Postura e política de aparelho vindas do plano de controle (BK-O18).
//
// O sync (go/cpsync) já conferiu as assinaturas e a regra de só apertar com uma delas antes de chamar Apply. O motor
// confere de novo com as mesmas assinaturas (reonboard.ApplyPosture e reonboard.CheckPolicyChange): uma falha de um
// lado não basta para afrouxar. A configuração local (PostureChange, PolicyChange) vale até o primeiro bundle e só
// assina como local.

// Applier é o que Apply usa do reonboard.Engine.
type Applier interface {
	SetPosture(ch reonboard.PostureChange) error
	SetPolicy(p reonboard.Policy, signers []reonboard.Signer) error
	Posture() reonboard.PostureState
	Policy() reonboard.Policy
}

// Apply leva ao motor a postura e a política de aparelho de um bundle aplicado. É o RunnerOptions.Reonboard do gate.
// Postura antes da política: entrar em paranoia com a regra under-attack já prende os aparelhos na mesma passada.
func Apply(e Applier, u cpsync.ReonboardUpdate) error {
	signers := make([]reonboard.Signer, 0, len(u.Signers))
	for _, s := range u.Signers {
		signers = append(signers, reonboard.Signer{Role: s.Role, Kid: s.Kid})
	}
	ch := PostureFromBundle(u.Posture, signers)
	cur := e.Posture()
	var errs []error
	if !samePosture(cur, ch) {
		errs = append(errs, e.SetPosture(ch))
	}
	if u.Policy != nil {
		p := PolicyFromBundle(*u.Policy, e.Policy())
		if !samePolicy(e.Policy(), p) {
			errs = append(errs, e.SetPolicy(p, signers))
		}
	}
	return errors.Join(errs...)
}

// PostureFromBundle traduz a postura do bundle para o motor.
func PostureFromBundle(p cpsync.PostureSpec, signers []reonboard.Signer) reonboard.PostureChange {
	ch := reonboard.PostureChange{Posture: reonboard.Normal, Signers: signers}
	if p.Paranoia() {
		ch.Posture, ch.Owner, ch.ReviewBy = reonboard.Paranoia, p.Owner, p.ReviewBy
		ch.Lookback = time.Duration(p.LookbackDays) * 24 * time.Hour
		ch.CRSLevel = int(p.CRSLevel)
	}
	return ch
}

// PolicyFromBundle traduz a política de aparelho do bundle; os grupos de contas compartilhadas vêm da política atual
// (são pseudônimos de conta e não viajam no bundle).
func PolicyFromBundle(s cpsync.ReonboardSpec, cur reonboard.Policy) reonboard.Policy {
	n := s.Normal()
	return reonboard.Policy{Kind: reonboard.Cardinality(n.Cardinality), MaxPasskeysPerAccount: int(n.MaxPasskeysPerAccount),
		MaxAccountsPerPasskey: int(n.MaxAccountsPerPasskey), Groups: cur.Groups, Mode: reonboard.Mode(n.Mode),
		DeviceLock: reonboard.DeviceLock(n.DeviceLock), DBSC: reonboard.DBSCMode(n.DBSC), Binding: reonboard.Binding(n.Binding),
		PresumeDays: int(n.PresumeDays), Grants: grantsFromBundle(n.Grants)}
}

func grantsFromBundle(gs []cpsync.GrantSpec) []reonboard.Grant {
	var out []reonboard.Grant
	for _, g := range gs {
		out = append(out, reonboard.Grant{ID: g.ID, Passkey: g.Passkey, Device: g.Device, Accounts: int(g.Accounts), Role: g.Role,
			Created: g.CreatedAt, Until: g.Until})
	}
	return out
}

func samePosture(cur reonboard.PostureState, ch reonboard.PostureChange) bool {
	if !cur.Paranoid() {
		return ch.Posture != reonboard.Paranoia
	}
	crs := ch.CRSLevel
	if crs == 0 {
		crs = reonboard.DefaultCRSLevel
	}
	return ch.Posture == reonboard.Paranoia && cur.Owner == ch.Owner && cur.ReviewBy.Equal(ch.ReviewBy) && cur.CRSLevel == crs
}

func samePolicy(a, b reonboard.Policy) bool {
	if len(a.Groups) != len(b.Groups) {
		return false
	}
	for k, v := range a.Groups {
		if b.Groups[k] != v {
			return false
		}
	}
	norm := func(p reonboard.Policy) reonboard.Policy {
		p.Groups = nil
		if p.Mode == "" {
			p.Mode = reonboard.ModeEnforce
		}
		if p.DeviceLock == "" {
			p.DeviceLock = reonboard.LockOff
		}
		if p.DBSC == "" {
			p.DBSC = reonboard.DBSCRequired
		}
		if p.Binding == "" {
			p.Binding = reonboard.BindPasskey
		}
		if p.PresumeDays == 0 {
			p.PresumeDays = reonboard.DefaultPresumeDays
		}
		return p
	}
	na, nb := norm(a), norm(b)
	return na.Kind == nb.Kind && na.MaxPasskeysPerAccount == nb.MaxPasskeysPerAccount && na.MaxAccountsPerPasskey == nb.MaxAccountsPerPasskey &&
		na.Mode == nb.Mode && na.DeviceLock == nb.DeviceLock && na.DBSC == nb.DBSC &&
		na.Binding == nb.Binding && na.PresumeDays == nb.PresumeDays && reflect.DeepEqual(na.Grants, nb.Grants)
}

// PolicyChange lê a política de aparelho da configuração local do gate, o parâmetro administrativo antes do primeiro
// bundle: {"cardinality":"one_to_one"|"one_to_many"|"many_to_many","maxPasskeysPerAccount":1..20,
// "maxAccountsPerPasskey":1..20 (só many_to_many),"deviceLock":"off"|"under-attack"|"always","dbsc":"required"|"off","binding":"passkey"|"device"|"both","presumeDays":30..180,"grants":[...],"mode":"enforce"|"monitor"|"off"}.
// Membro ausente vale o padrão. Assinada como local: apertar vale com ela; afrouxar em execução exige a segunda.
func PolicyChange(raw []byte) (reonboard.Policy, []reonboard.Signer, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return reonboard.Policy{}, nil, ErrConfig
	}
	// a mesma validação do bundle: o que a configuração local aceita, o plano de controle também aceita
	st, err := cpsync.PolicyFromJSON(map[string]any{"antiDowngrade": true, "routes": []any{}, "reonboard": m})
	if err != nil {
		return reonboard.Policy{}, nil, ErrConfig
	}
	p := PolicyFromBundle(st.Reonboard, reonboard.Policy{})
	if !p.Valid() || strings.TrimSpace(string(p.Kind)) == "" {
		return reonboard.Policy{}, nil, ErrConfig
	}
	return p, []reonboard.Signer{localSigner}, nil
}
