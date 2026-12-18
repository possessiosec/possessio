// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
)

// PolicyTarget é o gate visto pelo sync (gate.Gate cumpre).
type PolicyTarget interface {
	ApplyPolicy(routes []any, tag string, now time.Time) error
	SetPolicyStale(stale bool)
}

// Sink recebe os eventos para o SIEM (BK-R15); no gate é o log de decisão JSON. Nunca bloqueia.
type Sink interface {
	Event(kind string, fields map[string]string)
}

// RunnerOptions são as dependências do executor.
type RunnerOptions struct {
	Floor    *Floor
	Baseline *State // configuração local como versão 0
	Store    *Store
	Fetcher  Fetcher
	Target   PolicyTarget
	Sink     Sink
	Changes  *ChangeLog    // registro local (opcional nos testes)
	CRL      *CRLExtension // opcional
	// Posture recebe a postura de cada bundle aplicado (BK-O10); no gate, escreve a camada de runtime do l7, que o
	// desafio e o Envoy leem. Opcional; erro vira alarme cpsync.posture_failed.
	Posture func(PostureSpec) error
	// Reonboard leva ao motor do re-onboarding a postura e a política de aparelho de cada bundle aplicado, com as
	// assinaturas conferidas (BK-O18): o motor aplica de novo a regra de só apertar com uma assinatura. Opcional; erro
	// vira alarme cpsync.reonboard_failed.
	Reonboard func(ReonboardUpdate) error
	Clock     func() time.Time
}

// ReonboardUpdate é o que o bundle aplicado diz ao re-onboarding. Policy nil: o bundle não vale como política (bundle
// gravado recusado no reinício), só a postura paranoia que ele mantém.
type ReonboardUpdate struct {
	Version int64
	Posture PostureSpec
	Policy  *ReonboardSpec
	Signers []Signer
}

func (r *Runner) reonboard(u ReonboardUpdate) {
	if r.o.Reonboard == nil {
		return
	}
	if err := r.o.Reonboard(u); err != nil {
		log.Printf("cpsync: ALARME: postura ou política de aparelho do bundle v%d não aplicada no re-onboarding: %v", u.Version, err)
		r.event("cpsync.reonboard_failed", map[string]string{"version": itoa(u.Version), "posture": postureOf(u.Posture), "severity": "alarm"})
	}
}

// Runner é o ciclo do sync: puxa, verifica, aplica no gate de forma atômica, grava, registra e vigia o prazo.
type Runner struct {
	o       RunnerOptions
	mu      sync.Mutex
	state   *State
	current *Bundle
	stale   bool
	held    bool      // bundle gravado recusado no reinício: rotas em enforce recusam até chegar bundle válido
	holdRef *State    // em espera: a referência antes do que o gravado aperta (âncora ou configuração local)
	anchor  *Decision // âncora conferida no reinício
	jwks    string
}

// NewRunner monta o executor e recarrega o último bundle gravado com a regra de hoje. Um bundle gravado vencido é
// aplicado e a política já nasce vencida (BK-R13). Um bundle gravado recusado (por exemplo, afrouxamento com uma
// assinatura, ou chave que o piso não conhece mais) não vale: o gate não volta calado à configuração local, mais
// frouxa. Fica com as revogações e a postura paranoia do bundle gravado (só apertam), as rotas em enforce recusam
// como em política vencida e sai alarme, até o control plane mandar um bundle que passe.
func NewRunner(o RunnerOptions) (*Runner, error) {
	if o.Floor == nil || o.Baseline == nil || o.Store == nil || o.Fetcher == nil || o.Target == nil {
		return nil, errors.New("cpsync: executor sem piso, estado inicial, armazenamento, cliente ou gate")
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	r := &Runner{o: o, state: o.Baseline}
	now := o.Clock()
	// Referência do reinício: o último bundle aplicado com as duas assinaturas (âncora), conferido de novo contra a
	// configuração local. Um bundle de uma assinatura aceito depois dele (que não afrouxava em relação a ele) é
	// conferido contra ele, não contra a configuração local; sem âncora, a referência é a configuração local.
	ref := o.Baseline
	var anchor Decision
	if a, err := o.Store.LoadAnchor(); err == nil {
		anchor = verify(a, o.Baseline, o.Floor, now, options{allowExpired: true, reload: true})
		if anchor.Kind == KindApply && hasLocal(anchor.Bundle.Signers) {
			ref = anchor.Bundle.State()
			a := anchor
			r.anchor = &a
		} else {
			anchor = Decision{}
		}
	}
	raw, err := o.Store.Load()
	switch {
	case errors.Is(err, os.ErrNotExist):
		// sem bundle gravado, mas houve um (âncora ou registro de mudanças): o estado se perdeu, e isso não é
		// "nunca houve bundle"
		if anchor.Bundle != nil || (o.Changes != nil && o.Changes.HasEntries()) {
			var from []byte
			if anchor.Bundle != nil {
				from = anchor.Bundle.Raw
			}
			r.hold(from, ref, now, "store.MISSING")
		}
	case err != nil:
		return nil, err
	default:
		d := verify(raw, ref, o.Floor, now, options{allowExpired: true, reload: true})
		if d.Kind == KindUnchanged && anchor.Bundle != nil {
			d = anchor // o gravado é a própria âncora
		}
		if d.Kind != KindApply {
			reason := d.Reason
			if reason == "" {
				reason = "bundle.UNCHANGED"
			}
			r.hold(raw, ref, now, reason)
			break
		}
		if ref != o.Baseline {
			r.mu.Lock()
			r.state = ref
			r.mu.Unlock()
		}
		if err := r.apply(d, now, false); err != nil {
			r.hold(raw, ref, now, "bundle.POLICY_REJECTED")
			break
		}
		r.checkDeadline(now)
	}
	return r, nil
}

// hold é o reinício com bundle gravado recusado: nada dele vira política; o que aperta segue valendo. Os bundles
// seguintes são conferidos contra a referência (âncora ou configuração local) com o que aperta do gravado: versão
// (sem rollback), postura paranoia e revogações; tirar qualquer um deles é afrouxar e pede as duas assinaturas.
func (r *Runner) hold(raw []byte, ref *State, now time.Time, reason string) {
	st := *ref
	f := map[string]string{"reason": reason, "severity": "alarm"}
	if raw != nil {
		if s := verify(raw, r.o.Baseline, r.o.Floor, now, options{salvage: true}); s.Kind == KindApply {
			b := s.Bundle
			f["version"] = itoa(b.Version)
			// rotas do gravado que só apertam em relação à referência (recusado por outro motivo, como relógio):
			// elas viram a referência, para que um bundle seguinte que as afrouxe peça as duas assinaturas
			if loosened, indeterminate := classifyPolicyChange(ref, b); len(loosened) == 0 && !indeterminate {
				st.Policy = b.Policy
			}
			if b.Version > st.Version {
				st.Version, st.Digest = b.Version, b.Digest
			}
			if len(b.Trust.Revoked) > 0 {
				st.Trust.Revoked = slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(st.Trust.Revoked), b.Trust.Revoked...))))
				st.Trust.HasCRL = true
				if r.o.CRL != nil {
					r.o.CRL.Set(st.Trust.Revoked)
				}
				f["crl_kept"] = itoa(int64(len(b.Trust.Revoked)))
			}
			if b.Policy.Posture.Paranoia() {
				st.Policy.Posture = b.Policy.Posture
				f["posture_kept"] = "paranoia"
				r.reonboard(ReonboardUpdate{Version: b.Version, Posture: b.Policy.Posture, Signers: b.Signers})
				if r.o.Posture != nil {
					if err := r.o.Posture(b.Policy.Posture); err != nil {
						log.Printf("cpsync: ALARME: postura paranoia do bundle gravado v%d não aplicada: %v", b.Version, err)
						r.event("cpsync.posture_failed", map[string]string{"version": itoa(b.Version), "posture": "paranoia", "severity": "alarm"})
					}
				}
			}
		}
	}
	r.mu.Lock()
	r.held, r.state, r.holdRef = true, &st, ref
	r.mu.Unlock()
	log.Printf("cpsync: ALARME: bundle gravado recusado no reinício (%s); rotas em enforce recusam até chegar bundle válido", reason)
	r.event("cpsync.stored_refused", f)
	r.checkDeadline(now)
}

func hasLocal(signers []Signer) bool {
	for _, s := range signers {
		if s.Role == "local" {
			return true
		}
	}
	return false
}

func (r *Runner) event(kind string, fields map[string]string) {
	if r.o.Sink != nil {
		r.o.Sink.Event(kind, fields)
	}
}

// apply leva a decisão ao gate; só depois de o gate aceitar o estado avança e o bundle é gravado.
func (r *Runner) apply(d Decision, now time.Time, persist bool) error {
	b := d.Bundle
	if err := r.o.Target.ApplyPolicy(b.RoutesJSON(), "bundle-v"+itoa(b.Version), now); err != nil {
		return err
	}
	if persist {
		if err := r.o.Store.Save(b.Raw); err != nil {
			// o gate já usa a política nova; sem gravar, um reinício volta ao anterior. Avisa e segue.
			log.Printf("cpsync: bundle v%d aplicado mas não gravado: %v", b.Version, err)
			r.event("cpsync.store_failed", map[string]string{"version": itoa(b.Version)})
		}
	}
	if persist && hasLocal(b.Signers) {
		// âncora do reinício: o último bundle com as duas assinaturas, gravada depois do bundle (uma queda entre as
		// duas deixa a âncora anterior, que o bundle novo não afrouxa)
		a := d
		r.mu.Lock()
		r.anchor = &a
		r.mu.Unlock()
		if err := r.o.Store.SaveAnchor(b.Raw); err != nil {
			log.Printf("cpsync: âncora v%d não gravada: %v", b.Version, err)
			r.event("cpsync.store_failed", map[string]string{"version": itoa(b.Version), "what": "anchor"})
		}
	}
	prev := r.state
	r.mu.Lock()
	r.state, r.current, r.jwks = b.State(), b, b.JWKSText()
	r.held, r.holdRef = false, nil
	r.mu.Unlock()
	if r.o.CRL != nil {
		r.o.CRL.Set(b.Trust.Revoked)
	}
	if r.o.Posture != nil {
		if err := r.o.Posture(b.Policy.Posture); err != nil {
			log.Printf("cpsync: ALARME: postura %s do bundle v%d não aplicada: %v", postureOf(b.Policy.Posture), b.Version, err)
			r.event("cpsync.posture_failed", map[string]string{"version": itoa(b.Version), "posture": postureOf(b.Policy.Posture), "severity": "alarm"})
		}
	}
	pol := b.Policy.Reonboard
	r.reonboard(ReonboardUpdate{Version: b.Version, Posture: b.Policy.Posture, Policy: &pol, Signers: b.Signers})
	diff := DiffSummary(prev, b)
	if r.o.Changes != nil && persist {
		if err := r.o.Changes.Append(ChangeEntry{At: now, Version: b.Version, PrevVersion: prev.Version, Digest: b.Digest, Diff: diff,
			Loosening: d.Loosening, Loosened: d.Loosened, Signers: b.Signers}); err != nil {
			log.Printf("cpsync: registro local falhou: %v", err)
		}
	}
	kind := "cpsync.applied"
	if !persist {
		kind = "cpsync.loaded"
	}
	fields := map[string]string{"version": itoa(b.Version), "prev_version": itoa(prev.Version), "digest": b.Digest,
		"diff": diff, "loosening": strconv.FormatBool(d.Loosening), "signers": signersText(b.Signers),
		"deadline": b.Deadline.UTC().Format(time.RFC3339), "posture": postureOf(b.Policy.Posture)}
	if d.UnderAttack && persist { // em paranoia o SOC vê cada mudança como alerta
		fields["under_attack"], fields["severity"] = "true", "alarm"
	}
	r.event(kind, fields)
	return nil
}

func (r *Runner) checkDeadline(now time.Time) {
	r.mu.Lock()
	cur := r.current
	was, held := r.stale, r.held
	stale := held || (cur != nil && !now.Before(cur.Deadline))
	r.stale = stale
	r.mu.Unlock()
	r.o.Target.SetPolicyStale(stale)
	if stale && !was && cur != nil && !held {
		log.Printf("cpsync: ALARME: bundle v%d venceu em %s; rotas em enforce recusam até chegar bundle novo", cur.Version, cur.Deadline.UTC().Format(time.RFC3339))
		r.event("cpsync.stale", map[string]string{"version": itoa(cur.Version), "deadline": cur.Deadline.UTC().Format(time.RFC3339), "severity": "alarm"})
	}
	if !stale && was && cur != nil {
		r.event("cpsync.recovered", map[string]string{"version": itoa(cur.Version)})
	}
}

// Tick faz um ciclo. Falha do control plane não muda nada até o prazo do último bundle.
func (r *Runner) Tick(ctx context.Context) Decision {
	now := r.o.Clock()
	defer r.checkDeadline(now)
	raw, err := r.o.Fetcher.Fetch(ctx)
	if err != nil {
		r.event("cpsync.fetch_failed", map[string]string{"error": "unavailable"})
		return refuse("fetch.UNAVAILABLE")
	}
	r.mu.Lock()
	st := r.state
	r.mu.Unlock()
	d := Verify(raw, st, r.o.Floor, now)
	switch d.Kind {
	case KindUnchanged:
		r.mu.Lock()
		held, ref, anchor := r.held, r.holdRef, r.anchor
		r.mu.Unlock()
		if !held {
			return d
		}
		// Em espera, o mesmo bundle servido de novo é conferido contra a referência da espera: a âncora sai da
		// espera; o gravado recusado por um motivo que passou (relógio) sai; o afrouxamento de uma assinatura, não.
		switch {
		case anchor != nil && anchor.Bundle.Digest == d.Bundle.Digest:
			d = *anchor
		default:
			if d = Verify(raw, ref, r.o.Floor, now); d.Kind != KindApply {
				if d.Kind == KindUnchanged {
					return d
				}
				r.event("cpsync.refused", map[string]string{"reason": d.Reason, "held": "true"})
				return d
			}
		}
	case KindRefuse:
		f := map[string]string{"reason": d.Reason}
		if len(d.Loosened) > 0 {
			f["loosened"] = joinShort(d.Loosened)
		}
		log.Printf("cpsync: bundle recusado: %s", d.Reason)
		r.event("cpsync.refused", f)
		return d
	}
	if err := r.apply(d, now, true); err != nil {
		log.Printf("cpsync: o gate recusou a política do bundle v%d: %v", d.Bundle.Version, err)
		r.event("cpsync.refused", map[string]string{"reason": "bundle.POLICY_REJECTED", "version": itoa(d.Bundle.Version)})
		return refuse("bundle.POLICY_REJECTED")
	}
	return d
}

// Run repete Tick a cada interval até ctx acabar.
func (r *Runner) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		r.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Current é o bundle aplicado (nil antes do primeiro).
func (r *Runner) Current() *Bundle {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.current
}

// Stale diz se o prazo do bundle aplicado passou.
func (r *Runner) Stale() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stale
}

// JWKS é o JWKS do IdP do bundle aplicado, ou "".
func (r *Runner) JWKS() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jwks
}

func joinShort(l []string) string {
	s := ""
	for i, x := range l {
		if i > 0 {
			s += "; "
		}
		if len(s)+len(x) > 512 {
			return s + "…"
		}
		s += x
	}
	return s
}
