// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// BK-W4, BK-W9 e o modelo formal (formal/PossessioFormal/Suite/Passkey.lean, deliver).

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

type fixture struct {
	clock     *fakeClock
	store     *MemoryStore
	ch        *Challenges
	op, other string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	store := NewMemoryStore()
	ch, err := NewChallenges(store, clock.Now, DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	op, _ := OperationHash("POST", "/v1/transfers", []Field{{"amount", "100.00"}, {"to", "BR1234"}})
	other, _ := OperationHash("POST", "/v1/transfers", []Field{{"amount", "9999.00"}, {"to", "BR1234"}})
	return fixture{clock, store, ch, op, other}
}

// accepting é um verificador WebAuthn falso que só aceita o desafio emitido.
func accepting(issued Issued, uv bool) Verifier {
	return func(challenge []byte) (WebAuthnResult, error) {
		return WebAuthnResult{Valid: base64.RawURLEncoding.EncodeToString(challenge) == issued.Challenge, UserVerified: uv}, nil
	}
}

func mustIssue(t *testing.T, f fixture, p Purpose, jkt, op string) Issued {
	t.Helper()
	i, err := f.ch.Issue(p, jkt, op)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestDesafioTem32BytesAleatoriosEValidadePadraoDe2Minutos(t *testing.T) {
	f := newFixture(t)
	a, b := mustIssue(t, f, StepUp, jktA, f.op), mustIssue(t, f, StepUp, jktA, f.op)
	raw, _ := base64.RawURLEncoding.DecodeString(a.Challenge)
	if len(raw) != 32 || a.Challenge == b.Challenge || !a.ExpiresAt.Equal(f.clock.Now().Add(2*time.Minute)) {
		t.Fatal(a, b)
	}
}

func TestValidadeForaDe0a5MinutosRecusada(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Second, 6 * time.Minute} {
		if _, err := NewChallenges(NewMemoryStore(), time.Now, ttl); err == nil {
			t.Fatal(ttl)
		}
	}
}

func TestStepUpExigeHashDaOperacaoEOutrosPropositosNao(t *testing.T) {
	f := newFixture(t)
	if _, err := f.ch.Issue(StepUp, jktA, ""); err == nil {
		t.Fatal("step-up sem op")
	}
	if _, err := f.ch.Issue(Login, jktA, f.op); err == nil {
		t.Fatal("login com op")
	}
	if _, err := f.ch.Issue(StepUp, "", f.op); err == nil {
		t.Fatal("sem jkt")
	}
}

func TestAssercaoComMesmaChaveMesmaOperacaoEUVPassaUmaVez(t *testing.T) { // critério de aceite 3
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, true)); o != OK {
		t.Fatal(o)
	}
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, true)); o != Replayed {
		t.Fatal(o)
	}
}

func TestOutraChaveRecusadaEConsomeODesafio(t *testing.T) {
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	if o := f.ch.Deliver(c.Challenge, jktB, f.op, accepting(c, true)); o != JKTMismatch {
		t.Fatal(o)
	}
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, true)); o != Replayed {
		t.Fatal(o)
	}
}

func TestSemProofRecusado(t *testing.T) {
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	if o := f.ch.Deliver(c.Challenge, "", f.op, accepting(c, true)); o != JKTMismatch {
		t.Fatal(o)
	}
}

func TestOutraOperacaoRecusadaEConsomeODesafio(t *testing.T) {
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	if o := f.ch.Deliver(c.Challenge, jktA, f.other, accepting(c, true)); o != OperationMismatch {
		t.Fatal(o)
	}
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, true)); o != Replayed {
		t.Fatal(o)
	}
}

func TestStepUpSemVerificacaoDoUsuarioRecusado(t *testing.T) {
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, false)); o != NoUserVerification {
		t.Fatal(o)
	}
}

func TestLoginNaoExigeUVComoNoModelo(t *testing.T) {
	f := newFixture(t)
	c := mustIssue(t, f, Login, jktA, "")
	if o := f.ch.Deliver(c.Challenge, jktA, "", accepting(c, false)); o != OK {
		t.Fatal(o)
	}
}

func TestAssercaoInvalidaNaoQueimaODesafio(t *testing.T) { // bad_assertion_does_not_consume
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	invalid := func([]byte) (WebAuthnResult, error) { return WebAuthnResult{Valid: false, UserVerified: true}, nil }
	failing := func([]byte) (WebAuthnResult, error) {
		return WebAuthnResult{Valid: true, UserVerified: true}, fmt.Errorf("x")
	}
	panicking := func([]byte) (WebAuthnResult, error) { panic("x") }
	for _, v := range []Verifier{invalid, failing, panicking} {
		if o := f.ch.Deliver(c.Challenge, jktA, f.op, v); o != BadAssertion {
			t.Fatal(o)
		}
	}
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, nil); o != BadAssertion {
		t.Fatal(o)
	}
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, true)); o != OK {
		t.Fatal(o)
	}
}

func TestVerificadorRecebeODesafioGuardadoNaoUmDoCliente(t *testing.T) {
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	var seen []byte
	f.ch.Deliver(c.Challenge, jktA, f.op, func(ch []byte) (WebAuthnResult, error) {
		seen = ch
		ch[0] ^= 0xff // mexer na cópia não muda o guardado
		return WebAuthnResult{Valid: true, UserVerified: true}, nil
	})
	want, _ := base64.RawURLEncoding.DecodeString(c.Challenge)
	want[0] ^= 0xff
	if !bytes.Equal(seen, want) {
		t.Fatal("verificador não recebeu o desafio guardado")
	}
	s, _ := f.store.Get(c.Challenge)
	if base64.RawURLEncoding.EncodeToString(s.Challenge) != c.Challenge {
		t.Fatal("verificador alterou o desafio guardado")
	}
}

func TestDesafioDesconhecidoOuVencidoRecusado(t *testing.T) {
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	if o := f.ch.Deliver("AAAA", jktA, f.op, accepting(c, true)); o != Unknown {
		t.Fatal(o)
	}
	if o := f.ch.Deliver("", jktA, f.op, accepting(c, true)); o != Unknown {
		t.Fatal(o)
	}
	f.clock.advance(2*time.Minute + time.Second)
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, true)); o != Expired {
		t.Fatal(o)
	}
	if o := f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, true)); o != Unknown {
		t.Fatal(o)
	}
}

func TestConsumoEAtomicoComEntregasConcorrentes(t *testing.T) {
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	const n = 32
	results := make([]Outcome, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			<-start
			results[k] = f.ch.Deliver(c.Challenge, jktA, f.op, accepting(c, true))
		}(i)
	}
	close(start)
	wg.Wait()
	oks := 0
	for _, r := range results {
		switch r {
		case OK:
			oks++
		case Replayed:
		default:
			t.Fatal(r)
		}
	}
	if oks != 1 {
		t.Fatal(oks)
	}
}

func TestDescricoesNaoLevamODesafio(t *testing.T) { // BK-W8
	f := newFixture(t)
	c := mustIssue(t, f, StepUp, jktA, f.op)
	s, _ := f.store.Get(c.Challenge)
	for _, text := range []string{fmt.Sprint(c), fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprint(f.store)} {
		if strings.Contains(text, c.Challenge) {
			t.Fatal(text)
		}
	}
}
