// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"strings"
	"testing"

	"possessiosec.com/possessio/go/challenge"
)

// Desafio (S-0032) sobre o gate da integração: extensões (guard, deceive), log de decisão (BK-X31) e modo/rota.

type fixedExt struct {
	name string
	d    *Decision
}

func (x fixedExt) Name() string                                     { return x.name }
func (x fixedExt) Review(_ *Context, _ Decision) (*Decision, error) { return x.d, nil }

type chLog struct{ got []DecisionRecord }

func (l *chLog) Record(r DecisionRecord) { l.got = append(l.got, r) }

// BK-CH03: recusa de extensão (guard, deceive) também vem antes do desafio e mantém o próprio status.
func TestExtensionDenyBeatsChallenge(t *testing.T) {
	f := newFixture(t, true)
	f.g.exts = []DecisionExtension{fixedExt{"guard", &Decision{Kind: "deny", Status: 403, Reason: "guard.CONTRACT", Body: `{"error":"forbidden"}`}}}
	f.posture.Set(true)
	d := f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", nil))
	if d.Forward || d.Kind != "deny" || d.Status != 403 || d.Reason != "guard.CONTRACT" {
		t.Fatalf("recusa da extensão vem antes do desafio: %+v", d)
	}
}

// O desafio entra no log de decisão com modo e rota, e o passe sobrevive a uma extensão que repassa.
func TestChallengeLoggedAndPassSurvivesExtension(t *testing.T) {
	f := newFixture(t, true)
	l := &chLog{}
	f.g.audit = l
	f.g.exts = []DecisionExtension{fixedExt{"deceive", &Decision{Forward: true, Kind: "allow", Set: map[string]string{"x-extra": "1"}}}}
	f.posture.Set(true)
	d := f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", nil))
	if d.Kind != "challenge" || d.Status != 429 || d.Mode != "enforce" || d.RouteID != "enroll" {
		t.Fatalf("%+v", d)
	}
	for _, h := range challenge.Headers {
		if !contains(d.Remove, h) {
			t.Errorf("%s fora da remoção no desafio", h)
		}
	}
	if len(l.got) != 1 || l.got[0].Decision != "challenge" || l.got[0].Status != 429 || l.got[0].Reason != "challenge.REQUIRED" ||
		l.got[0].Route != "enroll" || l.got[0].Mode != "enforce" {
		t.Fatalf("log de decisão: %+v", l.got)
	}
	tok := strings.TrimPrefix(d.ResponseHeaders[challenge.HeaderChallenge], "pow ")
	n, err := challenge.Solve(tok, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	d = f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", map[string]string{challenge.HeaderSolution: tok + "~" + n}))
	if !d.Forward || d.ResponseHeaders[challenge.HeaderPass] == "" || d.Set["x-extra"] != "1" || d.Set["possessio-context"] == "" {
		t.Fatalf("passe depois da extensão que repassa: %+v", d)
	}
	if last := l.got[len(l.got)-1]; last.Decision != "allow" || last.Status != 200 {
		t.Fatalf("log de decisão: %+v", last)
	}
}
