// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/formalobs"
	prng "possessiosec.com/possessio/go/internal/seeded"
)

// Ligação com formal/PossessioFormal/Suite/AppSession.lean: sequências de pedidos sobre as mesmas sessões. Cada passo
// grava o que as peças dizem (decisão anterior, sessão no endereço, nome com dois valores, sessões lidas, usuário
// provado, guarda no ar, instante) e, do código, o resultado e o dono e o prazo de cada sessão depois dele.
func TestAppSessionFormalModel(t *testing.T) {
	const ttl = 300
	values := []string{"PHPSESSID=s0", "PHPSESSID=s1", "JSESSIONID=s2.n1", "JSESSIONID=s3"}
	outcome := map[string]string{"session.OUTSIDE_COOKIE": "outsideCookie", "session.AMBIGUOUS": "ambiguous",
		"unavailable.SESSION_OWNERS": "unavailable", "session.PROOF_REQUIRED": "proofRequired", "session.OTHER_SUBJECT": "otherSubject", "x.BEFORE": "refusedBefore"}
	rng := prng.New(20261217)
	var lines []formalobs.Line
	for i := range 1200 {
		base := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		now := base
		owners := NewMemorySessionOwners(func() time.Time { return now })
		g := &Gate{owners: owners}
		cfg := &Config{AppSessions: AppSessions{TTL: ttl * time.Second, names: map[string]bool{"phpsessid": true, "jsessionid": true}}}
		index := map[string]int{}
		for k, v := range values {
			keys, _ := cfg.AppSessions.readings([]string{v})
			index[keys[0]] = k
		}
		users := map[string]int{}
		steps := []map[string]any{}
		var acts, states []string
		for range 6 {
			now = now.Add(time.Duration(rng.IntN(200)) * time.Second)
			e := &eval{cfg: cfg, route: &Route{ID: "r"}, mode: "monitor", req: &CheckRequest{RawPath: "/a", Headers: map[string][]string{}}}
			if rng.IntN(12) == 0 {
				e.req.RawPath = "/a;jsessionid=s2"
			}
			for range rng.IntN(3) {
				e.req.Headers["cookie"] = append(e.req.Headers["cookie"], values[rng.IntN(len(values))])
			}
			proven := 0 // do sorteio, não do código: assim um erro em provenOwner também aparece
			if u := rng.IntN(4); u > 0 {
				e.claims, e.certChecked = map[string]any{"sub": fmt.Sprint("u", u)}, true
				users[e.provenOwner()] = u
				if rng.IntN(6) == 0 {
					e.failure = "x.FAILED" // passou por causa do modo: não provou
				} else {
					proven = u
				}
			}
			up := rng.IntN(10) > 0
			g.owners = owners
			if !up {
				g.owners = brokenOwners{}
			}
			before := Decision{Forward: true}
			if rng.IntN(10) == 0 {
				before = Decision{Reason: "x.BEFORE"}
			}
			keys, ambiguous := cfg.AppSessions.readings(e.req.Headers["cookie"])
			idx := []int{}
			for _, k := range keys {
				idx = append(idx, index[k])
			}
			st := map[string]any{"forward": before.Forward, "inTarget": cfg.AppSessions.inTarget(e.req.RawPath), "ambiguous": ambiguous,
				"keys": idx, "storeUp": up, "now": int(now.Sub(base).Seconds())}
			if proven > 0 {
				st["proven"] = proven
			}
			steps = append(steps, st)
			d := g.appSession(e, before)
			act := "pass"
			if !d.Forward {
				if act = outcome[d.Reason]; act == "" {
					t.Fatalf("motivo inesperado: %+v", d)
				}
			}
			acts = append(acts, act)
			state := make([]string, len(values))
			for k := range state {
				state[k] = "-"
			}
			for k, o := range owners.m {
				state[index[k]] = fmt.Sprintf("%d:%d", users[o.owner], int(o.until.Sub(base).Seconds()))
			}
			states = append(states, strings.Join(state, ";"))
		}
		lines = append(lines, formalobs.Line{ID: fmt.Sprintf("appsession-%04d", i), Obs: map[string]any{"ttl": ttl, "steps": steps},
			Code: map[string]any{"kind": strings.Join(acts, ","), "reason": strings.Join(states, " ")}})
	}
	formalobs.Check(t, 2, "app-session-observations.json", "go/gate/appsession_model_test.go (TestAppSessionFormalModel)", lines, 1000)
}
