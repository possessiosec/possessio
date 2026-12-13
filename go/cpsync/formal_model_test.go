// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/formalobs"
)

// Ligação do sync com o modelo formal (formal/PossessioFormal/Suite/Sync.lean, Suite.Sync.decide).
//
// Para cada bundle dos casos de contrato, em vários estados, pisos e relógios, o teste pergunta a cada peça em
// separado o que ela diz (envelope com assinaturas, esquema, organização e tempo; a segunda assinatura local; a
// versão e o digest; o piso anti-downgrade; a postura; classifyPolicyChange) e grava junto o que Verify decidiu. O
// oráculo do modelo decide sobre as mesmas respostas e formal/check.ts exige o mesmo tipo e o mesmo motivo.

const posturePrefix = "posture: "

func syncObservation(raw []byte, st *State, fl *Floor, now time.Time) (map[string]any, map[string]any) {
	b, local, refused := envelope(raw, fl, now, options{})
	obs := map[string]any{"pre": "", "local": local, "stVersion": st.Version, "stParanoia": st.Policy.Posture.Paranoia()}
	if refused != nil {
		obs["pre"] = refused.Reason
	} else {
		loosened, indeterminate := classifyPolicyChange(st, b)
		policy := false
		for _, l := range loosened {
			if !strings.HasPrefix(l, posturePrefix) {
				policy = true
			}
		}
		obs["version"] = b.Version
		obs["sameDigest"] = b.Digest == st.Digest
		obs["antiDowngrade"] = b.Policy.AntiDowngrade
		obs["paranoia"] = b.Policy.Posture.Paranoia()
		obs["loosensPolicy"] = policy
		obs["indeterminate"] = indeterminate
	}
	d := Verify(raw, st, fl, now)
	return obs, map[string]any{"kind": d.Kind, "reason": d.Reason}
}

func TestSyncFormalModel(t *testing.T) {
	cf := loadContract(t)
	fl, err := FloorFromJSON(cf.floor, cf.org)
	if err != nil {
		t.Fatal(err)
	}
	// O piso sem a segunda chave: a assinatura local passa a ser de quem o piso não conhece.
	noSecond := *fl
	noSecond.second = nil
	floors := []struct {
		name string
		fl   *Floor
	}{{"floor", fl}, {"no-second", &noSecond}}

	// Estados tirados de outros bundles válidos dos casos: a política de um contra o bundle de outro dá mudanças
	// que afrouxam, que apertam e que não se provam, com e sem a segunda assinatura.
	var others []*State
	for _, c := range cf.cases {
		if b, _, r := envelope([]byte(c["bundle"].(string)), fl, time.Unix(cf.now, 0), options{allowExpired: true}); r == nil {
			others = append(others, b.State())
		}
	}
	var lines []formalobs.Line
	for ci, c := range cf.cases {
		raw := []byte(c["bundle"].(string))
		stJSON := cf.initial
		if s, ok := c["state"].(map[string]any); ok {
			stJSON = s
		}
		base, err := StateFromJSON(stJSON)
		if err != nil {
			t.Fatal(err)
		}
		now := cf.now
		if n, ok := c["now"].(int64); ok {
			now = n
		}
		// A versão do bundle, quando o envelope passa, para pôr o estado antes, na mesma e depois dela.
		bv := int64(3)
		if b, _, r := envelope(raw, fl, time.Unix(now, 0), options{}); r == nil {
			bv = b.Version
		}
		var states []struct {
			name string
			st   *State
		}
		add := func(name string, st *State) {
			states = append(states, struct {
				name string
				st   *State
			}{name, st})
		}
		add("case", base)
		seenV := map[int64]bool{}
		for _, v := range []int64{0, bv - 1, bv, bv + 1} {
			if v < 0 || seenV[v] {
				continue
			}
			seenV[v] = true
			for _, sameDigest := range []bool{false, true} {
				st := *base
				st.Version = v
				if sameDigest {
					if b, _, r := envelope(raw, fl, time.Unix(now, 0), options{}); r == nil {
						st.Digest = b.Digest
					}
				} else {
					st.Digest = "outro"
				}
				for _, paranoia := range []bool{false, true} {
					s := st
					if paranoia {
						s.Policy.Posture = PostureSpec{Value: "paranoia", Owner: "soc", ReviewBy: time.Unix(now, 0).Add(24 * time.Hour)}
					} else {
						s.Policy.Posture = PostureSpec{}
					}
					add(fmt.Sprintf("v%d-%t-%t", v, sameDigest, paranoia), &s)
				}
			}
		}
		for j := 0; j < 6 && len(others) > 0; j++ {
			o := *others[(ci*7+j*5)%len(others)]
			o.Version = 0
			add(fmt.Sprintf("other%d", j), &o)
		}
		clocks := []struct {
			name string
			at   int64
		}{{"now", now}, {"past", now - 400*86400}, {"future", now + 400*86400}}
		for _, f := range floors {
			for _, s := range states {
				for _, k := range clocks {
					if (f.name != "floor" || s.name != "case") && k.name != "now" && s.name != "case" {
						continue // relógio e piso só variam no estado do caso, para não multiplicar recusas iguais
					}
					obs, code := syncObservation(raw, s.st, f.fl, time.Unix(k.at, 0))
					lines = append(lines, formalobs.Line{ID: fmt.Sprintf("%s/%s/%s/%s", c["id"], f.name, s.name, k.name), Obs: obs, Code: code})
				}
			}
		}
	}
	formalobs.Check(t, 2, "control-plane-sync-observations.json", "go/cpsync/formal_model_test.go (TestSyncFormalModel)", lines, 2000)
}
