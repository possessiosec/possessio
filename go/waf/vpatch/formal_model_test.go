// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vpatch

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/formalobs"
	"possessiosec.com/possessio/go/internal/seeded"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Ligação da admissão do patch virtual com o modelo formal (formal/PossessioFormal/Suite/EdgeCert.lean,
// Waf.loadable: a primeira admissão e a releitura da mesma série, com o mesmo conteúdo).
//
// Pacotes de verdade, assinados, sorteados com semente fixa: chave fixada, chave desconhecida ou assinatura de outra
// chave; série e última série aceita, com o mesmo payload do último aceito ou outro; emissão no passado, dentro e fora da folga; prazo zero, negativo, de 14 dias e
// de 14 dias e um segundo; vencido; regras permitidas e regras fora da allowlist. As peças, em separado: a
// assinatura Ed25519 do envelope contra a chave fixada e CheckRules nas regras; série e datas vêm do próprio pacote.
// O teste grava junto se Verify aceitou.

func TestVerifyFormalModel(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(make([]byte, 32))
	seed := sha256.Sum256([]byte("outra"))
	other := ed25519.NewKeyFromSeed(seed[:])
	keys := Keys{"vpatch-test-1": priv.Public().(ed25519.PublicKey)}
	rules := [][]string{
		{okRule},
		{okRule, `SecRule REQUEST_URI "^/actuator/" "id:9500003,phase:1,deny,status:403"`},
		{`SecRule ARGS "@rx a" "id:9500001,phase:1,pass"`},
		{`SecRuleRemoveById 949110`},
		{okRule, `SecRule ARGS "@rx a" "id:9500002,phase:1,deny,ctl:ruleEngine=Off"`},
		{`SecRule ARGS "@pmFromFile /etc/passwd" "id:9500001,phase:1,deny"`},
	}
	base := now.Add(-48 * time.Hour)
	rng := seeded.New(20261209)
	var lines []formalobs.Line
	for i := 0; i < 1500; i++ {
		issued := base.Add(time.Duration(rng.IntN(60)) * time.Hour)
		if rng.IntN(6) == 0 {
			issued = now.Add(time.Duration(rng.IntN(12)) * time.Minute) // perto da folga de 5 minutos
		}
		life := []time.Duration{time.Hour, 72 * time.Hour, 72 * time.Hour, 7 * 24 * time.Hour, 7 * 24 * time.Hour, MaxLifetime, MaxLifetime, MaxLifetime + time.Second, 0, -time.Hour}[rng.IntN(10)]
		if rng.IntN(12) == 0 && life > 0 {
			issued = now.Add(-life) // vence exatamente agora
		}
		expires := issued.Add(life)
		serial := int64(1 + rng.IntN(5))
		lastSerial := int64(rng.IntN(6))
		rs := rules[[]int{0, 0, 0, 1, 1, 2, 3, 4, 5}[rng.IntN(9)]]
		if i%30 == 0 { // prazo zero emitido dentro da folga: ainda não vencido, só a regra do prazo recusa
			issued = now.Add(time.Duration(1+rng.IntN(4)) * time.Minute)
			expires = issued
			serial, lastSerial, rs = lastSerial%5+1, lastSerial%5, rules[0]
		}
		pl := payload(func(m map[string]any) {
			m["serial"] = serial
			m["issuedAt"] = issued.Format(time.RFC3339)
			m["expiresAt"] = expires.Format(time.RFC3339)
			m["rules"] = rs
		})
		keyID, signer := "vpatch-test-1", priv
		switch rng.IntN(10) {
		case 0:
			keyID = "vpatch-desconhecida"
		case 1:
			signer = other
		}
		raw := Seal(signer, keyID, pl)
		// As peças: a assinatura do envelope contra a chave fixada e a allowlist das regras.
		env, err := jsonstrict.ParseObject(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		sigOk := false
		if pub, ok := keys[env["keyId"].(string)]; ok {
			sig, ok := b64(env["signature"].(string))
			sigOk = ok && ed25519.Verify(pub, SigningInput(env["payload"].(string)), sig)
		}
		_, rerr := CheckRules(rs)
		// O último aceito: o mesmo payload (a releitura) ou outro conteúdo com o mesmo serial ou não.
		sameContent := rng.IntN(2) == 0
		lastDigest := sha256.Sum256(pl)
		if !sameContent {
			lastDigest = sha256.Sum256(append([]byte("outro "), pl...))
		}
		_, verr := Verify(raw, keys, now, func(string) Last { return Last{Serial: lastSerial, Digest: lastDigest} })
		kind := "accept"
		if verr != nil {
			kind = "refuse"
		}
		at := func(x time.Time) int64 { return x.Unix() - base.Unix() + 10_000_000 }
		lines = append(lines, formalobs.Line{ID: fmt.Sprintf("vpatch-%04d", i), Obs: map[string]any{
			"sigOk": sigOk, "serial": serial, "lastSerial": lastSerial, "issuedAt": at(issued), "expiresAt": at(expires),
			"now": at(now), "rulesOk": rerr == nil, "sameContent": sameContent,
		}, Code: map[string]any{"kind": kind, "reason": string(ReasonOf(verr))}})
	}
	formalobs.Check(t, 3, "vpatch-observations.json", "go/waf/vpatch/formal_model_test.go (TestVerifyFormalModel)", lines, 1000)
}
