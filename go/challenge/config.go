// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"errors"
	"path/filepath"
	"time"
)

// Config é o bloco "challenge" de possessio-gate.json (BK-CH30..CH39).
type Config struct {
	When               string // "under-attack" (padrão) ou "always"; desligar não existe
	Provider           string // "native" (padrão), "turnstile" ou "recaptcha-v3"
	DifficultyBits     int
	UnderAttackBits    int
	ChallengeTTL       time.Duration
	PassTTL            time.Duration
	UnderAttackPassTTL time.Duration
	SiteKey, Hostname  string
	Action             string
	MinScore           float64
	UnderAttackScore   float64
	SendRemoteIP       bool
	StaticAttack       bool        // "posture": "paranoia"
	PostureRoot        string      // camada de runtime do possessio-l7
	Score              ScoreConfig // pontuação de risco (S-0033)
}

// ErrConfig é o erro do bloco recusado inteiro.
var ErrConfig = errors.New("challenge: configuração inválida")

func only(m map[string]any, keys ...string) bool {
	ok := map[string]bool{}
	for _, k := range keys {
		ok[k] = true
	}
	for k := range m {
		if !ok[k] {
			return false
		}
	}
	return true
}

func intOf(m map[string]any, k string, d int) (int, bool) {
	v, has := m[k]
	if !has {
		return d, true
	}
	i, ok := v.(int64)
	if !ok || i < -1<<31 || i > 1<<31-1 {
		return 0, false
	}
	return int(i), true
}

func floatOf(m map[string]any, k string, d float64) (float64, bool) {
	v, has := m[k]
	if !has {
		return d, true
	}
	switch x := v.(type) {
	case float64:
		return x, true
	case int64:
		return float64(x), true
	}
	return 0, false
}

func strOf(m map[string]any, k string) (string, bool) {
	v, has := m[k]
	if !has {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

// ParseConfig lê o bloco; nil é o padrão (nativo, só sob ataque). A postura sob ataque só aperta: mais bits,
// passe mais curto e nota mínima maior que no normal, nunca o contrário (BK-CH31).
func ParseConfig(m map[string]any) (Config, error) {
	c := Config{When: "under-attack", Provider: "native"}
	if !only(m, "when", "provider", "difficultyBits", "underAttackBits", "challengeSeconds", "passSeconds",
		"underAttackPassSeconds", "turnstile", "recaptchaV3", "posture", "postureRuntimeRoot", "score") {
		return c, ErrConfig
	}
	var ok bool
	if c.When, ok = strOf(m, "when"); !ok {
		return c, ErrConfig
	}
	if c.When == "" {
		c.When = "under-attack"
	}
	if c.When != "under-attack" && c.When != "always" {
		return c, ErrConfig
	}
	sm, _ := m["score"].(map[string]any)
	if m["score"] != nil && sm == nil {
		return c, ErrConfig
	}
	sc, err := ParseScoreConfig(sm)
	if err != nil {
		return c, ErrConfig
	}
	c.Score = sc
	post, ok := strOf(m, "posture")
	if !ok || post != "" && post != "normal" && post != "paranoia" {
		return c, ErrConfig
	}
	c.StaticAttack = post == "paranoia"
	if c.PostureRoot, ok = strOf(m, "postureRuntimeRoot"); !ok || c.PostureRoot != "" && !filepath.IsAbs(c.PostureRoot) {
		return c, ErrConfig
	}
	if c.Provider, ok = strOf(m, "provider"); !ok {
		return c, ErrConfig
	}
	if c.Provider == "" {
		c.Provider = "native"
	}
	bitsN, ok1 := intOf(m, "difficultyBits", 16)
	bitsA, ok2 := intOf(m, "underAttackBits", max(18, bitsN))
	chS, ok3 := intOf(m, "challengeSeconds", 120)
	passS, ok4 := intOf(m, "passSeconds", 600)
	passA, ok5 := intOf(m, "underAttackPassSeconds", min(300, passS))
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 ||
		bitsN < 12 || bitsN > 26 || bitsA < bitsN || bitsA > 26 ||
		chS < 30 || chS > 300 || passS < 60 || passS > 3600 || passA < 30 || passA > passS {
		return c, ErrConfig
	}
	c.DifficultyBits, c.UnderAttackBits = bitsN, bitsA
	c.ChallengeTTL = time.Duration(chS) * time.Second
	c.PassTTL, c.UnderAttackPassTTL = time.Duration(passS)*time.Second, time.Duration(passA)*time.Second

	ext := func(name string, keys ...string) (map[string]any, bool) {
		for _, other := range []string{"turnstile", "recaptchaV3"} {
			if other != name && m[other] != nil {
				return nil, false
			}
		}
		b, _ := m[name].(map[string]any)
		if b == nil || !only(b, keys...) {
			return nil, false
		}
		var ok bool
		if c.SiteKey, ok = strOf(b, "siteKey"); !ok || c.SiteKey == "" || len(c.SiteKey) > 128 {
			return nil, false
		}
		if c.Hostname, ok = strOf(b, "hostname"); !ok {
			return nil, false
		}
		if v, has := b["sendRemoteIp"]; has {
			if c.SendRemoteIP, ok = v.(bool); !ok {
				return nil, false
			}
		}
		return b, true
	}
	switch c.Provider {
	case "native":
		if m["turnstile"] != nil || m["recaptchaV3"] != nil {
			return c, ErrConfig
		}
	case "turnstile":
		if _, ok := ext("turnstile", "siteKey", "hostname", "sendRemoteIp"); !ok {
			return c, ErrConfig
		}
	case "recaptcha-v3":
		b, ok := ext("recaptchaV3", "siteKey", "hostname", "sendRemoteIp", "action", "minScore", "underAttackMinScore")
		if !ok {
			return c, ErrConfig
		}
		if c.Action, ok = strOf(b, "action"); !ok || c.Action == "" {
			return c, ErrConfig
		}
		mn, ok1 := floatOf(b, "minScore", 0.5)
		ma, ok2 := floatOf(b, "underAttackMinScore", max(0.7, mn))
		if !ok1 || !ok2 || mn < 0 || mn > 1 || ma < mn || ma > 1 {
			return c, ErrConfig
		}
		c.MinScore, c.UnderAttackScore = mn, ma
	default:
		return c, ErrConfig
	}
	return c, nil
}
