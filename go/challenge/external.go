// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

const (
	turnstileURL  = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	recaptchaURL  = "https://www.google.com/recaptcha/api/siteverify"
	maxProviderIn = 64 << 10
)

// external confere o token de Turnstile ou reCAPTCHA v3 no siteverify do provedor (BK-CH40..CH49).
type external struct {
	cfg      Config
	secret   string
	endpoint string
	client   *http.Client
	replay   Replay
}

func newExternal(cfg Config, o Options) *external {
	ep := o.Endpoint
	if ep == "" {
		ep = turnstileURL
		if cfg.Provider == "recaptcha-v3" {
			ep = recaptchaURL
		}
	}
	t := o.HTTPTimeout
	if t <= 0 {
		t = 3 * time.Second
	}
	// Sem redirecionamento: o segredo só vai ao endpoint configurado.
	c := &http.Client{Timeout: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &external{cfg: cfg, secret: o.Secret, endpoint: ep, client: c, replay: o.Replay}
}

func (x *external) header() string {
	if x.cfg.Provider == "recaptcha-v3" {
		return `recaptcha-v3 sitekey="` + x.cfg.SiteKey + `", action="` + x.cfg.Action + `"`
	}
	return `turnstile sitekey="` + x.cfg.SiteKey + `"`
}

func (x *external) verify(token, remoteIP string, attack bool) string {
	if len(token) > maxHeader {
		return "challenge.INVALID"
	}
	h := sha256.Sum256([]byte(token))
	fresh, err := x.replay.FirstSeen(replayExt, b64(h[:]), 10*time.Minute)
	if err != nil {
		return "challenge.UNAVAILABLE"
	}
	if !fresh {
		return "challenge.REPLAY"
	}
	form := url.Values{"secret": {x.secret}, "response": {token}}
	if x.cfg.SendRemoteIP && remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	ctx, cancel := context.WithTimeout(context.Background(), x.client.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "challenge.PROVIDER_UNAVAILABLE"
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	resp, err := x.client.Do(req) // endpoint fixo do provedor (Turnstile ou reCAPTCHA), sem redirecionamento
	if err != nil {
		return "challenge.PROVIDER_UNAVAILABLE"
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return "challenge.PROVIDER_UNAVAILABLE"
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderIn+1))
	if err != nil {
		return "challenge.PROVIDER_UNAVAILABLE"
	}
	if resp.StatusCode != http.StatusOK || len(body) > maxProviderIn {
		return "challenge.INVALID"
	}
	m, err := jsonstrict.ParseObject(string(body))
	if err != nil || m["success"] != true {
		return "challenge.INVALID"
	}
	if x.cfg.Hostname != "" && m["hostname"] != x.cfg.Hostname {
		return "challenge.INVALID"
	}
	if x.cfg.Provider == "recaptcha-v3" {
		if m["action"] != x.cfg.Action {
			return "challenge.INVALID"
		}
		var score float64
		switch s := m["score"].(type) {
		case float64:
			score = s
		case int64:
			score = float64(s)
		default:
			return "challenge.INVALID"
		}
		need := x.cfg.MinScore
		if attack {
			need = x.cfg.UnderAttackScore
		}
		if score < need {
			return "challenge.LOW_SCORE"
		}
	}
	return ""
}
