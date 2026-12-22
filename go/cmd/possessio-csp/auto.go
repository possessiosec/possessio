// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/csp"
	"possessiosec.com/possessio/go/gate"
)

// autoConfig is the configuration of the automatic side (BK-CP80..CP93). It runs apart from serve: serve only reads
// the store, the automatic side writes it, like an operator would.
type autoConfig struct {
	dir, events, state, postureRoot string
	every                           time.Duration
	propose                         bool
	licenseFile, centralURL, feed   string
	central                         gate.TLSFiles
}

// autoStatus is written to <state>/auto-status.json for the console (BK-CP84, BK-CP93).
type autoStatus struct {
	At           time.Time        `json:"at"`
	Version      int              `json:"version"`
	UnderAttack  bool             `json:"underAttack"`
	AttackSince  *time.Time       `json:"attackSince,omitempty"`
	PostureKnown bool             `json:"postureKnown"`
	Routes       []csp.RouteState `json:"routes"`
	LastAction   string           `json:"lastAction,omitempty"`
	LastError    string           `json:"lastError,omitempty"`
	Subscription subscription     `json:"subscription"`
}

type subscription struct {
	Licensed   bool   `json:"licensed"`
	Central    bool   `json:"central"`
	Pending    int    `json:"pending"`
	Sent       int    `json:"sent"`
	Denied     int    `json:"denied"`
	LastError  string `json:"lastError,omitempty"`
	LastSentAt string `json:"lastSentAt,omitempty"`
	// Proposed is the size of the central's list waiting for an operator's approval when promotion is off (-propose).
	Proposed int `json:"proposed,omitempty"`
}

// MaxLicenseBytes bounds the license token read from disk.
const maxLicenseBytes = 8 << 10

type autoRun struct {
	cfg      autoConfig
	logger   *log.Logger
	store    csp.Store
	follow   csp.Follower
	learner  *csp.Learner
	detector *csp.Detector
	posture  challenge.Posture
	client   *http.Client
	now      func() time.Time

	postureSeen bool
	attackSince time.Time
	pending     []csp.Indicator
	st          autoStatus
}

func newAutoRun(cfg autoConfig, logger *log.Logger) (*autoRun, error) {
	r := &autoRun{cfg: cfg, logger: logger, store: csp.Store{Dir: cfg.dir}, follow: csp.Follower{Path: cfg.events},
		learner: csp.NewLearner(), detector: csp.NewDetector(), now: time.Now}
	if cfg.postureRoot != "" {
		// The layer is read on the run's clock, so a test that moves the clock rereads it without waiting.
		r.posture = &challenge.RuntimeLayer{Root: cfg.postureRoot, Clock: func() time.Time { return r.now() }}
	}
	if cfg.centralURL != "" {
		u, err := url.Parse(cfg.centralURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return nil, errors.New("-central-url must be https://host/path")
		}
		tc, err := gate.ClientTLS(cfg.central, u.Hostname())
		if err != nil {
			return nil, err
		}
		r.client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: tc},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if err := os.MkdirAll(filepath.Clean(cfg.state), 0o700); err != nil {
		return nil, err
	}
	r.pending = loadPending(filepath.Join(cfg.state, "indicators.pending.json"))
	return r, nil
}

// license returns the token when the deployment has one (the paid service, BK-CP91). It is not verified here:
// the central refuses a token that is not entitled (BK-LC33).
func (r *autoRun) license() string {
	if r.cfg.licenseFile == "" {
		return ""
	}
	f, err := os.Open(filepath.Clean(r.cfg.licenseFile)) // arquivo de licença do operador (flag)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxLicenseBytes+1))
	if err != nil || len(b) > maxLicenseBytes {
		return ""
	}
	t := strings.TrimSpace(string(b))
	if strings.Count(t, ".") != 2 || strings.ContainsAny(t, " \t\r\n") {
		return ""
	}
	return t
}

// tick runs one round: read new events, promote, and the paid side (indicators and the central's list).
func (r *autoRun) tick(ctx context.Context) {
	now := r.now()
	r.st.At, r.st.LastError = now.UTC(), ""
	if err := r.follow.Next(func(e csp.Event) { r.learner.Add(e); r.detector.Add(e) }); err != nil {
		r.st.LastError = "events: " + err.Error()
	}
	attack := false
	if r.posture != nil && !r.postureSeen {
		// A layer nobody has written yet is a deployment still starting, not an attack; once read, losing it counts as
		// one (BK-CP83).
		_, err := os.Stat(filepath.Join(filepath.Clean(r.cfg.postureRoot), "current", "envoy", "possessio", "l7", "paranoia"))
		r.postureSeen = err == nil
	}
	r.st.PostureKnown = r.postureSeen
	if r.postureSeen && r.posture.UnderAttack() {
		attack = true
		if r.attackSince.IsZero() {
			r.attackSince = now
			r.logger.Printf("possessio-csp auto: under attack since %s", now.UTC().Format(time.RFC3339))
		}
	} else {
		r.attackSince = time.Time{}
	}
	r.st.UnderAttack = attack
	r.st.AttackSince = nil
	if attack {
		t := r.attackSince.UTC()
		r.st.AttackSince = &t
	}
	cur, err := r.store.Current()
	if err != nil {
		r.st.LastError = "store: " + err.Error()
		r.writeStatus()
		return
	}
	r.st.Version = cur.Version
	var cut []csp.Candidate
	if attack {
		cut = r.learner.CandidatesAt(r.attackSince.Add(-cur.Auto.Lookback()))
	}
	prom, err := csp.Promote(cur, r.learner.Candidates(), cut, attack, now)
	if err == nil {
		h, herr := r.store.History()
		switch {
		case r.cfg.propose:
			prom.Hold("automatic promotion is off")
		case herr != nil:
			err = herr
		case csp.AutoHeld(h):
			prom.Hold("an operator undid the last automatic version; approve a version to resume")
		}
	}
	if err == nil && prom.Next != nil {
		err = r.approve(cur.Version, prom.Next, prom.Reason, now)
		if err == nil {
			r.st.LastAction = prom.Reason
			if now2, err2 := r.store.Current(); err2 == nil {
				cur, r.st.Version = now2, now2.Version
			}
		}
	}
	if err != nil {
		r.st.LastError = "promotion: " + err.Error()
	}
	r.st.Routes = prom.States
	r.paid(ctx, cur, now)
	r.writeStatus()
}

func (r *autoRun) approve(from int, next *csp.Policy, reason string, now time.Time) error {
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	v, err := r.store.ApproveFrom(from, raw, csp.AutoBy, reason, now)
	if err != nil {
		return err
	}
	r.logger.Printf("possessio-csp auto: version %d: %s", v, reason)
	return nil
}

// paid is the subscription side: with a license token the edge classifies indicators by itself, sends them to
// the subscribers' central and applies the central's list of compromised scripts (BK-CP90..CP93).
func (r *autoRun) paid(ctx context.Context, cur *csp.Policy, now time.Time) {
	token := r.license()
	s := &r.st.Subscription
	s.Licensed, s.Central, s.Denied = token != "", r.client != nil, len(cur.DeniedScripts)
	if token == "" {
		// Without the subscription nothing is classified or sent; the protection itself is unchanged.
		r.pending, s.Pending = nil, 0
		return
	}
	if ready := r.detector.Ready(); len(ready) > 0 {
		r.pending = append(r.pending, ready...)
		if len(r.pending) > 10000 {
			r.pending = r.pending[len(r.pending)-10000:]
		}
		r.logger.Printf("possessio-csp auto: %d new indicator(s) of compromise", len(ready))
		savePending(filepath.Join(r.cfg.state, "indicators.pending.json"), r.pending)
	}
	if r.client != nil && len(r.pending) > 0 {
		if err := r.send(ctx, token, now); err != nil {
			s.LastError = err.Error()
		} else {
			s.Sent += len(r.pending)
			s.LastSentAt, s.LastError = now.UTC().Format(time.RFC3339), ""
			r.pending = nil
			savePending(filepath.Join(r.cfg.state, "indicators.pending.json"), r.pending)
		}
	}
	s.Pending = len(r.pending)
	if r.cfg.feed != "" {
		ds, err := readFeed(r.cfg.feed)
		if err != nil {
			s.LastError = "feed: " + err.Error()
			return
		}
		next, err := csp.WithDenied(cur, ds)
		s.Proposed = 0
		if err == nil && next != nil && r.cfg.propose {
			// -propose: the store is only read; the list waits for an operator's approval like any version (BK-CP86).
			s.Proposed = len(next.DeniedScripts)
		} else if err == nil && next != nil {
			why := fmt.Sprintf("central list: %d compromised script digest(s) in force", len(next.DeniedScripts))
			if err = r.approve(cur.Version, next, why, now); err == nil {
				r.st.LastAction, s.Denied = why, len(next.DeniedScripts)
				if p, err2 := r.store.Current(); err2 == nil {
					r.st.Version = p.Version
				}
			}
		}
		if err != nil {
			s.LastError = "feed: " + err.Error()
		}
	}
}

// send posts the pending indicators to the central with the license token; nothing about the deployment but the
// indicators goes out (BK-CP91).
func (r *autoRun) send(ctx context.Context, token string, now time.Time) error {
	body, err := json.Marshal(map[string]any{"v": 1, "at": now.UTC().Format(time.RFC3339), "indicators": r.pending})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.centralURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("possessio-license", token)
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("central: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("central: HTTP %d", resp.StatusCode)
	}
	return nil
}

// readFeed reads the central's list, delivered to disk by the signed channel of the control plane:
// {"v":1,"deniedScripts":["<sha256 base64>",…]} (BK-CP92).
func readFeed(path string) ([]string, error) {
	f, err := os.Open(filepath.Clean(path)) // arquivo entregue pelo canal assinado (flag)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 4<<20+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 4<<20 {
		return nil, errors.New("larger than 4 MiB")
	}
	var feed struct {
		V             int      `json:"v"`
		DeniedScripts []string `json:"deniedScripts"`
	}
	if err := csp.DecodeStrict(b, &feed); err != nil {
		return nil, err
	}
	if feed.V != 1 {
		return nil, fmt.Errorf("version %d", feed.V)
	}
	return feed.DeniedScripts, nil
}

func loadPending(path string) []csp.Indicator {
	b, err := os.ReadFile(filepath.Clean(path)) // estado do próprio serviço
	if err != nil {
		return nil
	}
	var w struct {
		Pending []csp.Indicator `json:"pending"`
	}
	if csp.DecodeStrict(append(append([]byte(`{"pending":`), b...), '}'), &w) != nil {
		return nil
	}
	return w.Pending
}

func savePending(path string, list []csp.Indicator) {
	if list == nil {
		list = []csp.Indicator{}
	}
	if b, err := json.Marshal(list); err == nil {
		_ = writeFileAtomic(path, b)
	}
}

func (r *autoRun) writeStatus() {
	if b, err := json.MarshalIndent(r.st, "", "  "); err == nil {
		if err := writeFileAtomic(filepath.Join(r.cfg.state, "auto-status.json"), b); err != nil {
			r.logger.Printf("possessio-csp auto: status: %v", err)
		}
	}
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(filepath.Clean(tmp), b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func runAuto(cfg autoConfig) {
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	r, err := newAutoRun(cfg, logger)
	if err != nil {
		fail(err)
	}
	if cfg.postureRoot == "" {
		logger.Printf("possessio-csp auto: no -posture-root: promotion under attack is off, only the clean window applies")
	}
	if r.license() == "" {
		logger.Printf("possessio-csp auto: no license token: indicators and the central's list are a subscription service and stay off")
	}
	ctx := context.Background()
	for {
		r.tick(ctx)
		time.Sleep(cfg.every)
	}
}
