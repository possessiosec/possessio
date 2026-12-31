// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/waf"
	"possessiosec.com/possessio/go/waf/positive"
)

// PMT-13: serve never blocks with a state that has no recorded observation of the model in force (BK-PM8), and a
// missing model means learning (BK-PM12, ST-767).
func TestLoadPositive(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	f := positiveFlags{model: filepath.Join(dir, "model.json"), state: filepath.Join(dir, "state.json")}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	p, _, warn, err := loadPositive(f, key, 65536, now)
	if err != nil || p.Model != nil || p.Block || warn != "" {
		t.Fatalf("no model: %+v %q %v", p, warn, err)
	}
	raw := learnedModel(t, key)
	if err := os.WriteFile(f.model, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fp := positive.Fingerprint(raw)
	for _, c := range []struct {
		state string
		block bool
		warn  bool
	}{
		{"", false, false}, // no state file: observe
		{`{"mode":"observe","model":"` + fp + `","observe_since":"2026-12-01T00:00:00Z"}`, false, false},
		{`{"mode":"enforce","model":"` + fp + `"}`, false, true},
		{`{"mode":"enforce","model":"other","observe_since":"2026-12-01T00:00:00Z"}`, false, true},
		{`{"mode":"enforce","model":"` + fp + `","observe_since":"2026-12-09T00:00:00Z"}`, false, true},
		{`{"mode":"enforce","model":"` + fp + `","observe_since":"2026-12-01T00:00:00Z"}`, true, false},
		{`{"mode":"off"}`, false, true},
		{`{"mode":"enforce","mode":"enforce"}`, false, true},
	} {
		_ = os.Remove(f.state)
		if c.state != "" {
			if err := os.WriteFile(f.state, []byte(c.state), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		p, _, warn, err := loadPositive(f, key, 65536, now)
		if err != nil || p.Model == nil || p.Block != c.block || (warn != "") != c.warn {
			t.Errorf("%s: block=%t warn=%q err=%v", c.state, p.Block, warn, err)
		}
	}
	if err := os.WriteFile(f.model, []byte(`{"format":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadPositive(f, key, 65536, now); err == nil || !strings.Contains(err.Error(), "format") {
		t.Errorf("bad model: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "short"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPositiveKey(filepath.Join(dir, "short")); err == nil {
		t.Error("short key accepted")
	}
}

// PMT-15: a model learned with another key never blocks: every learned hash would miss, so every request would be
// unknown. serve observes and raises an alarm (BK-PM13, ST-767).
func TestLoadPositiveOtherKey(t *testing.T) {
	dir := t.TempDir()
	keyA := []byte("0123456789abcdef0123456789abcdef")
	keyB := []byte("fedcba9876543210fedcba9876543210")
	f := positiveFlags{model: filepath.Join(dir, "model.json"), state: filepath.Join(dir, "state.json")}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	raw := learnedModel(t, keyA)
	if err := os.WriteFile(f.model, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	state := `{"mode":"enforce","model":"` + positive.Fingerprint(raw) + `","observe_since":"2026-12-01T00:00:00Z"}`
	if err := os.WriteFile(f.state, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _, warn, err := loadPositive(f, keyB, 65536, now)
	if err != nil || p.Model == nil || p.Block || !strings.Contains(warn, "positive key mismatch") {
		t.Fatalf("other key: block=%t warn=%q err=%v", p.Block, warn, err)
	}
	if !strings.Contains(warn, "key="+positive.KeyID(keyA)+" in use key="+positive.KeyID(keyB)) || strings.Contains(warn, string(keyB)) {
		t.Errorf("alarm must name both key ids and never the key: %q", warn)
	}
	// The same key, same state: blocks as before.
	if p, _, warn, err := loadPositive(f, keyA, 65536, now); err != nil || !p.Block || warn != "" {
		t.Errorf("same key: block=%t warn=%q err=%v", p.Block, warn, err)
	}

	// A model without a key id (written before BK-PM13) is a model of another key.
	m := positive.New()
	m.Learn(positive.Extractor{Key: keyA, Limits: positive.DefaultLimits()}.Extract(positive.Request{Site: "a", Method: "GET", Path: "/"}))
	old, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.model, old, 0o600); err != nil {
		t.Fatal(err)
	}
	state = `{"mode":"enforce","model":"` + positive.Fingerprint(old) + `","observe_since":"2026-12-01T00:00:00Z"}`
	if err := os.WriteFile(f.state, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _, warn, err = loadPositive(f, keyA, 65536, now)
	if err != nil || p.Model == nil || p.Block || !strings.Contains(warn, "model "+positive.Fingerprint(old)+" key=none") {
		t.Errorf("model without key id: block=%t warn=%q err=%v", p.Block, warn, err)
	}
}

// PMT-32: an enforcing model from before the file types keeps enforcing the rest, and serve says that its static
// directories are not judged (BK-PM38, ST-1363).
func TestLoadPositiveWithoutFileTypes(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	f := positiveFlags{model: filepath.Join(dir, "model.json"), state: filepath.Join(dir, "state.json")}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	raw := []byte(regexp.MustCompile(`,"file(_types|s_learned|s_sources)":[a-z0-9]+`).ReplaceAllString(string(learnedModel(t, key)), ""))
	if strings.Contains(string(raw), "file_types") || strings.Contains(string(raw), "files_") {
		t.Fatalf("the model still has the mark: %s", raw)
	}
	state := `{"mode":"enforce","model":"` + positive.Fingerprint(raw) + `","observe_since":"2026-12-01T00:00:00Z"}`
	for path, b := range map[string][]byte{f.model: raw, f.state: []byte(state)} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, _, warn, err := loadPositive(f, key, 65536, now)
	if err != nil || !p.Block || !strings.Contains(warn, "positive model "+positive.Fingerprint(raw)+" does not judge files yet, the rest is judged: file types from 0 of 10000 requests and 0 of 50 sources") {
		t.Errorf("block=%t warn=%q err=%v", p.Block, warn, err)
	}
}

// PMT-16: positive-evaluate never promotes a model learned with another key, nor one without a key id, however ready
// the window; with the key it was learned with, the same window promotes (BK-PM13, ST-767).
func TestDecidePositiveOtherKey(t *testing.T) {
	keyA := []byte("0123456789abcdef0123456789abcdef")
	keyB := []byte("fedcba9876543210fedcba9876543210")
	raw := learnedModel(t, keyA)
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	st := positive.State{Mode: positive.ModeObserve, Model: positive.Fingerprint(raw), ObserveSince: now.Add(-96 * time.Hour)}
	w := positive.NewWindow()
	for i := range 20000 {
		w.AddAccess(fmt.Sprintf("r%d", i), fmt.Sprintf("10.0.%d.%d", i%100, i%7), true)
	}
	pol := positive.DefaultPolicy()
	if d, err := decidePositive(pol, st, raw, keyA, "", w, now); err != nil || d.Action != positive.ActionPromote {
		t.Fatalf("same key: %+v %v", d, err)
	}
	d, err := decidePositive(pol, st, raw, keyB, "", w, now)
	if err != nil || d.Action != positive.ActionStay || d.Reason != positive.WhyKeyMismatch || !d.Alarm {
		t.Errorf("other key: %+v %v", d, err)
	}
	m, err := positive.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	m.KeyID = ""
	old, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	st.Model = positive.Fingerprint(old)
	if d, err := decidePositive(pol, st, old, keyA, "", w, now); err != nil || d.Action != positive.ActionStay || d.Reason != positive.WhyKeyMismatch {
		t.Errorf("no key id: %+v %v", d, err)
	}
	if _, err := decidePositive(pol, st, []byte(`{"format":"x"}`), keyA, "", w, now); err == nil {
		t.Error("bad model accepted")
	}
}

// learnedModel returns a model file learned with key, as positive-learn writes it.
func learnedModel(t *testing.T, key []byte) []byte {
	t.Helper()
	m := positive.New()
	m.Learn(positive.Extractor{Key: key, Limits: positive.DefaultLimits()}.Extract(positive.Request{Site: "a", Method: "GET", Path: "/"}))
	m.KeyID = positive.KeyID(key)
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// PMT-21: with -source device the source is the certificate the edge verified, and a request without one has no
// source (BK-PM27, ST-1101).
func TestLearnSource(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	a := waf.Access{Source: "203.0.113.7", PeerCert: fp}
	if learnSource(a, "address") != "203.0.113.7" || learnSource(a, "device") != fp || learnSource(waf.Access{Source: "203.0.113.7"}, "device") != "" {
		t.Errorf("source of a request: %q %q", learnSource(a, "address"), learnSource(a, "device"))
	}
}

// PMT-20: a model learned on another version of the application, or on none, goes back to observe whatever the
// window says, with an alarm when it was enforcing; on the version it was learned on, the same window promotes
// (BK-PM26, ST-1100).
func TestDecidePositiveAppVersion(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	v1, v2 := strings.Repeat("1a", 32), strings.Repeat("2b", 32)
	m, err := positive.Parse(learnedModel(t, key))
	if err != nil {
		t.Fatal(err)
	}
	m.Provenance = &positive.Provenance{Corroboration: 1, AppVersion: v1}
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	st := positive.State{Mode: positive.ModeObserve, Model: positive.Fingerprint(raw), ObserveSince: now.Add(-96 * time.Hour)}
	w := positive.NewWindow()
	for i := range 20000 {
		w.AddAccess(fmt.Sprintf("r%d", i), fmt.Sprintf("10.0.%d.%d", i%100, i%7), true)
	}
	pol := positive.DefaultPolicy()
	if d, err := decidePositive(pol, st, raw, key, v1, w, now); err != nil || d.Action != positive.ActionPromote {
		t.Fatalf("same version: %+v %v", d, err)
	}
	if d, err := decidePositive(pol, st, raw, key, v2, w, now); err != nil || d.Action != positive.ActionRestart || d.Reason != positive.WhyAppChanged || d.Alarm {
		t.Errorf("other version, observing: %+v %v", d, err)
	}
	st.Mode = positive.ModeEnforce
	if d, err := decidePositive(pol, st, raw, key, v2, w, now); err != nil || d.Action != positive.ActionRestart || d.Reason != positive.WhyAppChanged || !d.Alarm {
		t.Errorf("other version, enforcing: %+v %v", d, err)
	}
	if d, err := decidePositive(pol, st, learnedModel(t, key), key, v2, w, now); err != nil || d.Reason != positive.WhyAppChanged {
		t.Errorf("a model that names no version must not enforce when the version in place is known: %+v %v", d, err)
	}
}
