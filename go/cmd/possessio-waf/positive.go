// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/waf"
	"possessiosec.com/possessio/go/waf/positive"
)

// positiveFlags configure the positive model of serve (spec/suite/positive-model.md). Without -positive-key there is
// no positive model. Without a model file the model is learning: shapes are logged, nothing is judged.
type positiveFlags struct {
	key, model, state string
	shapes            bool
}

func (f *positiveFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.key, "positive-key", "", "secret of at least 32 bytes that keys the value hashes of the positive model; enables it")
	fs.StringVar(&f.model, "positive-model", "", "positive model file (from positive-learn), re-read every 10 s; missing = learning")
	fs.StringVar(&f.state, "positive-state", "", "readiness state {\"mode\",\"model\",\"observe_since\"[,\"hold_until\"]}; missing = observe")
	fs.BoolVar(&f.shapes, "positive-shapes", false, "log the shape of every request also while a model is in force")
}

// readOperatorFile reads a file named by an operator flag through the root of its directory (os.Root): only the
// last component is opened there, so a symbolic link in that name cannot lead the read out of the directory.
func readOperatorFile(arg string) ([]byte, error) {
	p := filepath.Clean(arg)
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // só leitura
	return r.ReadFile(filepath.Base(p))
}

// writeOperatorFile writes a file named by an operator flag, readable by the owner only, through the same root.
func writeOperatorFile(arg string, b []byte) error {
	p := filepath.Clean(arg)
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return err
	}
	if err := r.WriteFile(filepath.Base(p), b, 0o600); err != nil {
		_ = r.Close() // o erro da escrita é o que importa
		return err
	}
	return r.Close()
}

func readPositiveKey(path string) ([]byte, error) {
	k, err := readOperatorFile(path)
	if err != nil {
		return nil, err
	}
	if len(k) < 32 {
		return nil, errors.New("-positive-key must hold at least 32 bytes")
	}
	return k, nil
}

// loadPositive builds the positive model for this tick. sig changes when anything the inspector runs changes.
// warn is an alarm to log (an enforce state that cannot block, BK-PM8; a model learned with another key, BK-PM13).
func loadPositive(f positiveFlags, key []byte, bodyLimit int, now time.Time) (p *waf.Positive, sig, warn string, err error) {
	lim := positive.DefaultLimits()
	lim.MaxBody = bodyLimit
	p = &waf.Positive{Extractor: positive.Extractor{Key: key, Limits: lim}, LogShapes: f.shapes}
	fp := ""
	if f.model != "" {
		raw, err := readOperatorFile(f.model)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, "", "", err
		default:
			if p.Model, err = positive.Parse(raw); err != nil {
				return nil, "", "", err
			}
			fp = positive.Fingerprint(raw)
		}
	}
	if fp != "" && f.state != "" {
		st, err := readPositiveState(f.state)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			// Estado ilegível: observa, nunca recusa com um estado que não se lê.
			warn = fmt.Sprintf("positive state unreadable, observing: %v", err)
		default:
			p.Block = positive.CanBlock(positive.DefaultPolicy(), st, fp, now)
			if st.Mode == positive.ModeEnforce && !p.Block {
				warn = "positive state says enforce without a recorded observation of model " + fp + ", observing"
			}
		}
	}
	if p.Model != nil && !p.Model.KeyMatches(key) {
		// Chave diferente da do aprendizado: nenhum hash aprendido casa e todo pedido viraria desconhecido.
		p.Block = false
		warn = keyMismatch(p.Model, key, fp)
	}
	return p, fmt.Sprintf("%s|%t|%t", fp, p.Block, p.LogShapes), warn, nil
}

// keyMismatch is the alarm line of a model learned with another key, or with no key id (BK-PM13). It names the key
// ids, never the key.
func keyMismatch(m *positive.Model, key []byte, fp string) string {
	id := m.KeyID
	if id == "" {
		id = "none"
	}
	return fmt.Sprintf("positive key mismatch: model %s key=%s in use key=%s, observing", fp, id, positive.KeyID(key))
}

func readPositiveState(path string) (positive.State, error) {
	raw, err := readOperatorFile(path)
	if err != nil {
		return positive.State{}, err
	}
	obj, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return positive.State{}, err
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	st := positive.State{Mode: positive.Mode(str("mode")), Model: str("model")}
	if st.Mode != positive.ModeObserve && st.Mode != positive.ModeEnforce {
		return positive.State{}, fmt.Errorf("positive state mode %q: only observe or enforce", st.Mode)
	}
	for k, t := range map[string]*time.Time{"observe_since": &st.ObserveSince, "hold_until": &st.HoldUntil} {
		if v := str(k); v != "" {
			if *t, err = time.Parse(time.RFC3339, v); err != nil {
				return positive.State{}, fmt.Errorf("%s: %w", k, err)
			}
		}
	}
	return st, nil
}

// positiveLearn builds a model from the learning log: only shapes of requests the gate allowed with a status below
// 400 and that no WAF rule would refuse teach (BK-PM4).
func positiveLearn(args []string) {
	fs := flag.NewFlagSet("positive-learn", flag.ExitOnError)
	wafLog := fs.String("waf-log", "", "possessio-waf log with positive-shape lines")
	accessLog := fs.String("access-log", "", "Envoy access log in the reference JSON format")
	out := fs.String("model", "", "model file to write")
	keyPath := fs.String("positive-key", "", "the -positive-key of the serve that logged the shapes; its id goes in the model")
	_ = fs.Parse(args)
	if *wafLog == "" || *accessLog == "" || *out == "" || *keyPath == "" {
		usage()
	}
	key, err := readPositiveKey(*keyPath)
	if err != nil {
		fail(err)
	}
	type acc struct {
		source string
		ok     bool
	}
	accs := map[string]acc{}
	if err := eachLine(*accessLog, func(l string) {
		if a, ok := waf.ParseAccessLine(l); ok {
			accs[a.RequestID] = acc{a.Source, a.GateAllowed() && a.Code < 400}
		}
	}); err != nil {
		fail(err)
	}
	flagged := map[string]bool{}
	if err := eachLine(*wafLog, func(l string) {
		if m, ok := waf.ParseWAFLine(l); ok && m.Blocking() {
			flagged[m.TxID] = true
		}
	}); err != nil {
		fail(err)
	}
	l := positive.NewLearner()
	if err := eachLine(*wafLog, func(line string) {
		tx, s, ok := positive.ParseShapeLine(line)
		if a := accs[tx]; ok && a.ok && !flagged[tx] {
			l.Add(s, a.source)
		}
	}); err != nil {
		fail(err)
	}
	m, err := l.Finish(positive.DefaultPolicy())
	if err != nil {
		fail(err)
	}
	// O id da chave entra nos bytes do modelo, e portanto na impressão digital: trocar a chave zera a observação.
	m.KeyID = positive.KeyID(key)
	raw, err := m.Marshal()
	if err != nil {
		fail(err)
	}
	if err := writeOperatorFile(*out, raw); err != nil {
		fail(err)
	}
	fmt.Printf("{\"model\":%q,\"learned\":%d,\"sources\":%d}\n", positive.Fingerprint(raw), m.Learned, m.Sources)
}

// positiveEvaluate decides the readiness step of the model in force; exits 0 (stay), 10 (promote), 11 (restart).
func positiveEvaluate(args []string) {
	fs := flag.NewFlagSet("positive-evaluate", flag.ExitOnError)
	statePath := fs.String("state", "", "readiness state")
	modelPath := fs.String("model", "", "positive model file in force")
	wafLog := fs.String("waf-log", "", "possessio-waf log")
	accessLog := fs.String("access-log", "", "Envoy access log in the reference JSON format")
	nowFlag := fs.String("now", "", "evaluation time, RFC 3339 (default: now)")
	keyPath := fs.String("positive-key", "", "the -positive-key of serve; a model learned with another key never promotes")
	_ = fs.Parse(args)
	if *statePath == "" || *modelPath == "" || *wafLog == "" || *accessLog == "" || *keyPath == "" {
		usage()
	}
	key, err := readPositiveKey(*keyPath)
	if err != nil {
		fail(err)
	}
	now := time.Now().UTC()
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			fail(err)
		}
		now = t
	}
	st, err := readPositiveState(*statePath)
	if err != nil {
		fail(err)
	}
	raw, err := readOperatorFile(*modelPath)
	if err != nil {
		fail(err)
	}
	w := positive.NewWindow()
	if err := eachLine(*accessLog, func(l string) {
		if a, ok := waf.ParseAccessLine(l); ok {
			w.AddAccess(a.RequestID, a.Source, a.GateAllowed())
		}
	}); err != nil {
		fail(err)
	}
	if err := eachLine(*wafLog, func(l string) {
		if tx, ok := positive.ParseVerdictLine(l); ok {
			w.AddWould(tx)
		}
	}); err != nil {
		fail(err)
	}
	d, err := decidePositive(positive.DefaultPolicy(), st, raw, key, w, now)
	if err != nil {
		fail(err)
	}
	out, _ := json.Marshal(d)
	fmt.Println(string(out))
	if d.Reason == positive.WhyKeyMismatch {
		fmt.Fprintln(os.Stderr, "possessio-waf: ALARM positive key mismatch: the model was not learned with -positive-key, not promoting")
	}
	switch d.Action {
	case positive.ActionPromote:
		os.Exit(10)
	case positive.ActionRestart:
		os.Exit(11)
	}
}

// decidePositive is the readiness step of positive-evaluate for the model file raw. A model learned with another key,
// or with no key id, never promotes nor restarts the clock: it stays with an alarm (BK-PM13).
func decidePositive(p positive.Policy, st positive.State, raw, key []byte, w *positive.Window, now time.Time) (positive.Decision, error) {
	m, err := positive.Parse(raw)
	if err != nil {
		return positive.Decision{}, err
	}
	if !m.KeyMatches(key) {
		return positive.KeyMismatch(), nil
	}
	return positive.Evaluate(p, st, positive.Fingerprint(raw), w, now), nil
}
