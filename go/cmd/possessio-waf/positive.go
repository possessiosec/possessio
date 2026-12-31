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
	"strings"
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
	if warn == "" && p.Model != nil && !p.Model.FileTypes {
		// Modelo de antes do BK-PM36: o resto dele segue valendo, os arquivos não são julgados, e isso não passa calado.
		warn = "positive model " + fp + " does not judge files yet, the rest is judged: " + p.Model.FilesPending(positive.DefaultPolicy()) + "; keep learning"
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

// ruleHits is what the WAF rules said of each request of the learning log.
type ruleHits map[string]ruleHit

type ruleHit struct {
	flagged bool // a rule would refuse it
	call    bool // rule 933180 matched
	other   bool // any other rule matched, whatever its severity
}

func (h ruleHits) add(m waf.Match) {
	v := h[m.TxID]
	v.flagged = v.flagged || m.Blocking()
	switch {
	case m.Rule == positive.RuleVariableCall:
		v.call = true
	case !m.ScoreOnly():
		v.other = true
	}
	h[m.TxID] = v
}

// onlyCall says whether rule 933180 matched and no other rule did.
func (v ruleHit) onlyCall() bool { return v.call && !v.other }

// teaches says whether the shape of a request may teach: no rule would refuse it (BK-PM4), or the only rule that
// matched is 933180 and the shape is an exact file, which teaches nothing but its own path (BK-PM50).
func (h ruleHits) teaches(tx string, s positive.Shape) bool {
	v := h[tx]
	return !v.flagged || s.Exact != "" && v.onlyCall()
}

// positiveLearn builds a model from the learning log: only shapes of requests the gate allowed with a status below
// 400 and that no WAF rule would refuse teach (BK-PM4), except an exact file that only rule 933180 flags (BK-PM50).
func positiveLearn(args []string) {
	fs := flag.NewFlagSet("positive-learn", flag.ExitOnError)
	wafLog := fs.String("waf-log", "", "possessio-waf log with positive-shape lines")
	accessLog := fs.String("access-log", "", "Envoy access log in the reference JSON format")
	out := fs.String("model", "", "model file to write")
	keyPath := fs.String("positive-key", "", "the -positive-key of the serve that logged the shapes; its id goes in the model")
	itemSources := fs.Int("item-sources", 1, "distinct sources an item needs to be in force (BK-PM20); 1 is the plain union")
	retractPath := fs.String("retract", "", "file with one source per line to leave out of the model (BK-PM23)")
	appVer := fs.String("app-version", "", "SHA-256 of the release manifest of the application the log was taken on (BK-PM26)")
	sourceKind := fs.String("source", "address", "what a source is: address (downstream address) or device (client certificate fingerprint; a request without one does not teach) (BK-PM27)")
	_ = fs.Parse(args)
	if *wafLog == "" || *accessLog == "" || *out == "" || *keyPath == "" {
		usage()
	}
	if *appVer != "" && !positive.ValidAppVersion(*appVer) {
		fail(errors.New("-app-version is not 64 lowercase hex digits"))
	}
	if *sourceKind != "address" && *sourceKind != "device" {
		fail(errors.New("-source is address or device"))
	}
	var retracted []string
	if *retractPath != "" {
		if err := eachLine(*retractPath, func(l string) {
			if l = strings.TrimSpace(l); l != "" {
				retracted = append(retracted, l)
			}
		}); err != nil {
			fail(err)
		}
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
			accs[a.RequestID] = acc{learnSource(a, *sourceKind), a.GateAllowed() && a.Code < 400}
		}
	}); err != nil {
		fail(err)
	}
	hits := ruleHits{}
	if err := eachLine(*wafLog, func(l string) {
		if m, ok := waf.ParseWAFLine(l); ok {
			hits.add(m)
		}
	}); err != nil {
		fail(err)
	}
	l := positive.NewSourceLearner()
	if *sourceKind == "address" {
		l.ExactOrigin = positive.AddressOrigin
	}
	if err := eachLine(*wafLog, func(line string) {
		tx, s, ok := positive.ParseShapeLine(line)
		if a := accs[tx]; ok && a.ok && a.source != "" && hits.teaches(tx, s) {
			l.Add(s, a.source)
		}
	}); err != nil {
		fail(err)
	}
	pol := positive.DefaultPolicy()
	pol.MinItemSources = *itemSources
	m, err := l.Finish(pol, retracted)
	if err != nil {
		fail(err)
	}
	m.Provenance.AppVersion = *appVer
	m.Provenance.Source = *sourceKind
	// O id da chave entra nos bytes do modelo, e portanto na impressão digital: trocar a chave zera a observação.
	m.KeyID = positive.KeyID(key)
	raw, err := m.Marshal()
	if err != nil {
		fail(err)
	}
	if err := writeOperatorFile(*out, raw); err != nil {
		fail(err)
	}
	fmt.Printf("{\"model\":%q,\"learned\":%d,\"sources\":%d,\"item_sources\":%d,\"retracted\":%d,\"files_learned\":%d,\"files_sources\":%d,\"file_types\":%t}\n", positive.Fingerprint(raw),
		m.Learned, m.Sources, m.Provenance.Corroboration, m.Provenance.Retracted, m.FilesLearned, m.FilesSources, m.FileTypes)
}

// positiveAppVersion prints the version of the application under -root: the hash of its files (BK-PM28).
func positiveAppVersion(args []string) {
	fs := flag.NewFlagSet("positive-app-version", flag.ExitOnError)
	root := fs.String("root", "", "directory of the application's files")
	skip := fs.String("skip", "", "comma-separated directories under the root to leave out (uploads, caches, logs)")
	_ = fs.Parse(args)
	if *root == "" {
		usage()
	}
	var out []string
	for _, s := range strings.Split(*skip, ",") {
		if s = strings.Trim(strings.TrimSpace(s), "/"); s != "" {
			out = append(out, s)
		}
	}
	r, err := os.OpenRoot(filepath.Clean(*root))
	if err != nil {
		fail(err)
	}
	defer func() { _ = r.Close() }()
	v, n, err := positive.AppVersion(r.FS(), out)
	if err != nil {
		fail(err)
	}
	fmt.Printf("{\"app_version\":%q,\"files\":%d}\n", v, n)
}

// learnSource names who taught a request. With kind "device" it is the client certificate the edge verified, so
// one source costs one enrolled device; a request without a certificate has no source and does not teach (BK-PM27).
func learnSource(a waf.Access, kind string) string {
	if kind == "device" {
		return a.PeerCert
	}
	return a.Source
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
	appVer := fs.String("app-version", "", "SHA-256 of the release manifest of the application in place; a model learned on another version goes back to observe (BK-PM26)")
	_ = fs.Parse(args)
	if *appVer != "" && !positive.ValidAppVersion(*appVer) {
		fail(errors.New("-app-version is not 64 lowercase hex digits"))
	}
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
	d, err := decidePositive(positive.DefaultPolicy(), st, raw, key, *appVer, w, now)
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
// When the application version in place is given, a model that names another version, or none, goes back to observe (BK-PM26).
func decidePositive(p positive.Policy, st positive.State, raw, key []byte, appVersion string, w *positive.Window, now time.Time) (positive.Decision, error) {
	m, err := positive.Parse(raw)
	if err != nil {
		return positive.Decision{}, err
	}
	if !m.KeyMatches(key) {
		return positive.KeyMismatch(), nil
	}
	if appVersion != "" && (m.Provenance == nil || m.Provenance.AppVersion != appVersion) {
		return positive.AppChanged(st), nil
	}
	return positive.Evaluate(p, st, positive.Fingerprint(raw), w, now), nil
}
