// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command labpoison measures, on the lab capture of the positive model (the one labmeasure reads), what a source
// that teaches attacks does to the model, and what corroboration and retraction do about it (BK-PM20..PM24,
// ST-1101, ST-1102). The capture has no sources: each learning request is given one of -sources synthetic honest
// sources with the seed, and each of -attackers sources teaches every attack of the capture once, as if the gate
// and the rules had let it through and the backend had answered below 400. That is the worst case for the
// defender, and it is an assumption of this measurement, not something the lab observed.
//
//	go run ./waf/positive/labpoison -lab <directory with captura.jsonl> [-sources 60] [-seed 20261218]
//
// One line per arm: item sources k, attacker sources, retracted, attacks refused, attacks, false refusals,
// validation requests. Exit 2 on usage or an unreadable capture.
package main

import (
	"bufio"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/internal/seeded"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/waf/positive"
)

// measurementKey is the key of the fourth measurement (labmeasure): a lab value, not a secret.
const measurementKey = "measurement-4-test-key-000000000"

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "labpoison: "+format+"\n", a...)
	os.Exit(2)
}

type rec struct {
	group, phase, id string
	shape            positive.Shape
}

func main() {
	lab := flag.String("lab", "", "directory with captura.jsonl")
	nSources := flag.Int("sources", 60, "synthetic honest sources")
	seed := flag.Uint64("seed", 20261218, "seed of the assignment of learning requests to sources")
	writeModel := flag.String("write-model", "", "instead of the table, write here the model of the honest sources with 3 sources per item")
	appVer := flag.String("app-version", "", "with -write-model: the application version the model names (BK-PM26)")
	flag.Parse()
	if *lab == "" || *nSources < 10 {
		die("use -lab <directory with captura.jsonl> and at least 10 sources")
	}
	recs := read(*lab)
	r := seeded.New(*seed)
	honest := map[string][]positive.Shape{}
	for _, x := range recs {
		if x.phase == "aprende" {
			s := fmt.Sprint("h", r.IntN(*nSources))
			honest[s] = append(honest[s], x.shape)
		}
	}
	var attacks []positive.Shape
	for _, x := range recs {
		if x.phase == "ataque" {
			attacks = append(attacks, x.shape)
		}
	}
	p := positive.Policy{MinObserve: 72 * time.Hour, MinRequests: 1000, MinSources: 10, MaxFalseRefusalRate: 0.001, SourceCap: 0.05,
		AlarmAfter: 30 * 24 * time.Hour, MinLearnedRequests: 1000, MinLearnedSources: 10, MaxLearnedShare: 0.2}
	if *writeModel != "" {
		l := positive.NewSourceLearner()
		for s, ss := range honest {
			for _, sh := range ss {
				l.Add(sh, s)
			}
		}
		p.MinItemSources = 3
		m, err := l.Finish(p, nil)
		if err != nil {
			die("%v", err)
		}
		if *appVer != "" && !positive.ValidAppVersion(*appVer) {
			die("-app-version is not 64 lowercase hex digits")
		}
		m.Provenance.AppVersion, m.KeyID = *appVer, positive.KeyID([]byte(measurementKey))
		raw, err := m.Marshal()
		if err != nil {
			die("%v", err)
		}
		if err := os.WriteFile(filepath.Clean(*writeModel), raw, 0o600); err != nil {
			die("%v", err)
		}
		fmt.Printf("{\"model\":%q}\n", positive.Fingerprint(raw))
		return
	}
	fmt.Printf("# seed=%d honest_sources=%d learning_requests=%d attack_requests=%d\n", *seed, len(honest), count(honest), len(attacks))
	fmt.Println("item_sources\tattackers\tretracted\tattacks_refused\tattacks\tfalse_refusals\tvalidation")
	for _, k := range []int{1, 2, 3, 5} {
		for _, a := range []int{0, 1, 2, 3, 5} {
			l := positive.NewSourceLearner()
			for s, ss := range honest {
				for _, sh := range ss {
					l.Add(sh, s)
				}
			}
			var bad []string
			for i := range a {
				s := fmt.Sprint("attacker", i)
				bad = append(bad, s)
				for _, sh := range attacks {
					l.Add(sh, s)
				}
			}
			p.MinItemSources = k
			for _, retract := range []bool{false, true} {
				if retract && a == 0 {
					continue
				}
				var out []string
				if retract {
					out = bad
				}
				m, err := l.Finish(p, out)
				if err != nil {
					die("k=%d attackers=%d: %v", k, a, err)
				}
				ref, tot, fr, val := judge(m, recs)
				fmt.Printf("%d\t%d\t%d\t%d\t%d\t%d\t%d\n", k, a, len(out), ref, tot, fr, val)
			}
		}
	}
}

func count(m map[string][]positive.Shape) int {
	n := 0
	for _, s := range m {
		n += len(s)
	}
	return n
}

// judge counts, as labmeasure does, an attack case as refused only when all its requests are refused, and the
// false refusals over the validation requests.
func judge(m *positive.Model, recs []rec) (refused, total, falseRefusals, validation int) {
	seen, all := map[string]bool{}, map[string]bool{}
	for _, x := range recs {
		ref := len(m.Judge(x.shape)) > 0
		switch x.phase {
		case "valida":
			validation++
			if ref {
				falseRefusals++
			}
		case "ataque":
			k := x.group + "/" + x.id
			if !seen[k] {
				seen[k], all[k] = true, ref
			} else {
				all[k] = all[k] && ref
			}
		}
	}
	for _, ref := range all {
		total++
		if ref {
			refused++
		}
	}
	return
}

func read(lab string) []rec {
	root, err := os.OpenRoot(filepath.Clean(lab))
	if err != nil {
		die("%v", err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open("captura.jsonl")
	if err != nil {
		die("%v", err)
	}
	defer func() { _ = f.Close() }()
	e := positive.Extractor{Key: []byte(measurementKey), Limits: positive.DefaultLimits()}
	var recs []rec
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		o, err := jsonstrict.ParseObject(sc.Text())
		if err != nil {
			die("%v", err)
		}
		label, _ := o["rotulo"].(string)
		parts := strings.SplitN(label, "/", 3)
		if len(parts) != 3 {
			die("label %q", label)
		}
		str := func(k string) string { s, _ := o[k].(string); return s }
		body, err := base64.StdEncoding.DecodeString(str("corpo"))
		if err != nil {
			die("%v", err)
		}
		var hs [][2]string
		hl, _ := o["cabecalhos"].([]any)
		for _, h := range hl {
			kv, _ := h.([]any)
			if len(kv) == 2 {
				k, _ := kv[0].(string)
				v, _ := kv[1].(string)
				hs = append(hs, [2]string{k, v})
			}
		}
		te, _ := o["te"].([]any)
		for _, x := range te {
			if s, _ := x.(string); strings.EqualFold(s, "chunked") {
				hs = append(hs, [2]string{"transfer-encoding", "chunked"})
			}
		}
		recs = append(recs, rec{parts[0], parts[1], parts[2],
			e.Extract(positive.Request{Site: parts[0], Method: str("metodo"), Path: str("uri"), Headers: hs, Body: body})})
	}
	if err := sc.Err(); err != nil {
		die("%v", err)
	}
	return recs
}
