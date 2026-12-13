// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command labmeasure reproduces, from the lab capture, the content columns of the fourth measurement of the positive
// model (spec/suite/positive-model.md §5, PMT-14, BK-PM1..PM11, ST-761). The generated traffic and the attack payloads
// stay in the lab, so this runs there and not in go test:
//
//	go run ./waf/positive/labmeasure -lab <directory with captura.jsonl>
//
// Exit: 0 when every number matches the measurement; 1 on any difference; 2 on usage or an unreadable capture.
package main

import (
	"bufio"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/waf/positive"
)

var failed bool

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "labmeasure: "+format+"\n", a...)
	os.Exit(2)
}

func report(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "labmeasure: "+format+"\n", a...)
	failed = true
}

func main() {
	lab := flag.String("lab", "", "directory with captura.jsonl")
	flag.Parse()
	if *lab == "" {
		die("use -lab <directory with captura.jsonl>")
	}
	root, err := os.OpenRoot(filepath.Clean(*lab))
	if err != nil {
		die("%v", err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open("captura.jsonl")
	if err != nil {
		die("%v", err)
	}
	defer func() { _ = f.Close() }()
	type rec struct {
		group, phase, id string
		req              positive.Request
	}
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
		// Every group ran on the same lab host; the site is the group.
		recs = append(recs, rec{parts[0], parts[1], parts[2], positive.Request{Site: parts[0], Method: str("metodo"), Path: str("uri"), Headers: hs, Body: body}})
	}
	if err := sc.Err(); err != nil {
		die("%v", err)
	}
	e := positive.Extractor{Key: []byte("measurement-4-test-key-000000000"), Limits: positive.DefaultLimits()}
	m := positive.New()
	for _, r := range recs {
		if r.phase == "aprende" {
			m.Learn(e.Extract(r.req))
		}
	}
	// A case counts as refused only when all its requests are refused (a2 sends 20 streams).
	refused := map[string]bool{}
	seen := map[string]bool{}
	falseRefusals := map[string]int{}
	validation := map[string]int{}
	for _, r := range recs {
		ref := len(m.Judge(e.Extract(r.req))) > 0
		switch r.phase {
		case "valida":
			validation[r.group]++
			if ref {
				falseRefusals[r.group]++
			}
		case "ataque", "controle":
			k := r.group + "/" + r.phase + "/" + r.id
			if !seen[k] {
				seen[k], refused[k] = true, ref
			} else {
				refused[k] = refused[k] && ref
			}
		}
	}
	// MODELO-POSITIVO-4.md, column "modelo 4, só conteúdo", and the validation window.
	want := map[string][2]int{"apache-h2": {0, 2}, "django": {2, 2}, "nginx-h2": {0, 2}, "nginx-rift": {3, 3},
		"node": {2, 2}, "php": {4, 4}, "ruby": {2, 2}, "sintetico": {28, 35}, "wordpress": {2, 2}}
	got := map[string][2]int{}
	var passed []string
	for k, ref := range refused {
		p := strings.SplitN(k, "/", 3)
		if p[1] != "ataque" {
			continue
		}
		g := got[p[0]]
		g[1]++
		if ref {
			g[0]++
		} else {
			passed = append(passed, p[2])
		}
		got[p[0]] = g
	}
	total := 0
	for g, w := range want {
		if got[g] != w {
			report("%s: refused %d of %d attacks, measurement 4 had %d of %d", g, got[g][0], got[g][1], w[0], w[1])
		}
		total += got[g][0]
		if validation[g] != map[bool]int{true: 440, false: 400}[g == "sintetico"] {
			report("%s: %d validation requests", g, validation[g])
		}
		if falseRefusals[g] != 0 {
			report("%s: %d false refusals in validation, measurement 4 had 0", g, falseRefusals[g])
		}
	}
	if total != 43 {
		report("content refuses %d of 54 attacks, measurement 4 had 43", total)
	}
	// The other six attacks of the 49 are stopped by the edge, not by this package: n3, s17 and s34 carry a Host
	// outside the site list (ST-745), n1, a1 and a2 need HTTP/2 to reach the backend (BK-WAF42). s03, s07, s08,
	// s35 and s36 escape: s03 has the form of a legitimate request, the others live in header values.
	sort.Strings(passed)
	if strings.Join(passed, " ") != "a1 a2 n1 n3 s03 s07 s08 s17 s34 s35 s36" {
		report("attacks the content lets through: %v", passed)
	}
	wantControls := map[string]bool{"php/p4": true, "node/b3": true, "sintetico/s29": true, "sintetico/s31": true,
		"ruby/y3": false, "django/d3": false, "nginx-rift/r4": false, "nginx-h2/n2": false, "apache-h2/a3": false, "wordpress/w3": false}
	for k, w := range wantControls {
		p := strings.SplitN(k, "/", 2)
		if got := refused[p[0]+"/controle/"+p[1]]; got != w {
			report("control %s: refused=%t, measurement 4 had %t", k, got, w)
		}
	}
	if failed {
		os.Exit(1)
	}
	fmt.Println("labmeasure: measurement 4 reproduced (43 of 54 attacks refused by content, 0 false refusals)")
}
