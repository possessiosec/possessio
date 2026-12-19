// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command contract-adapter é o adaptador de linha de comando do contrato (spec/contract/README.md): um caso JSON por linha no stdin, uma linha {"id":...,"outcomes":[...]} no stdout.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

type outcome struct {
	ok            bool
	value, reason string
}

func optStr(m map[string]any, k string) *string {
	if s, ok := m[k].(string); ok {
		return &s
	}
	return nil
}

func reasonOf(err error) string {
	switch e := err.(type) {
	case *server.ProofError:
		return string(e.Reason)
	case *server.BindingError:
		return e.Reason
	case *server.DeviceError:
		return e.Reason
	}
	return "EXCEPTION " + err.Error()
}

type setNonces map[string]bool

func (s setNonces) IsValid(n string) bool { return s[n] }

func execute(c map[string]any) []outcome {
	switch c["kind"] {
	case "binding":
		in := c["input"].(map[string]any)
		cnf, _ := in["cnf"].(map[string]any)
		r, err := server.CheckTokenBinding(cnf, optStr(in, "scheme"), optStr(in, "proofJkt"), optStr(in, "presentedX5t"))
		if err != nil {
			return []outcome{{false, "", reasonOf(err)}}
		}
		return []outcome{{true, string(r), ""}}
	case "device":
		in := c["input"].(map[string]any)
		var d *server.DeviceRecord
		if dm, ok := in["device"].(map[string]any); ok {
			d = &server.DeviceRecord{DeviceID: dm["deviceId"].(string), Subject: dm["subject"].(string),
				CertificateX5t: optStr(dm, "certificateX5t"), Active: dm["active"] == true}
			for _, k := range dm["registeredJkts"].([]any) {
				d.RegisteredJKTs = append(d.RegisteredJKTs, k.(string))
			}
		}
		r, err := server.CheckDevice(d, optStr(in, "subject"), optStr(in, "proofJkt"), optStr(in, "presentedX5t"))
		if err != nil {
			return []outcome{{false, "", reasonOf(err)}}
		}
		return []outcome{{true, r.DeviceID, ""}}
	case "validator":
		cfg := c["config"].(map[string]any)
		now := time.Unix(cfg["now"].(int64), 0)
		clock := func() time.Time { return now }
		nonces := setNonces{}
		for _, n := range cfg["nonces"].([]any) {
			nonces[n.(string)] = true
		}
		vc := server.ValidatorConfig{Clock: clock, MaxAge: time.Duration(cfg["maxAge"].(int64)) * time.Second,
			ClockSkew: time.Duration(cfg["skew"].(int64)) * time.Second, Replay: server.NewMemoryReplayCache(clock),
			RequireNonce: cfg["requireNonce"] == true}
		if len(nonces) > 0 || vc.RequireNonce {
			vc.Nonces = nonces
		}
		if raw, ok := cfg["algs"].([]any); ok { // S-0064: lista de algoritmos do caso
			for _, a := range raw {
				vc.Algs = append(vc.Algs, a.(string))
			}
		}
		v := server.NewValidator(vc)
		var out []outcome
		for _, s := range c["steps"].([]any) {
			r := s.(map[string]any)["request"].(map[string]any)
			var dpop []string
			for _, h := range r["dpop"].([]any) {
				dpop = append(dpop, h.(string))
			}
			method, _ := r["method"].(string)
			htu, _ := r["htu"].(string)
			p, err := v.Validate(server.DPoPRequest{DPoP: dpop, Method: method, HTU: htu,
				AccessToken: optStr(r, "accessToken"), ExpectedJKT: optStr(r, "expectedJkt")})
			if err != nil {
				out = append(out, outcome{false, "", reasonOf(err)})
			} else {
				out = append(out, outcome{true, p.JKT, ""})
			}
		}
		return out
	}
	return []outcome{{false, "", "UNKNOWN_CASE_KIND"}}
}

func jstr(s string, present bool) string {
	if !present {
		return "null"
	}
	return server.Quote(s)
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 16<<20)
	w := bufio.NewWriter(os.Stdout)
	for in.Scan() {
		line := in.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		c, err := jsonstrict.ParseObject(line)
		if err != nil {
			fmt.Fprintln(os.Stderr, "caso inválido:", err)
			os.Exit(2)
		}
		id, _ := c["id"].(string)
		var b strings.Builder
		b.WriteString(`{"id":` + server.Quote(id) + `,"outcomes":[`)
		for i, o := range execute(c) {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"ok":%t,"value":%s,"reason":%s}`, o.ok, jstr(o.value, o.ok), jstr(o.reason, !o.ok))
		}
		b.WriteString("]}")
		if _, err := fmt.Fprintln(w, b.String()); err != nil {
			fmt.Fprintln(os.Stderr, "saída:", err)
			os.Exit(1)
		}
	}
	// Entrada cortada ou resposta não escrita não pode parecer contrato cumprido.
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "entrada:", err)
		os.Exit(2)
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "saída:", err)
		os.Exit(1)
	}
}
