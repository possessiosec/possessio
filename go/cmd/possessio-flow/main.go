// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-flow aprende e avalia o sinal de caminho fora do caminho do pedido, a partir do access log
// em JSON (uma linha por pedido: ts em milissegundos, origin, sid, method, path, query, body, status,
// dest, site, waf). learn grava o modelo (rascunho); score devolve um sinal por linha; diff mostra o que mudou
// entre o modelo aprovado e um novo; approve assina a aprovação de uma pessoa; verify confere a aprovação.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"possessiosec.com/possessio/go/flow"
)

type line struct {
	TS     int64    `json:"ts"`
	Origin string   `json:"origin"`
	SID    string   `json:"sid"`
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Query  []string `json:"query"`
	Body   []string `json:"body"`
	Status int      `json:"status"`
	Dest   string   `json:"dest"`
	Site   string   `json:"site"`
	WAF    bool     `json:"waf"`
}

// inDir abre como raiz o diretório do caminho que o operador passou e devolve o último componente: a leitura e a
// escrita ficam presas a esse diretório (os.Root recusa um link simbólico no nome que aponte para fora dele).
func inDir(path string) (*os.Root, string, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return nil, "", err
	}
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, "", err
	}
	return r, filepath.Base(p), nil
}

func readFile(path string) ([]byte, error) {
	r, name, err := inDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // só leitura; nada a perder no fechamento
	return r.ReadFile(name)
}

func writeFile(path string, data []byte) error {
	r, name, err := inDir(path)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }() // o erro da escrita já saiu de WriteFile
	return r.WriteFile(name, data, 0o600)
}

func read(path string) ([]flow.Event, error) {
	r, name, err := inDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // só leitura; nada a perder no fechamento
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	var out []flow.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var l line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return nil, fmt.Errorf("linha %d: %w", len(out)+1, err)
		}
		out = append(out, flow.Event{Time: time.UnixMilli(l.TS), Origin: l.Origin, Session: l.SID, Method: l.Method, Path: l.Path,
			Params: append(l.Query, l.Body...), Status: l.Status, FetchDest: l.Dest, FetchSite: l.Site, Flagged: l.WAF})
	}
	return out, sc.Err()
}

const usage = "uso: possessio-flow learn|score|diff|approve|verify [opções]"

func die(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func readModel(path string) ([]byte, flow.Model) {
	b, err := readFile(path)
	if err != nil {
		die(err)
	}
	m, err := flow.ParseModel(string(b))
	if err != nil {
		die(err)
	}
	return b, m
}

// privateKey lê a chave privada P-256 de quem aprova (PEM, PKCS#8 ou SEC 1).
func privateKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("chave sem PEM")
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("a chave precisa ser P-256")
	}
	return ec, nil
}

// approvals trata diff, approve e verify, que não leem access log.
func approvals(cmd string, args []string) {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	model := fs.String("model", "", "arquivo do modelo")
	neu := fs.String("new", "", "diff: modelo novo, comparado com -model (o aprovado)")
	prev := fs.String("previous", "", "approve: modelo aprovado antes deste (para o histórico e a volta atrás)")
	keyPath := fs.String("key", "", "approve: chave privada P-256 de quem aprova (PEM)")
	approvers := fs.String("approvers", "", "verify: chaves públicas de quem pode aprovar (PEM)")
	min := fs.Int("min", 1, "verify: assinaturas de pessoas distintas exigidas")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	switch cmd {
	case "diff":
		_, old := readModel(*model)
		_, n := readModel(*neu)
		enc := json.NewEncoder(os.Stdout)
		for _, c := range flow.Diff(old, n) {
			if err := enc.Encode(c); err != nil {
				die(err)
			}
		}
	case "approve":
		text, _ := readModel(*model)
		key, err := privateKey(*keyPath)
		if err != nil {
			die(err)
		}
		kid, err := flow.KeyID(&key.PublicKey)
		if err != nil {
			die(err)
		}
		previous := ""
		if *prev != "" {
			b, err := readFile(*prev)
			if err != nil {
				die(err)
			}
			previous = flow.Digest(b)
		}
		var existing *flow.Approval
		if b, err := readFile(*model + ".approval"); err == nil {
			if existing, err = flow.ParseApproval(string(b)); err != nil {
				die(err)
			}
		}
		a, err := flow.Approve(text, previous, existing, kid, key)
		if err != nil {
			die(fmt.Errorf("a aprovação existente é de outro modelo ou de outro anterior: %w", err))
		}
		if err := writeFile(*model+".approval", a.Marshal()); err != nil {
			die(err)
		}
		fmt.Printf("modelo sha256 %s aprovado por %s (%d assinatura(s))\n", a.Model, kid, len(a.Signatures))
	case "verify":
		text, _ := readModel(*model)
		keys, err := readFile(*approvers)
		if err != nil {
			die(err)
		}
		trusted, err := flow.ParseApprovers(keys)
		if err != nil {
			die(err)
		}
		b, err := readFile(*model + ".approval")
		if err != nil {
			die(err)
		}
		a, err := flow.ParseApproval(string(b))
		if err != nil {
			die(err)
		}
		who, err := a.Verify(text, trusted, *min)
		if err != nil {
			die(fmt.Errorf("%w: assinaturas válidas %v", err, who))
		}
		fmt.Printf("modelo sha256 %s aprovado por %v; anterior %s\n", a.Model, who, a.Previous)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "diff", "approve", "verify":
		approvals(os.Args[1], os.Args[2:])
		return
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	in := fs.String("in", "", "access log JSON")
	model := fs.String("model", "", "arquivo do modelo")
	d := flow.DefaultLearnParams()
	window := fs.Duration("window", d.Window, "janela do histórico")
	cov := fs.Float64("coverage", d.Coverage, "cobertura mínima da regra")
	anyOf := fs.Int("max-any-of", d.MaxAnyOf, "tamanho máximo do conjunto de pré-requisitos")
	minS := fs.Int("min-sessions", d.MinSessions, "sessões mínimas por passo")
	minO := fs.Int("min-origins", d.MinOrigins, "origens mínimas por passo")
	fallback := fs.Bool("origin-fallback", d.OriginFallback, "histórico da origem vale junto com o da sessão")
	taint := fs.Int("taint-not-found", d.TaintNotFound, "respostas 404 que tiram a origem do aprendizado (0 desliga)")
	noFlags := fs.Bool("ignore-flags", false, "ignora o veredito de outros componentes no aprendizado (só para medir)")
	escalate := fs.Int("escalate", 3, "passos fora do caminho na sessão para o sinal alto")
	if err := fs.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}
	ev, err := read(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	switch os.Args[1] {
	case "learn":
		if *noFlags {
			for i := range ev {
				ev[i].Flagged = false
			}
		}
		m, err := flow.Learn(ev, flow.LearnParams{Window: *window, Coverage: *cov, MaxAnyOf: *anyOf, MinSessions: *minS, MinOrigins: *minO, OriginFallback: *fallback, TaintNotFound: *taint})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		b, _ := json.MarshalIndent(m, "", " ")
		if err := writeFile(*model, append(b, '\n')); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "score":
		b, err := readFile(*model)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		m, err := flow.ParseModel(string(b))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		s := flow.NewScorer(m, *window, *fallback, 0, *escalate)
		w := bufio.NewWriter(os.Stdout)
		enc := json.NewEncoder(w)
		for i, e := range ev {
			sig := s.Observe(e)
			if err := enc.Encode(map[string]any{"i": i, "ts": e.Time.UnixMilli(), "level": sig.Level.String(), "reason": sig.Reason, "also": sig.Also, "uncertain": sig.Uncertain, "step": sig.Step, "class": sig.Class, "need": sig.Need}); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		if err := w.Flush(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}
