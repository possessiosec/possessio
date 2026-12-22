// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/history"
)

func (g *gapRig) read() audit.Report {
	g.t.Helper()
	_, rep, err := history.ReadTrail(filepath.Join(g.dir, "h", "trail"), audit.Keys{"hist-1": g.key.Public()})
	if err != nil {
		g.t.Fatal(err)
	}
	return rep
}

func (g *gapRig) anchor() string { return filepath.Join(g.dir, "h", "anchor.json") }

// cutLines tira as n últimas linhas de um segmento, em limite de linha: a cadeia do que sobra confere.
func cutLines(t *testing.T, p string, n int) {
	t.Helper()
	b, err := history.ReadFileAt(p)
	if err != nil {
		t.Fatal(err)
	}
	ls := bytes.SplitAfter(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	if len(ls) <= n {
		t.Fatalf("segmento com %d linhas", len(ls))
	}
	if err := history.WriteFileAt(p, bytes.Join(ls[:len(ls)-n], nil), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ST-1192: apagar o fim da trilha (o segmento mais novo, ou as últimas linhas dele) é acusado por quem lê, pela console
// e pela subida, e o SIEM recebe o alerta.
func TestTailCutIsReported(t *testing.T) {
	for name, cut := range map[string]func(*testing.T, *gapRig){
		"segmento mais novo removido": func(t *testing.T, g *gapRig) {
			s := g.segments()
			if err := os.Remove(s[len(s)-1]); err != nil {
				t.Fatal(err)
			}
		},
		"último segmento truncado": func(t *testing.T, g *gapRig) {
			s := g.segments()
			cutLines(t, s[len(s)-1], 2) // o checkpoint e a linha que ele cobre
		},
		"todos os segmentos removidos": func(t *testing.T, g *gapRig) {
			for _, p := range g.segments() {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newGapRig(t)
			g.fill(4)
			if rep := g.read(); rep.BrokenAt != 0 {
				t.Fatalf("trilha intacta: %+v", rep)
			}
			cut(t, g)
			if len(g.segments()) > 0 {
				if rep := g.read(); rep.BrokenAt == 0 || rep.Err != history.ErrTail {
					t.Fatalf("corte não acusado: %+v", rep)
				}
			}
			if s, err := g.open(); err == nil {
				_ = s.Close()
				t.Fatal("subiu sobre uma trilha cortada")
			} else if !strings.Contains(err.Error(), history.ErrTail) {
				t.Fatal(err)
			}
			if ev, _ := os.ReadFile(filepath.Join(g.dir, "events.jsonl")); !strings.Contains(string(ev), `"source":"history_trail"`) {
				t.Fatalf("SIEM sem alerta: %s", ev)
			}
			if rep := g.read(); rep.BrokenAt == 0 { // a subida recusada não encobre o corte
				t.Fatalf("depois da subida recusada: %+v", rep)
			}
		})
	}
}

// ST-1192: com o serviço no ar, o corte aparece no Verify mesmo com a âncora apagada junto.
func TestRunningServiceReportsTailCutWithoutAnchor(t *testing.T) {
	g := newGapRig(t)
	g.fill(3)
	s, err := g.open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if rep := s.Verify(); rep.BrokenAt != 0 {
		t.Fatalf("intacta: %+v", rep)
	}
	segs := g.segments()
	cutLines(t, segs[len(segs)-1], 2)
	if err := os.Remove(g.anchor()); err != nil {
		t.Fatal(err)
	}
	if rep := s.Verify(); rep.Err != history.ErrTail {
		t.Fatalf("corte não acusado: %+v", rep)
	}
}

// ST-1192: âncora trocada não vale; a que nunca existiu (trilha de antes dela) sobe com aviso e passa a existir.
func TestAnchorForgedOrMissing(t *testing.T) {
	g := newGapRig(t)
	g.fill(2)
	b, err := history.ReadFileAt(g.anchor())
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(g.anchor()); st.Mode().Perm() != 0o600 {
		t.Fatalf("modo da âncora: %v", st.Mode())
	}
	if err := history.WriteFileAt(g.anchor(), bytes.Replace(b, []byte(`"at_seq":`), []byte(`"at_seq":1`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := g.read(); rep.BrokenAt == 0 {
		t.Fatal("âncora forjada aceita")
	}
	if err := os.Remove(g.anchor()); err != nil {
		t.Fatal(err)
	}
	s, err := g.open()
	if err != nil {
		t.Fatalf("trilha sem âncora não subiu: %v", err)
	}
	defer func() { _ = s.Close() }()
	if ev, _ := os.ReadFile(filepath.Join(g.dir, "events.jsonl")); strings.Count(string(ev), `"what":"anchor_missing"`) != 1 {
		t.Fatalf("aviso da âncora: %s", ev)
	}
	if _, err := os.Stat(g.anchor()); err != nil {
		t.Fatal(err)
	}
}

// BK-DH23: a primeira subida já assina: âncora no disco e checkpoint no SIEM antes do primeiro pedido.
func TestFirstBootHasCheckpoint(t *testing.T) {
	g := newGapRig(t)
	s, err := g.open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ev, _ := os.ReadFile(filepath.Join(g.dir, "events.jsonl"))
	if _, err := os.Stat(g.anchor()); err != nil || !strings.Contains(string(ev), `"event":"history.checkpoint"`) || strings.Contains(string(ev), "anchor_missing") {
		t.Fatalf("primeira subida: %v %s", err, ev)
	}
	if rep := s.Verify(); rep.BrokenAt != 0 || rep.Checkpoints != 1 {
		t.Fatalf("%+v", rep)
	}
}
