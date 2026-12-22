// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history_test

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/internal/pqc"
)

// witness faz o que a console faz a cada leitura: ReadTrail e, com a trilha lida, a testemunha na pasta de estado dela.
func (g *gapRig) witness(pub pqc.Key) (audit.Report, error) {
	g.t.Helper()
	lines, rep, err := history.ReadTrail(filepath.Join(g.dir, "h", "trail"), audit.Keys{"hist-1": g.key.Public()})
	if err != nil {
		g.t.Fatal(err)
	}
	werr := history.Witness(g.witnessPath(), lines, &rep, pub)
	return rep, werr
}

func (g *gapRig) witnessPath() string { return filepath.Join(g.dir, "console", "history-witness.json") }

func newWitnessRig(t *testing.T) *gapRig {
	g := newGapRig(t)
	if err := os.MkdirAll(filepath.Join(g.dir, "console"), 0o700); err != nil {
		t.Fatal(err)
	}
	return g
}

// ST-1201: quem escreve a trilha (o contêiner da história, com a chave de assinatura, ou quem grava na pasta dela)
// apaga a âncora junto com o fim, com o serviço parado; a testemunha da console, fora do alcance dele, acusa.
func TestWitnessCatchesCutWithAnchorDeleted(t *testing.T) {
	g := newWitnessRig(t)
	g.fill(4)
	if rep, err := g.witness(g.key.Public()); err != nil || rep.BrokenAt != 0 {
		t.Fatalf("trilha intacta: %+v %v", rep, err)
	}
	if st, err := os.Stat(g.witnessPath()); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("testemunha não gravada em 0600: %v", err)
	}
	s := g.segments()
	if err := os.Remove(s[len(s)-1]); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(g.anchor()); err != nil {
		t.Fatal(err)
	}
	if rep := g.read(); rep.BrokenAt != 0 {
		t.Fatalf("sem âncora, a trilha cortada ainda confere sozinha (pré-condição): %+v", rep)
	}
	if rep, _ := g.witness(g.key.Public()); rep.Err != history.ErrTail {
		t.Fatalf("corte com a âncora apagada não acusado pela testemunha: %+v", rep)
	}
}

// ST-1201: âncora mais velha posta de volta junto com a trilha daquele momento: a âncora confere, a testemunha não.
func TestWitnessCatchesAnchorRollback(t *testing.T) {
	g := newWitnessRig(t)
	g.fill(2)
	snap := map[string][]byte{}
	for _, p := range append(g.segments(), g.anchor()) {
		b, err := history.ReadFileAt(p)
		if err != nil {
			t.Fatal(err)
		}
		snap[p] = b
	}
	g.fill(2)
	if rep, err := g.witness(g.key.Public()); err != nil || rep.BrokenAt != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	for _, p := range g.segments() {
		if _, kept := snap[p]; !kept {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
	}
	for p, b := range snap {
		if err := history.WriteFileAt(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if rep := g.read(); rep.BrokenAt != 0 {
		t.Fatalf("a trilha voltada com a âncora dela confere sozinha (pré-condição): %+v", rep)
	}
	if rep, _ := g.witness(g.key.Public()); rep.Err != history.ErrTail {
		t.Fatalf("âncora voltada não acusada: %+v", rep)
	}
}

// BK-DH24: a testemunha só anda para a frente e não é regravada sem checkpoint novo; ilegível quebra a leitura;
// assinada por outra chave (a troca de chave começa trilha nova) é substituída.
func TestWitnessForwardOnlyAndFailsClosed(t *testing.T) {
	g := newWitnessRig(t)
	g.fill(2)
	if _, err := g.witness(g.key.Public()); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		root, err := os.OpenRoot(g.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		if err := root.Chmod("console", 0o500); err != nil {
			t.Fatal(err)
		}
		rep, err := g.witness(g.key.Public())
		_ = root.Chmod("console", 0o700) // restaura antes de qualquer Fatal
		if err != nil || rep.BrokenAt != 0 {
			t.Fatalf("sem checkpoint novo a testemunha foi regravada: %+v %v", rep, err)
		}
	}
	good, err := history.ReadFileAt(g.witnessPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := history.WriteFileAt(g.witnessPath(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, _ := g.witness(g.key.Public()); rep.Err != history.ErrWitness {
		t.Fatalf("testemunha ilegível aceita: %+v", rep)
	}
	// Outra chave fixada (troca de chave): a testemunha de antes não confere, não acusa corte e dá lugar à nova.
	other, err := pqc.NewPrivateKey(append(seed(0x61), seed(0x62)...))
	if err != nil {
		t.Fatal(err)
	}
	if err := history.WriteFileAt(g.witnessPath(), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, err := g.witness(other.Public()); err != nil || rep.BrokenAt != 0 {
		t.Fatalf("testemunha de outra chave: %+v %v", rep, err)
	}
	if b, _ := history.ReadFileAt(g.witnessPath()); !bytes.Equal(b, good) {
		t.Fatal("testemunha substituída por outra coisa que o último checkpoint lido")
	}
	// testemunha à frente adulterada (assinatura que não confere): substituída, não acusa corte
	forged := bytes.Replace(good, []byte(`"at_seq":`), []byte(`"at_seq":9`), 1)
	if err := history.WriteFileAt(g.witnessPath(), forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, err := g.witness(g.key.Public()); err != nil || rep.BrokenAt != 0 {
		t.Fatalf("testemunha que não confere: %+v %v", rep, err)
	}
	if b, _ := history.ReadFileAt(g.witnessPath()); !bytes.Equal(b, good) {
		t.Fatalf("testemunha não voltou ao último checkpoint lido: %s", b)
	}
	// trilha quebrada não move a testemunha
	if err := os.Remove(g.witnessPath()); err != nil {
		t.Fatal(err)
	}
	lines, broken, err := history.ReadTrail(filepath.Join(g.dir, "h", "trail"), audit.Keys{"hist-1": g.key.Public()})
	if err != nil || len(lines) == 0 {
		t.Fatal(err)
	}
	broken.BrokenAt, broken.Err = 3, "chain" // linhas com checkpoint, mas a leitura acusou quebra
	if err := history.Witness(g.witnessPath(), lines, &broken, g.key.Public()); err != nil || broken.Err != "chain" {
		t.Fatal(err)
	}
	if _, err := os.Stat(g.witnessPath()); !os.IsNotExist(err) {
		t.Fatal("trilha quebrada gravou testemunha")
	}
}
