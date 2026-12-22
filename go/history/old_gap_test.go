// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history_test

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/internal/pqc"
)

// gapRig abre a história num diretório que sobrevive ao fechamento, para fechar, mexer nos segmentos e abrir de novo.
type gapRig struct {
	t    *testing.T
	dir  string
	clk  *clock
	ring *history.Keyring
	key  *pqc.PrivateKey
	ev   *history.Events
}

func newGapRig(t *testing.T) *gapRig {
	t.Helper()
	dir := t.TempDir()
	ring, err := history.NewKeyring(map[string][]byte{"k1": seed(0x41)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := pqc.NewPrivateKey(append(seed(0x53), seed(0x54)...))
	if err != nil {
		t.Fatal(err)
	}
	g := &gapRig{t: t, dir: dir, clk: &clock{t0}, ring: ring, key: key}
	if g.ev, err = history.OpenEvents(filepath.Join(dir, "events.jsonl"), g.clk.now); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.ev.Close() })
	return g
}

func (g *gapRig) open() (*history.Store, error) {
	return history.Open(history.Config{Dir: filepath.Join(g.dir, "h"), Keyring: g.ring, SignKID: "hist-1", SignKey: g.key, Events: g.ev, Clock: g.clk.now})
}

func (g *gapRig) segments() []string {
	segs, _ := filepath.Glob(filepath.Join(g.dir, "h", "trail", "history-*.log"))
	sort.Strings(segs)
	return segs
}

// fill escreve uma decisão a cada 40 minutos durante n passos: cada uma cai num segmento novo (fecham com 30 minutos).
func (g *gapRig) fill(n int) {
	g.t.Helper()
	s, err := g.open()
	if err != nil {
		g.t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		for _, l := range decisions(rec("g-"+strconv.Itoa(i), "dev-g", g.clk.t, "")) {
			history.NewIngestor(s, "cfg-hash").Decision(l)
		}
		g.clk.t = g.clk.t.Add(11 * time.Second)
		s.Flush()
		g.clk.t = g.clk.t.Add(40 * time.Minute)
	}
	if err := s.Close(); err != nil {
		g.t.Fatal(err)
	}
}

// F1 (revisão de feat/historico-padrao): com o serviço parado, a limpeza do sistema apagou os segmentos mais antigos sem
// linha audit.retention. Ao voltar, a história registra o buraco pelo caminho assinado da retenção e sobe, em vez de
// entrar em laço de reinício com "trail does not verify".
func TestStartRecordsOldSegmentsRemovedWhileStopped(t *testing.T) {
	g := newGapRig(t)
	g.fill(6)
	segs := g.segments()
	if len(segs) < 5 {
		t.Fatalf("segmentos: %v", segs)
	}
	g.clk.t = g.clk.t.Add(26 * time.Hour) // parado mais que a retenção
	for _, p := range segs[:2] {          // o que o systemd-tmpfiles faria: some, sem registro
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	s, err := g.open()
	if err != nil {
		t.Fatalf("não subiu depois da limpeza externa: %v", err)
	}
	defer func() { _ = s.Close() }()
	rep := s.Verify()
	if rep.BrokenAt != 0 || !rep.StartsAfterRetention {
		t.Fatalf("cadeia depois do registro: %+v", rep)
	}
	lines, _, err := history.ReadTrail(filepath.Join(g.dir, "h", "trail"), audit.Keys{"hist-1": g.key.Public()})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range lines {
		if strings.Contains(l, `"type":"audit.retention"`) && strings.Contains(l, `"cause":"unrecorded"`) {
			found = true
		}
	}
	if !found {
		t.Fatal("sem linha audit.retention do buraco")
	}
	ev, _ := os.ReadFile(filepath.Join(g.dir, "events.jsonl"))
	if !strings.Contains(string(ev), `"what":"unrecorded_removal"`) {
		t.Fatalf("SIEM sem aviso do buraco: %s", ev)
	}
	// O expurgo normal segue: o resto, também vencido, sai com retenção assinada e a cadeia continua íntegra.
	if err := s.Purge(); err != nil {
		t.Fatal(err)
	}
	if rep := s.Verify(); rep.BrokenAt != 0 {
		t.Fatalf("cadeia depois do expurgo: %+v", rep)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := g.open() // e sobe de novo sem registrar outra vez
	if err != nil {
		t.Fatalf("segunda subida: %v", err)
	}
	_ = s2.Close()
}

// ST-155 continua: começo apagado ainda dentro da retenção, ou buraco no meio, recusa a subida.
func TestStartRefusesRecentOrMiddleGap(t *testing.T) {
	g := newGapRig(t)
	g.fill(6)
	segs := g.segments()
	g.clk.t = g.clk.t.Add(time.Hour) // o segmento mais antigo que fica ainda está dentro das 24 horas
	if err := os.Remove(segs[0]); err != nil {
		t.Fatal(err)
	}
	if s, err := g.open(); err == nil {
		_ = s.Close()
		t.Fatal("subiu com o começo apagado dentro da retenção")
	}

	g2 := newGapRig(t)
	g2.fill(6)
	segs = g2.segments()
	g2.clk.t = g2.clk.t.Add(26 * time.Hour)
	if err := os.Remove(segs[2]); err != nil { // buraco no meio, mesmo velho
		t.Fatal(err)
	}
	if s, err := g2.open(); err == nil {
		_ = s.Close()
		t.Fatal("subiu com buraco no meio da trilha")
	}
}
