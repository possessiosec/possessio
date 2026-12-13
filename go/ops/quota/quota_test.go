// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package quota

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// put writes a file of n bytes with mtime ageDays before t0.
func put(t *testing.T, dir, name string, n int, ageDays float64, firstLine string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := firstLine
	if len(body) < n {
		body += strings.Repeat("x", n-len(body))
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	mt := t0.Add(-time.Duration(ageDays * float64(Day)))
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	es, _ := os.ReadDir(dir)
	var n []string
	for _, e := range es {
		n = append(n, e.Name())
	}
	return strings.Join(n, ",")
}

func freeOf(v int64) func() (int64, error) { return func() (int64, error) { return v, nil } }

// BK-OP10: a kind over its quota loses its oldest whole files, never the newest.
func TestRotateOldestFirst(t *testing.T) {
	d := t.TempDir()
	waf := filepath.Join(d, "waf")
	put(t, waf, "a.log", 100, 3, "")
	put(t, waf, "b.log", 100, 2, "")
	put(t, waf, "c.log", 100, 1, "")
	m := &Manager{Kinds: []Kind{{Name: "waf", Dir: waf, Quota: 150}}, Reserve: 10, Free: freeOf(1000), Now: func() time.Time { return t0 }}
	s, ev, err := m.Enforce()
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, waf); got != "c.log" {
		t.Fatalf("restou %s", got)
	}
	if len(ev) != 2 || ev[0].File != "a.log" || ev[1].File != "b.log" || ev[0].Type != "rotated" {
		t.Fatalf("eventos %+v", ev)
	}
	if s.Kinds[0].Bytes != 100 || s.Kinds[0].OverQuota {
		t.Fatalf("%+v", s.Kinds[0])
	}
	// One huge file alone stays: it may be open for writing.
	put(t, waf, "c.log", 500, 1, "")
	_, ev, _ = m.Enforce()
	if len(ev) != 0 || names(t, waf) != "c.log" {
		t.Fatalf("apagou o arquivo ativo: %+v", ev)
	}
}

// BK-OP14 (option A): the trail keeps every file younger than 400 days, even
// over its quota; disposable kinds give way first; then capture pauses.
func TestTrailNeverBeforeRetention(t *testing.T) {
	d := t.TempDir()
	trail, pcap, logs := filepath.Join(d, "trail"), filepath.Join(d, "pcap"), filepath.Join(d, "logs")
	put(t, trail, "seg-1", 100, 399, `{"ts":"2025-06-27T00:00:00Z","type":"x"}`+"\n")
	put(t, trail, "seg-2", 100, 10, "")
	put(t, trail, "seg-3", 100, 1, "")
	put(t, pcap, "p1", 100, 5, "")
	put(t, pcap, "p2", 100, 4, "")
	put(t, pcap, "p3", 100, 3, "")
	put(t, logs, "l1", 50, 2, "")
	put(t, logs, "l2", 50, 1, "")
	flag := filepath.Join(d, "pcap.paused")
	free := int64(150)
	m := &Manager{
		Kinds: []Kind{
			{Name: "trail", Dir: trail, Quota: 100, MinRetention: 400 * Day},
			{Name: "pcap", Dir: pcap, Quota: 1000},
			{Name: "logs", Dir: logs, Quota: 1000},
		},
		GiveOrder: []string{"pcap", "logs"},
		Reserve:   400, PauseFlag: flag,
		Free: func() (int64, error) { return free, nil }, Now: func() time.Time { return t0 },
	}
	s, ev, err := m.Enforce()
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, trail); got != "seg-1,seg-2,seg-3" {
		t.Fatalf("trilha perdeu arquivo dentro de 400 dias: %s", got)
	}
	// pcap gave p1, p2 (newest stays); logs gave l1: 150+250 = 400 = reserve.
	if names(t, pcap) != "p3" || names(t, logs) != "l2" {
		t.Fatalf("pcap=%s logs=%s", names(t, pcap), names(t, logs))
	}
	if s.ReserveLow || s.PcapPaused {
		t.Fatalf("reserva recuperada e ainda assim pausou: %+v", s)
	}
	if !s.Kinds[0].OldestExact || !s.Kinds[0].Oldest.Equal(time.Date(2025, 6, 27, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("registro mais antigo %+v", s.Kinds[0])
	}
	gave := 0
	for _, e := range ev {
		if e.Type == "gave" {
			gave++
		}
	}
	if gave != 3 {
		t.Fatalf("cessões %d: %+v", gave, ev)
	}

	// Nothing left to give: capture pauses, retention at risk, trail intact.
	free = 100
	s, ev, _ = m.Enforce()
	if !s.PcapPaused || !s.AtRisk || !s.ReserveLow {
		t.Fatalf("%+v", s)
	}
	if _, err := os.Stat(flag); err != nil {
		t.Fatal("sem arquivo de pausa")
	}
	if names(t, trail) != "seg-1,seg-2,seg-3" {
		t.Fatal("trilha apagada sob pressão")
	}
	if !has(ev, "pcap-paused") || !has(ev, "retention-at-risk") {
		t.Fatalf("%+v", ev)
	}
	// Back above the reserve but within 10%: stays paused (no flapping).
	free = 420
	s, _, _ = m.Enforce()
	if !s.PcapPaused {
		t.Fatal("retomou sem folga")
	}
	free = 441
	s, ev, _ = m.Enforce()
	if s.PcapPaused || !has(ev, "pcap-resumed") {
		t.Fatalf("não retomou: %+v", ev)
	}
}

// After 400 days the trail rotates like any other kind.
func TestTrailRotatesAfterRetention(t *testing.T) {
	d := t.TempDir()
	put(t, d, "seg-1", 100, 401, "")
	put(t, d, "seg-2", 100, 1, "")
	m := &Manager{Kinds: []Kind{{Name: "trail", Dir: d, Quota: 100, MinRetention: 400 * Day}}, Free: freeOf(1 << 30), Now: func() time.Time { return t0 }}
	if _, ev, _ := m.Enforce(); len(ev) != 1 || ev[0].File != "seg-1" {
		t.Fatalf("%+v", ev)
	}
}

// BK-OP16: symbolic links and subdirectories are never followed or removed.
func TestSkipsLinksAndDirs(t *testing.T) {
	d := t.TempDir()
	k := filepath.Join(d, "k")
	outside := filepath.Join(d, "outside")
	put(t, outside, "victim", 500, 30, "")
	put(t, k, "a", 10, 2, "")
	put(t, k, "b", 10, 1, "")
	if err := os.Symlink(filepath.Join(outside, "victim"), filepath.Join(k, "0link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(k, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Kinds: []Kind{{Name: "k", Dir: k, Quota: 1}}, Free: freeOf(1 << 30), Now: func() time.Time { return t0 }}
	if _, _, err := m.Enforce(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outside, "victim")); err != nil {
		t.Fatal("alvo do link apagado")
	}
	if _, err := os.Lstat(filepath.Join(k, "0link")); err != nil {
		t.Fatal("link apagado")
	}
}

// BK-OP12: the console sees how many days the quota covers and is warned when
// that is short; a missing directory is reported, not created.
func TestCoverDaysAndMissing(t *testing.T) {
	d := t.TempDir()
	k := filepath.Join(d, "tx")
	put(t, k, "a", 1000, 10, "")
	put(t, k, "b", 1000, 0.5, "")
	m := &Manager{Kinds: []Kind{
		{Name: "tx", Dir: k, Quota: 2500},
		{Name: "deceive", Dir: filepath.Join(d, "none"), Quota: 10},
	}, Free: freeOf(1 << 30), Now: func() time.Time { return t0 }}
	s, _, err := m.Enforce()
	if err != nil {
		t.Fatal(err)
	}
	tx := s.Kinds[0]
	if tx.RatePerDay != 200 || tx.CoverDays != 12.5 || tx.LowRetention {
		t.Fatalf("%+v", tx)
	}
	m.Kinds[0].WarnDays = 30
	s, _, _ = m.Enforce()
	if !s.Kinds[0].LowRetention {
		t.Fatal("sem alerta de pouca retenção")
	}
	if !s.Kinds[1].Missing {
		t.Fatal("tipo ausente não marcado")
	}
	if _, err := os.Stat(filepath.Join(d, "none")); err == nil {
		t.Fatal("criou diretório")
	}
}

func has(ev []Event, typ string) bool {
	for _, e := range ev {
		if e.Type == typ {
			return true
		}
	}
	return false
}

// BK-LG01: database files are measured, never removed, not even to defend the reserve.
func TestMeasureOnlyNeverRemoved(t *testing.T) {
	d := t.TempDir()
	put(t, d, "base-1", 100, 30, "")
	put(t, d, "base-2", 100, 1, "")
	m := &Manager{Kinds: []Kind{{Name: "postgres", Dir: d, Quota: 10, MeasureOnly: true}}, GiveOrder: []string{"postgres"},
		Reserve: 1 << 40, Free: freeOf(0), Now: func() time.Time { return t0 }}
	s, ev, err := m.Enforce()
	if err != nil {
		t.Fatal(err)
	}
	if names(t, d) != "base-1,base-2" || has(ev, "rotated") || has(ev, "gave") {
		t.Fatalf("apagou arquivo de banco: %+v", ev)
	}
	if !s.Kinds[0].OverQuota || !s.Kinds[0].MeasureOnly {
		t.Fatalf("%+v", s.Kinds[0])
	}
}
