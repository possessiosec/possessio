// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func seed(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

type rig struct {
	t      *testing.T
	dir    string
	clk    *clock
	store  *history.Store
	in     *history.Ingestor
	ring   *history.Keyring
	key    *pqc.PrivateKey
	events string
}

func newRig(t *testing.T, mod func(*history.Config)) *rig {
	t.Helper()
	dir := t.TempDir()
	clk := &clock{t0}
	ring, err := history.NewKeyring(map[string][]byte{"k1": seed(0x41)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	ev, err := history.OpenEvents(filepath.Join(dir, "events.jsonl"), clk.now)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pqc.NewPrivateKey(append(seed(0x53), seed(0x54)...)) // S-0057: a história assina com a chave composta
	if err != nil {
		t.Fatal(err)
	}
	cfg := history.Config{Dir: filepath.Join(dir, "h"), Keyring: ring, SignKID: "hist-1", SignKey: key, Events: ev, Clock: clk.now}
	if mod != nil {
		mod(&cfg)
	}
	s, err := history.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(); _ = ev.Close() })
	return &rig{t: t, dir: dir, clk: clk, store: s, in: history.NewIngestor(s, "cfg-hash"), ring: ring, key: key,
		events: filepath.Join(dir, "events.jsonl")}
}

func (r *rig) pub() audit.Keys {
	return audit.Keys{"hist-1": r.key.Public()}
}

// decisions escreve decisões com o log de decisão real do gate e devolve as linhas.
func decisions(recs ...gate.DecisionRecord) []string {
	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 1024, "cfg-hash")
	for _, r := range recs {
		l.Record(r)
	}
	l.Close()
	return strings.Split(strings.TrimSpace(buf.String()), "\n")
}

func rec(rid, device string, at time.Time, flow string) gate.DecisionRecord {
	return gate.DecisionRecord{At: at, RID: rid, Method: "POST", Route: "conta-transferir", Mode: "enforce", Decision: "allow", Status: 200,
		DeviceID: device, JKT: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", X5t: "q8F0yL3pQyE4m7ZkM2w9R1v5c6xA0bZ8n4s2t1u7k3E",
		SubHash: "c3ViLWhhc2gtMTIzNDU2Nzg5MDE", FlowLevel: flow, FlowReason: map[string]string{"": "", "high": "flow.missing_prerequisite"}[flow]}
}

func (r *rig) trailText() string {
	r.t.Helper()
	var all strings.Builder
	var files []string
	_ = filepath.WalkDir(r.dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	})
	for _, p := range files {
		b, _ := history.ReadFileAt(p)
		all.Write(b)
	}
	// A assinatura composta (S-0057) é aleatória e tem ~4500 caracteres base64url: pode conter "r-1" por acaso.
	// Ela é tirada antes da busca por valores crus; o resto do arquivo continua inteiro.
	return sigField.ReplaceAllString(all.String(), `"sig":"…"`)
}

var sigField = regexp.MustCompile(`"sig":"[A-Za-z0-9_-]+"`)

func (r *rig) requests() []history.Entry {
	r.t.Helper()
	lines, rep, err := history.ReadTrail(filepath.Join(r.dir, "h", "trail"), r.pub())
	if err != nil || rep.BrokenAt != 0 {
		r.t.Fatalf("trilha: %v %+v", err, rep)
	}
	var out []history.Entry
	for _, l := range lines {
		if e, err := history.EntryFromLine(l); err == nil {
			out = append(out, e)
		}
	}
	return out
}

const peerHex = "ab2fc3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

// ST-400, ST-401, ST-408, BK-DH01, BK-DH02, BK-DH03, BK-DH06, BK-DH10: uma junção completa vira uma entrada só com
// metadados e pseudônimos; nenhum valor cru de nenhuma fonte chega a arquivo algum do histórico.
func TestJoinedEntryHasOnlyPseudonymizedMetadata(t *testing.T) {
	r := newRig(t, nil)
	r.in.WAF("2026/12/01 10:00:00 possessio-waf: mode=enforce rule_set=crs-4.25.0")
	for _, l := range decisions(rec("r-1", "dev-0001", t0, "high")) {
		r.in.Decision(l)
	}
	r.in.Feed(`{"v":1,"rid":"r-1","path":"/conta/12345678/extrato","params":["valor","senha=segredo123","destino"]}`)
	r.in.WAF(`2026/12/01 10:00:00 possessio-waf rule=942100 severity=critical disruptive=false tx="r-1" path="/conta/12345678?senha=segredo123"`)
	r.in.WAF(`2026/12/01 10:00:00 possessio-waf rule=949110 severity=critical disruptive=true tx="r-1" path="/conta/12345678?senha=segredo123"`)
	r.in.Divert(`{"v":1,"rid":"r-1","divert":true}`)
	r.in.Access(`{"request_id":"r-1","code":403,"flags":"","upstream":"-","source":"192.0.2.10","duration":12,"bytes_in":300,"bytes_out":5000,"peer_cert":"` + peerHex + `"}`)
	r.store.Flush()
	es := r.requests()
	if len(es) != 1 {
		t.Fatalf("%d entradas", len(es))
	}
	e := es[0]
	if e.Path != "/conta/#/extrato ?#,destino,valor" || e.Status != 403 || e.Decision != "allow" || e.FlowLevel != "high" ||
		e.WAFRules != "942100,949110" || e.WAFMode != "enforce" || !e.WAFBlock || !e.Divert || e.LatencyMS != 12 ||
		e.ReqSize != "<1K" || e.RespSize != "<10K" || e.DLSeq != 1 || e.DLHash == "" || e.SPrev != "" {
		t.Fatalf("entrada %+v", e)
	}
	if e.Dev != r.ring.Pseudonym("device", "dev-0001") || e.IP != r.ring.Pseudonym("ip", "192.0.2.10") ||
		e.Acct != r.ring.Pseudonym("account", "c3ViLWhhc2gtMTIzNDU2Nzg5MDE") || !history.IsPseudonym(e.Ses) {
		t.Fatalf("pseudônimos %+v", e)
	}
	all := r.trailText()
	for _, raw := range []string{"dev-0001", "192.0.2.10", "segredo123", "senha", "12345678", "0ZcOCORZNYy", "q8F0yL3p", "c3ViLWhhc2g", "r-1", peerHex} {
		if strings.Contains(all, raw) {
			t.Errorf("valor cru %q no histórico (ST-400, ST-401)", raw)
		}
	}
	// três gatilhos, três pacotes que conferem, dentro e contra a trilha
	holds, err := r.store.Holds().List()
	if err != nil || len(holds) != 3 {
		t.Fatalf("pacotes %v %v", holds, err)
	}
	for _, h := range holds {
		p, err := r.store.Holds().Get(h.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := history.VerifyPackage(p, r.pub()); got != "ok" {
			t.Fatalf("pacote %s: %s", h.Trigger, got)
		}
		if got := history.VerifyAgainstTrail(p, filepath.Join(r.dir, "h", "trail"), r.pub()); got != "ok" {
			t.Fatalf("pacote %s contra a trilha: %s", h.Trigger, got)
		}
	}
	ev, _ := os.ReadFile(r.events)
	if strings.Count(string(ev), `"event":"history.freeze"`) != 3 {
		t.Fatalf("eventos ao SIEM:\n%s", ev)
	}
}

// Pedido que o WAF interrompeu antes do gate: sem linha de decisão, o sujeito é o certificado do access log.
func TestWAFInterruptedBeforeGateUsesCertificate(t *testing.T) {
	r := newRig(t, nil)
	r.in.WAF("2026/12/01 10:00:00 possessio-waf: mode=enforce rule_set=crs-4.25.0")
	r.in.WAF(`2026/12/01 10:00:00 possessio-waf rule=949110 severity=critical disruptive=true tx="r-9" path="/x"`)
	r.in.Access(`{"request_id":"r-9","code":403,"flags":"","upstream":"-","source":"198.51.100.7","peer_cert":"` + peerHex + `"}`)
	r.store.Flush()
	if es := r.requests(); len(es) != 0 {
		t.Fatalf("gravou antes da janela: %+v", es)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	es := r.requests()
	if len(es) != 1 || es[0].Cert == "" || es[0].Subject() != es[0].Cert || es[0].Dev != "" || es[0].Status != 403 || !es[0].WAFBlock {
		t.Fatalf("entrada %+v", es)
	}
	if hs, _ := r.store.Holds().List(); len(hs) != 1 || hs[0].Trigger != "waf_block" {
		t.Fatalf("pacotes %+v", hs)
	}
}

// BK-DH11, BK-DH12: o congelamento começa na sessão atual (sem intervalo de 30 min); deduplica por 10 min.
func TestFreezeCoversCurrentSessionAndDeduplicates(t *testing.T) {
	r := newRig(t, nil)
	var recs []gate.DecisionRecord
	for i, m := range []int{0, 10, 50, 55, 58} { // 10 → 50 é um intervalo de 40 min: nova sessão
		recs = append(recs, rec("s-"+string(rune('a'+i)), "dev-7", t0.Add(time.Duration(m)*time.Minute), ""))
	}
	recs[3].FlowLevel, recs[3].FlowReason = "high", "flow.missing_prerequisite"
	recs[4].FlowLevel, recs[4].FlowReason = "high", "flow.missing_prerequisite"
	lines := decisions(recs...)
	for i, l := range lines {
		r.clk.t = recs[i].At
		r.in.Decision(l)
		r.clk.t = r.clk.t.Add(11 * time.Second)
		r.store.Flush()
	}
	hs, _ := r.store.Holds().List()
	if len(hs) != 1 {
		t.Fatalf("%d pacotes (deduplicação de 10 min)", len(hs))
	}
	p, _ := r.store.Holds().Get(hs[0].ID)
	if len(p.Lines) != 2 || p.Subject != r.ring.Pseudonym("device", "dev-7") || p.Trigger.Kind != "flow_high" || p.Trigger.By != "system" {
		t.Fatalf("pacote: %d linhas, %+v", len(p.Lines), p.Trigger)
	}
	es := r.requests()
	if es[0].Ses != es[1].Ses || es[1].Ses == es[2].Ses || es[2].Ses != es[3].Ses {
		t.Fatal("sessões por intervalo de inatividade erradas")
	}
	for i := 1; i < len(es); i++ {
		if es[i].SPrev != es[i-1].Hash {
			t.Fatalf("sprev da entrada %d não é o hash da anterior do mesmo sujeito", i)
		}
	}
	// manual (BK-DH17): pedido em requests/, operador no pacote; pedido ruim é removido e contado
	if err := history.WriteRequest(filepath.Join(r.dir, "h", "requests"), p.Subject, "investigação do alerta 42", "ana"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, "h", "requests", "bad.json"), []byte(`{"subject":"dev-7","reason":"x","by":"ana"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.store.ProcessRequests()
	hs, _ = r.store.Holds().List()
	if len(hs) != 2 || r.store.Counts().BadRequests != 1 {
		t.Fatalf("manual: %+v, %+v", hs, r.store.Counts())
	}
	var manual history.HoldInfo
	for _, h := range hs {
		if h.Trigger == "manual" {
			manual = h
		}
	}
	if manual.By != "ana" || manual.Lines != 3 {
		t.Fatalf("pacote manual %+v", manual)
	}
	if left, _ := os.ReadDir(filepath.Join(r.dir, "h", "requests")); len(left) != 0 {
		t.Fatal("pedidos não removidos")
	}
}

// ST-405: teto de congelamentos por hora e alarme.
func TestFreezeCeiling(t *testing.T) {
	r := newRig(t, func(c *history.Config) { c.MaxFreezesPerHour = 2 })
	var recs []gate.DecisionRecord
	for i := 0; i < 4; i++ {
		recs = append(recs, rec("c-"+string(rune('a'+i)), "dev-c"+string(rune('a'+i)), t0, "high"))
	}
	for _, l := range decisions(recs...) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	if hs, _ := r.store.Holds().List(); len(hs) != 2 {
		t.Fatalf("%d pacotes com teto 2", len(hs))
	}
	ev, _ := os.ReadFile(r.events)
	if !strings.Contains(string(ev), `"event":"history.freeze_capped"`) {
		t.Fatal("teto sem alarme")
	}
}

// ST-402, BK-DH08, BK-DH15: nenhuma linha chega a 24 h no disco nem na memória; o pacote congelado fica.
func TestNothingReaches24HoursButHoldsStay(t *testing.T) {
	r := newRig(t, nil)
	for _, l := range decisions(rec("h-1", "dev-h", t0, "high")) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	if hs, _ := r.store.Holds().List(); len(hs) != 1 {
		t.Fatal("sem pacote")
	}
	recs := []gate.DecisionRecord{}
	for i := 0; i < 26*6; i++ {
		recs = append(recs, rec("f-"+strconv.Itoa(i), "dev-f", t0.Add(time.Duration(i+1)*10*time.Minute), ""))
	}
	for i, l := range decisions(recs...) {
		for m := 0; m < 10; m++ {
			r.clk.t = r.clk.t.Add(time.Minute)
			if err := r.store.Purge(); err != nil {
				t.Fatal(err)
			}
		}
		r.clk.t = recs[i].At
		r.in.Decision(l)
		r.clk.t = r.clk.t.Add(11 * time.Second)
		r.store.Flush()
		for _, e := range r.requests() {
			if r.clk.t.Sub(e.At) >= 24*time.Hour {
				t.Fatalf("linha de %s no disco às %s", e.At, r.clk.t)
			}
		}
	}
	if got := r.store.Timeline(r.ring.Pseudonym("device", "dev-h"), time.Time{}, 100); len(got) != 0 {
		t.Fatal("memória guardou além de 24 h")
	}
	if hs, _ := r.store.Holds().List(); len(hs) != 1 {
		t.Fatal("o expurgo de 24 horas removeu um pacote congelado (BK-DH15)")
	}
	if rep := r.store.Verify(); rep.BrokenAt != 0 || !rep.StartsAfterRetention {
		t.Fatalf("trilha depois do expurgo: %+v", rep)
	}
	r.clk.t = r.clk.t.Add(91 * 24 * time.Hour)
	if err := r.store.Purge(); err != nil {
		t.Fatal(err)
	}
	if hs, _ := r.store.Holds().List(); len(hs) != 0 {
		t.Fatal("pacote vencido ficou")
	}
}

// BK-DH08: expurgo que falha para a entrada e alerta; volta quando o expurgo volta.
func TestFailedPurgeStopsIntake(t *testing.T) {
	r := newRig(t, nil)
	for _, l := range decisions(rec("p-1", "dev-p", t0, "")) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(31 * time.Minute)
	r.store.Flush()
	trail := filepath.Join(r.dir, "h", "trail")
	segs, _ := filepath.Glob(filepath.Join(trail, "history-*.log"))
	next := filepath.Join(trail, fmt.Sprintf("history-%06d.log", len(segs)+1))
	if err := os.Mkdir(next, 0o700); err != nil { // um diretório ocupa o nome do próximo segmento: o disco "falha"
		t.Fatal(err)
	}
	r.clk.t = r.clk.t.Add(31 * time.Minute) // o segmento atual precisa fechar: o expurgo tenta abrir o próximo
	if err := r.store.Purge(); err == nil {
		t.Fatal("expurgo sem conseguir escrever não falhou")
	}
	for _, l := range decisions(rec("p-2", "dev-p", r.clk.t, "")) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	if r.store.Counts().StoppedDropped != 1 {
		t.Fatalf("entrada aceita com o expurgo parado: %+v", r.store.Counts())
	}
	ev, _ := os.ReadFile(r.events)
	if !strings.Contains(string(ev), `"event":"history.purge_failed"`) {
		t.Fatal("sem alarme")
	}
	if err := os.Remove(next); err != nil {
		t.Fatal(err)
	}
	if err := r.store.Purge(); err != nil {
		t.Fatal(err)
	}
	for _, l := range decisions(rec("p-3", "dev-p", r.clk.t, "")) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	if n := len(r.requests()); n != 2 {
		t.Fatalf("%d entradas depois de voltar", n)
	}
}

// ST-403, BK-DH06: quebra na cadeia do log de decisão vai ao SIEM; adulterar a trilha é detectado.
func TestChainBreaksAreReported(t *testing.T) {
	r := newRig(t, nil)
	lines := decisions(rec("b-1", "dev-b", t0, ""), rec("b-2", "dev-b", t0, ""), rec("b-3", "dev-b", t0, ""))
	lines[1] = strings.Replace(lines[1], `"status":200`, `"status":201`, 1)
	for _, l := range lines {
		r.in.Decision(l)
	}
	ev, _ := os.ReadFile(r.events)
	if !strings.Contains(string(ev), `"event":"history.source_chain_broken"`) || r.store.Counts().ChainBreaks != 1 {
		t.Fatalf("quebra não relatada: %+v\n%s", r.store.Counts(), ev)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	if err := r.store.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(r.dir, "h", "trail", "history-*.log"))
	b, _ := history.ReadFileAt(segs[0])
	if err := history.WriteFileAt(segs[0], bytes.Replace(b, []byte(`"status":200`), []byte(`"status":500`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, rep, _ := history.ReadTrail(filepath.Join(r.dir, "h", "trail"), r.pub()); rep.BrokenAt == 0 {
		t.Fatal("trilha adulterada conferiu")
	}
}

// ST-409, BK-DH09: tetos de junções abertas e de memória.
func TestCeilings(t *testing.T) {
	r := newRig(t, func(c *history.Config) { c.MaxPending = 2; c.MaxMemory = 2 })
	for _, l := range decisions(rec("m-1", "d1", t0, ""), rec("m-2", "d2", t0, ""), rec("m-3", "d3", t0, "")) {
		r.in.Decision(l)
	}
	if c := r.store.Counts(); c.PendingDropped != 1 {
		t.Fatalf("junções: %+v", c)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	for _, l := range decisions(rec("m-4", "d4", r.clk.t, "")) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	if c := r.store.Counts(); c.MemoryDropped != 2 {
		t.Fatalf("memória: %+v", c)
	}
	if got := r.store.Timeline(r.ring.Pseudonym("device", "d1"), time.Time{}, 10); len(got) != 0 {
		t.Fatal("o mais antigo ficou na memória")
	}
	r.clk.t = r.clk.t.Add(time.Minute)
	_ = r.store.Purge()
	ev, _ := os.ReadFile(r.events)
	if !strings.Contains(string(ev), `"what":"memory"`) || !strings.Contains(string(ev), `"what":"pending"`) {
		t.Fatalf("contagens não foram ao SIEM:\n%s", ev)
	}
}

// BK-DH05: reabrir continua a cadeia e a memória; o sprev segue.
func TestReopenContinues(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t0}
	ring, _ := history.NewKeyring(map[string][]byte{"k1": seed(1)}, "k1")
	key, _ := pqc.NewPrivateKey(append(seed(2), seed(3)...))
	cfg := history.Config{Dir: dir, Keyring: ring, SignKID: "hist-1", SignKey: key, Clock: clk.now}
	s, err := history.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	in := history.NewIngestor(s, "")
	lines := decisions(rec("o-1", "dev-o", t0, ""), rec("o-2", "dev-o", t0.Add(time.Minute), ""))
	in.Decision(lines[0])
	clk.t = clk.t.Add(11 * time.Second)
	s.Flush()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = history.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	subj := ring.Pseudonym("device", "dev-o")
	if got := s.Timeline(subj, time.Time{}, 10); len(got) != 1 {
		t.Fatalf("memória não reconstruída: %d", len(got))
	}
	in = history.NewIngestor(s, "")
	in.Decision(lines[1])
	clk.t = clk.t.Add(time.Minute)
	s.Flush()
	got := s.Timeline(subj, time.Time{}, 10)
	e0, _ := history.EntryFromLine(got[0])
	e1, _ := history.EntryFromLine(got[1])
	if len(got) != 2 || e1.SPrev != e0.Hash || e1.Ses != e0.Ses {
		t.Fatalf("depois de reabrir: %+v %+v", e0, e1)
	}
	p, err := s.Freeze(subj, "manual", "teste", "ana")
	if err != nil || history.VerifyPackage(p, audit.Keys{"hist-1": key.Public()}) != "ok" {
		t.Fatalf("pacote depois de reabrir: %v", err)
	}
}

// BK-DH03, ST-416: arquivo de chaves legível por outros é recusado; a rotação mantém a chave antiga para a consulta.
func TestKeyringFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.json")
	if err := history.AddKey(path, "2026-11"); err != nil {
		t.Fatal(err)
	}
	k1, err := history.LoadKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	old := k1.Pseudonym("device", "dev-1")
	if err := history.AddKey(path, "2026-12"); err != nil {
		t.Fatal(err)
	}
	k2, err := history.LoadKeyring(path)
	if err != nil || k2.Active() != "2026-12" {
		t.Fatalf("rotação: %v", err)
	}
	cand := k2.Candidates("device", "dev-1")
	if len(cand) != 2 || cand[1] != old || cand[0] == old {
		t.Fatalf("candidatos %v, antigo %s", cand, old)
	}
	for _, m := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o606} {
		if history.CheckPrivateMode(m) == nil {
			t.Fatalf("modo %o legível por grupo ou outros aceito", m)
		}
	}
	for _, m := range []os.FileMode{0o600, 0o400} {
		if history.CheckPrivateMode(m) != nil {
			t.Fatalf("modo %o recusado", m)
		}
	}
	if history.CheckPrivateMode(os.ModeSymlink|0o600) == nil {
		t.Fatal("link simbólico aceito como arquivo de chave")
	}
	if _, err := history.ParseKeyring([]byte(`{"active":"a","keys":[{"id":"a","key":"c2hvcnQ"}]}`)); err == nil {
		t.Fatal("chave curta aceita")
	}
}

// O pacote de evidência sai como JSON estrito e volta igual.
func TestPackageRoundTrip(t *testing.T) {
	r := newRig(t, nil)
	for _, l := range decisions(rec("x-1", "dev-x", t0, "high")) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	hs, _ := r.store.Holds().List()
	p, _ := r.store.Holds().Get(hs[0].ID)
	b, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jsonstrict.ParseObject(strings.TrimSpace(string(b))); err != nil {
		t.Fatal(err)
	}
	q, err := history.ParsePackage(b)
	if err != nil || history.VerifyPackage(q, r.pub()) != "ok" {
		t.Fatalf("ida e volta: %v", err)
	}
	if sha256.Sum256(p.Message()) != sha256.Sum256(q.Message()) {
		t.Fatal("mensagem mudou")
	}
}

// BK-DH12: o bloqueio de saída do sensor (egress_blocked do coletor, S-0037) congela as sessões dos sujeitos cujos
// pedidos chegaram ao backend na janela antes do bloqueio; recusados e pedidos antigos ficam de fora.
func TestSensorEgressBlockFreezesRecentForwardedSessions(t *testing.T) {
	r := newRig(t, nil)
	recs := []gate.DecisionRecord{rec("e-1", "dev-a", t0, ""), rec("e-2", "dev-b", t0, ""), rec("e-3", "dev-c", t0.Add(-10*time.Minute), "")}
	recs[1].Decision, recs[1].Status, recs[1].Reason = "deny", 401, "binding.MISMATCH"
	for _, l := range decisions(recs...) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	r.in.Collector(`{"at":"2026-12-01T10:00:30Z","result":"accepted","sensor":"web-01","seq":9,"kind":"event","event":"egress_blocked","alarm":"egress_blocked","blocked":[{"kind":"block","dst":"203.0.113.66","port":4444,"last":"2026-12-01T10:00:29Z"}]}`)
	r.in.Collector(`{"at":"2026-12-01T10:00:30Z","result":"accepted","sensor":"web-01","seq":10,"kind":"event","event":"bypass_detected"}`)
	hs, _ := r.store.Holds().List()
	if len(hs) != 1 || hs[0].Trigger != "egress_block" || hs[0].Subject != r.ring.Pseudonym("device", "dev-a") {
		t.Fatalf("pacotes %+v", hs)
	}
	if !strings.Contains(r.trailText(), `"type":"history.trigger"`) {
		t.Fatal("gatilho fora da trilha")
	}
}

// BK-DH09: o teto de memória vale também ao subir, e a contagem diz quanto ficou de fora; a trilha no disco segue inteira.
func TestReopenKeepsMemoryCeiling(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t0}
	ring, _ := history.NewKeyring(map[string][]byte{"k1": seed(1)}, "k1")
	key, _ := pqc.NewPrivateKey(append(seed(2), seed(3)...))
	cfg := history.Config{Dir: dir, Keyring: ring, SignKID: "hist-1", SignKey: key, Clock: clk.now, MaxMemory: 2}
	s, err := history.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	in := history.NewIngestor(s, "")
	for _, l := range decisions(rec("c-1", "d1", t0, ""), rec("c-2", "d2", t0, ""), rec("c-3", "d3", t0, ""), rec("c-4", "d4", t0, ""), rec("c-5", "d5", t0, "")) {
		in.Decision(l)
	}
	clk.t = clk.t.Add(11 * time.Second)
	s.Flush()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = history.Open(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if c := s.Counts(); c.MemoryDropped != 3 {
		t.Fatalf("contagem ao subir: %+v", c)
	}
	if len(s.Timeline(ring.Pseudonym("device", "d1"), time.Time{}, 10)) != 0 || len(s.Timeline(ring.Pseudonym("device", "d5"), time.Time{}, 10)) != 1 {
		t.Fatal("ficou o mais antigo em vez do mais novo")
	}
	if rep := s.Verify(); rep.BrokenAt != 0 {
		t.Fatalf("trilha: %+v", rep)
	}
}

// O resumo dos pacotes fica em memória, e um arquivo trocado é relido: o expurgo a cada minuto não relê max_hold_bytes.
func TestHoldsSummaryFollowsTheFile(t *testing.T) {
	r := newRig(t, nil)
	for i, d := range []string{"a", "b", "c"} {
		r.in.Decision(decisions(rec("s-"+d, "dev-"+d, r.clk.t, ""))[0])
		r.clk.t = r.clk.t.Add(11 * time.Second)
		r.store.Flush()
		if _, err := r.store.Freeze(r.ring.Pseudonym("device", "dev-"+d), "manual", "x", "ana"); err != nil {
			t.Fatal(i, err)
		}
	}
	all, err := r.store.Holds().List()
	if err != nil || len(all) != 3 {
		t.Fatalf("%v %v", all, err)
	}
	if last, _ := r.store.Holds().Latest(1); len(last) != 1 || last[0].ID != all[2].ID || last[0].Subject != r.ring.Pseudonym("device", "dev-c") {
		t.Fatalf("mais novo: %+v", last)
	}
	p := filepath.Join(r.dir, "h", "holds", all[0].ID+".json")
	if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if hs, _ := r.store.Holds().List(); len(hs) != 2 {
		t.Fatalf("arquivo trocado não foi relido: %d", len(hs))
	}
}
