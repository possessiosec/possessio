// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/internal/pqc"
)

// writeHistory grava uma linha do tempo real com o go/history: um aparelho com sinal alto (congelado) e outro sem alerta.
func writeHistory(t *testing.T, dir string) (string, pqc.Key) {
	t.Helper()
	ring, err := history.NewKeyring(map[string][]byte{"k1": bytes.Repeat([]byte{9}, 32)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := pqc.NewPrivateKey(bytes.Repeat([]byte{3}, pqc.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s, err := history.Open(history.Config{Dir: dir, Keyring: ring, SignKID: "hist-1", SignKey: key, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 16, "cfg")
	l.Record(gate.DecisionRecord{At: now, RID: "r-1", Method: "POST", Route: "pix", Mode: "enforce", Decision: "allow", Status: 200, DeviceID: "dev-1",
		FlowLevel: "high", FlowReason: "flow.missing_prerequisite"})
	l.Record(gate.DecisionRecord{At: now, RID: "r-2", Method: "GET", Route: "conta", Mode: "enforce", Decision: "allow", Status: 200, DeviceID: "dev-2"})
	l.Close()
	in := history.NewIngestor(s, "cfg")
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		in.Decision(line)
	}
	in.WAF(`2026/12/01 10:00:00 possessio-waf rule=942100 severity=critical disruptive=false tx="r-1" path="/pix"`)
	now = now.Add(11 * time.Second)
	s.Flush()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return ring.Pseudonym("device", "dev-1"), key.Public()
}

// BK-DH20, ST-407, ST-417: a tela lê a história só para leitura e com a cadeia conferida; mostra pseudônimos;
// congelar é pedido de admin, gravado em requests/ e na trilha da console; aprovador não congela.
func TestHistoryScreen(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	if res := r.do("GET", "/api/history", nil, c, nil); res.code != 200 || !strings.Contains(string(res.body), `"configured":false`) {
		t.Fatalf("sem configuração: %d %s", res.code, res.body)
	}
	dir := t.TempDir()
	subj, pub := writeHistory(t, dir)
	r.srv.cfg.HistoryDir, r.srv.cfg.HistoryPub = dir, pub
	res := r.do("GET", "/api/history", nil, c, nil)
	var list struct {
		Configured bool                  `json:"configured"`
		Subjects   []history.SubjectInfo `json:"subjects"`
		Holds      []history.HoldInfo    `json:"holds"`
	}
	if err := json.Unmarshal(res.body, &list); err != nil || !list.Configured || len(list.Subjects) != 1 || list.Subjects[0].Subject != subj || len(list.Holds) != 1 {
		t.Fatalf("lista %v %s", err, res.body)
	}
	if strings.Contains(string(res.body), "dev-1") || strings.Contains(string(res.body), "dev-2") {
		t.Fatal("valor cru na tela")
	}
	// Sem alerta nenhum (WAF em observação) ainda se abre a linha do tempo: os vistos por último vêm junto.
	var rec struct {
		Recent []history.SubjectInfo `json:"recent"`
	}
	if err := json.Unmarshal(res.body, &rec); err != nil || len(rec.Recent) != 2 {
		t.Fatalf("vistos por último: %v %s", err, res.body)
	}
	res = r.do("GET", "/api/history?subject="+subj, nil, c, nil)
	var tl struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(res.body, &tl); err != nil || len(tl.Entries) != 1 || tl.Entries[0]["flow_level"] != "high" || tl.Entries[0]["waf_rules"] != "942100" {
		t.Fatalf("linha do tempo %v %s", err, res.body)
	}
	if code := r.do("GET", "/api/history?subject=dev-1", nil, c, nil).code; code != http.StatusBadRequest {
		t.Fatalf("valor cru aceito na consulta: %d", code)
	}
	if res := r.do("GET", "/api/history/verify", nil, c, nil); res.code != 200 || !strings.Contains(string(res.body), `"broken_at":0`) {
		t.Fatalf("verify %s", res.body)
	}
	if code := r.do("POST", "/api/history/freeze", map[string]string{"subject": subj, "reason": ""}, c, nil).code; code != http.StatusBadRequest {
		t.Fatalf("sem motivo: %d", code)
	}
	if res := r.do("POST", "/api/history/freeze", map[string]string{"subject": subj, "reason": "alerta 42"}, c, nil); res.code != 200 {
		t.Fatalf("freeze %d %s", res.code, res.body)
	}
	inv := r.do("POST", "/api/enroll/invite", map[string]string{"role": "approver"}, c, nil)
	link := field(t, inv.body, "link")
	ab := softauthn.New("localhost", origin)
	beg := r.do("POST", "/api/enroll/begin", map[string]string{"token": link[strings.Index(link, "=")+1:], "name": "ana"}, nil, nil)
	cred := ab.Create(field(t, beg.body, "publicKey", "challenge"))
	cred["ceremony"] = field(t, beg.body, "ceremony")
	ca := r.do("POST", "/api/enroll/finish", cred, nil, nil).cookie
	if code := r.do("POST", "/api/history/freeze", map[string]string{"subject": subj, "reason": "x"}, ca, nil).code; code != http.StatusForbidden {
		t.Fatalf("aprovador congelou: %d", code)
	}
	reqs, _ := filepath.Glob(filepath.Join(dir, "requests", "req-*.json"))
	if len(reqs) != 1 {
		t.Fatalf("pedidos %v", reqs)
	}
	b, _ := os.ReadFile(reqs[0])
	if !strings.Contains(string(b), `"by":"operador"`) {
		t.Fatalf("pedido sem o operador: %s", b)
	}
	if !strings.Contains(string(r.do("GET", "/api/audit", nil, c, nil).body), "history_freeze") {
		t.Fatal("congelamento fora da trilha da console")
	}
	// adulterar a trilha aparece na verificação
	segs, _ := filepath.Glob(filepath.Join(dir, "trail", "history-*.log"))
	tb, _ := history.ReadFileAt(segs[0])
	if err := history.WriteFileAt(segs[0], bytes.Replace(tb, []byte(`"status":200`), []byte(`"status":201`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := r.do("GET", "/api/history/verify", nil, c, nil); strings.Contains(string(res.body), `"broken_at":0`) {
		t.Fatalf("adulteração não apareceu: %s", res.body)
	}
	if res := r.do("GET", "/api/history", nil, c, nil); !strings.Contains(string(res.body), `"error":"trail_broken"`) {
		t.Fatalf("lista com trilha quebrada: %s", res.body)
	}
}

// F2 (revisão de feat/historico-padrao): o teto de disco (max_disk_bytes) tira segmentos antes da hora, e por padrão
// isso só ia ao SIEM, que não tem destino. A verificação e a lista dizem quantos saíram pelo teto e quando; a
// retenção de 24 horas não conta.
func TestHistoryShowsCapacityDrops(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	ring, err := history.NewKeyring(map[string][]byte{"k1": bytes.Repeat([]byte{9}, 32)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := pqc.NewPrivateKey(bytes.Repeat([]byte{3}, pqc.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	now := time.Now().UTC().Add(-30 * time.Hour)
	clock := func() time.Time { return now }
	open := func(maxDisk int64) *history.Store {
		s, err := history.Open(history.Config{Dir: dir, Keyring: ring, SignKID: "hist-1", SignKey: key, Clock: clock, MaxDisk: maxDisk})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	write := func(s *history.Store, n int) {
		in := history.NewIngestor(s, "cfg")
		for i := 0; i < n; i++ {
			var buf bytes.Buffer
			l := gate.NewJSONDecisionLog(&buf, 16, "cfg")
			l.Record(gate.DecisionRecord{At: now, RID: "c-" + time.Duration(i).String(), Method: "GET", Route: "conta", Mode: "enforce", Decision: "allow", Status: 200, DeviceID: "dev-c"})
			l.Close()
			in.Decision(strings.TrimSpace(buf.String()))
			now = now.Add(11 * time.Second)
			s.Flush()
			now = now.Add(31 * time.Minute)
			if err := s.Purge(); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Só a retenção comum de 24 horas (teto alto): há linha audit.retention, mas nada de teto na tela.
	s := open(0)
	write(s, 3)
	now = now.Add(25 * time.Hour)
	if err := s.Purge(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.HistoryDir, r.srv.cfg.HistoryPub = dir, key.Public()
	histCache = historyCache{}
	res := r.do("GET", "/api/history/verify", nil, c, nil)
	if !strings.Contains(string(res.body), `"broken_at":0`) || !strings.Contains(string(res.body), `"starts_after_retention":true`) || !strings.Contains(string(res.body), `"capacity_drops":0`) {
		t.Fatalf("sem teto: %s", res.body)
	}
	// Teto de 1 byte: cada expurgo tira o segmento fechado mais antigo pelo teto.
	s = open(1)
	write(s, 3)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	histCache = historyCache{}
	var v struct {
		BrokenAt int    `json:"broken_at"`
		Drops    int    `json:"capacity_drops"`
		Segments int    `json:"capacity_segments"`
		Last     string `json:"capacity_last"`
	}
	res = r.do("GET", "/api/history/verify", nil, c, nil)
	if err := json.Unmarshal(res.body, &v); err != nil || v.BrokenAt != 0 || v.Drops < 1 || v.Segments < v.Drops || v.Last == "" {
		t.Fatalf("teto não aparece na verificação: %v %s", err, res.body)
	}
	if at, err := time.Parse(time.RFC3339Nano, v.Last); err != nil || at.After(now) {
		t.Fatalf("hora do último descarte: %q", v.Last)
	}
	if res := r.do("GET", "/api/history", nil, c, nil); !strings.Contains(string(res.body), `"capacity_drops":`+strconv.Itoa(v.Drops)) {
		t.Fatalf("teto não aparece na lista: %s", res.body)
	}
	// e a tela mostra o aviso na lista e depois de "Verificar cadeia", nas duas línguas
	js, _ := static.ReadFile("static/app.js")
	i18n, _ := static.ReadFile("static/i18n.js")
	if !strings.Contains(string(js), "if (d.capacity_drops) body.appendChild(") || !strings.Contains(string(js), "(b.capacity_drops ? ") ||
		strings.Count(string(i18n), "'hi.capacity':") != 2 {
		t.Fatal("tela sem o aviso do teto")
	}
}

// ST-1201, BK-DH24: a console guarda na pasta de estado dela, que o contêiner da história não monta, o último
// checkpoint que leu. O fim da trilha cortado e a âncora apagada junto, com a história parada, ainda aparecem como
// trilha quebrada.
func TestHistoryWitnessInConsoleState(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	dir := t.TempDir()
	_, pub := writeHistory(t, dir)
	r.srv.cfg.HistoryDir, r.srv.cfg.HistoryPub = dir, pub
	if res := r.do("GET", "/api/history/verify", nil, c, nil); !strings.Contains(string(res.body), `"broken_at":0`) {
		t.Fatalf("intacta: %s", res.body)
	}
	w := filepath.Join(r.srv.cfg.StateDir, "history-witness.json")
	if b, err := history.ReadFileAt(w); err != nil || !strings.Contains(string(b), `"sig":`) {
		t.Fatalf("testemunha fora da pasta da console: %v %s", err, b)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "trail", "history-*.log"))
	last := segs[len(segs)-1]
	b, err := history.ReadFileAt(last)
	if err != nil {
		t.Fatal(err)
	}
	ls := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(ls) < 4 {
		t.Fatalf("segmento curto: %d linhas", len(ls))
	}
	if err := history.WriteFileAt(last, []byte(strings.Join(ls[:len(ls)-2], "")), 0o600); err != nil { // o checkpoint final e a linha dele
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "anchor.json")); err != nil {
		t.Fatal(err)
	}
	res := r.do("GET", "/api/history/verify", nil, c, nil)
	if !strings.Contains(string(res.body), strconv.Quote(history.ErrTail)) {
		t.Fatalf("trilha e âncora apagadas não acusadas: %s", res.body)
	}
	if res := r.do("GET", "/api/history", nil, c, nil); !strings.Contains(string(res.body), `"error":"trail_broken"`) {
		t.Fatalf("lista: %s", res.body)
	}
}
