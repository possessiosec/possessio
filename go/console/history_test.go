// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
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
