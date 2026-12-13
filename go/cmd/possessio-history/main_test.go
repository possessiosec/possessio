// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/history/vault"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func cmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := cli(context.Background(), args, &out, nil)
	return out.String(), err
}

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := history.AppendAt(path, 0o600)
	must(t, err)
	_, err = f.WriteString(line + "\n")
	must(t, err)
	must(t, f.Close())
}

func readTrail(t *testing.T, dir, id string) string {
	t.Helper()
	segs, _ := filepath.Glob(filepath.Join(dir, id+"-*.log"))
	var all string
	for _, s := range segs {
		b, _ := os.ReadFile(filepath.Clean(s))
		all += string(b)
	}
	return all
}

// De ponta a ponta: o processo segue as fontes, grava, congela no alerta e atende pedido manual; a CLI consulta,
// confere, exporta e reidentifica com auditoria (BK-DH04, BK-DH12..DH14, BK-DH17).
func TestRunQueryFreezeVerifyExport(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "sign.pem")
	ring := filepath.Join(dir, "keys.json")
	_, err := cmd(t, "signkey", "-out", key)
	must(t, err)
	_, err = cmd(t, "keygen", "-keyring", ring, "-id", "k1")
	must(t, err)
	in := map[string]string{}
	for _, n := range []string{"decision_log", "gate_feed", "waf", "access", "deceive"} {
		in[n] = filepath.Join(dir, n+".log")
		must(t, os.WriteFile(in[n], nil, 0o600))
	}
	cfgMap := map[string]any{"dir": filepath.Join(dir, "h"), "keyring": ring, "signing_key": key, "signing_key_id": "hist-1",
		"events": filepath.Join(dir, "events.jsonl"), "inputs": in, "poll_ms": 20,
		"vault": map[string]any{"dir": filepath.Join(dir, "vault"), "keyring": ring}}
	b, _ := json.Marshal(cfgMap)
	cfg := filepath.Join(dir, "history.json")
	must(t, os.WriteFile(cfg, b, 0o600))

	ctx, cancel := context.WithCancel(context.Background())
	var ticks atomic.Int64
	done := make(chan error, 1)
	go func() { done <- cli(ctx, []string{"run", "-config", cfg}, &bytes.Buffer{}, func() { ticks.Add(1) }) }()
	waitTicks := func(n int64) {
		t.Helper()
		target := ticks.Load() + n
		for i := 0; i < 500 && ticks.Load() < target; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if ticks.Load() < target {
			t.Fatal("o processo parou de rodar")
		}
	}
	waitTicks(2)
	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 16, "cfg")
	l.Record(gate.DecisionRecord{At: time.Now(), RID: "r-1", Method: "GET", Route: "conta", Mode: "enforce", Decision: "allow", Status: 200,
		DeviceID: "dev-1", FlowLevel: "high", FlowReason: "flow.missing_prerequisite"})
	l.Close()
	appendLine(t, in["decision_log"], strings.TrimSpace(buf.String()))
	appendLine(t, in["gate_feed"], `{"v":1,"rid":"r-1","path":"/conta/#","params":["valor"]}`)
	appendLine(t, in["access"], `{"request_id":"r-1","code":200,"flags":"","upstream":"10.0.0.1:80","source":"192.0.2.1","duration":3,"bytes_in":10,"bytes_out":2000}`)
	waitTicks(3)

	var c Config
	must(t, json.Unmarshal(b, &c))
	ringK, err := history.LoadKeyring(ring)
	must(t, err)
	subj := ringK.Pseudonym("device", "dev-1")
	out, err := cmd(t, "freeze", "-config", cfg, "-subject", subj, "-reason", "pedido do SOC", "-by", "ana")
	if err != nil || !strings.Contains(out, "freeze requested") {
		t.Fatalf("freeze: %v %s", err, out)
	}
	waitTicks(3)
	cancel()
	must(t, <-done)

	out, err = cmd(t, "query", "-config", cfg, "-subject", subj)
	if err != nil || strings.Count(out, `"type":"history.request"`) != 1 || strings.Contains(out, "dev-1") {
		t.Fatalf("query: %v\n%s", err, out)
	}
	if _, err := cmd(t, "query", "-config", cfg, "-kind", "device", "-value", "dev-1"); err == nil {
		t.Fatal("consulta por valor cru sem motivo aceita")
	}
	out, err = cmd(t, "query", "-config", cfg, "-kind", "device", "-value", "dev-1", "-reason", "chamado 7", "-by", "ana")
	if err != nil || strings.Count(out, `"type":"history.request"`) != 1 {
		t.Fatalf("query por valor: %v %s", err, out)
	}
	if _, err := cmd(t, "pseudonym", "-config", cfg, "-kind", "ip", "-value", "192.0.2.1", "-reason", "chamado 7", "-by", "ana"); err != nil {
		t.Fatal(err)
	}
	cliTrail := readTrail(t, filepath.Join(dir, "h", "cli"), "history-cli")
	if strings.Count(cliTrail, `"type":"history.reidentify"`) != 2 || strings.Contains(cliTrail, "dev-1") || strings.Contains(cliTrail, "192.0.2.1") {
		t.Fatalf("reidentificação fora da trilha ou com valor cru:\n%s", cliTrail)
	}
	if out, err := cmd(t, "verify", "-config", cfg); err != nil || !strings.Contains(out, `"BrokenAt":0`) {
		t.Fatalf("verify: %v %s", err, out)
	}
	holds, _ := filepath.Glob(filepath.Join(dir, "h", "holds", "ev-*.json"))
	if len(holds) != 2 {
		t.Fatalf("%d pacotes (alerta e manual)", len(holds))
	}
	for _, h := range holds {
		if out, err := cmd(t, "verify", "-package", h, "-pub", key+".pub", "-trail", filepath.Join(dir, "h", "trail")); err != nil || strings.TrimSpace(out) != "ok" {
			t.Fatalf("pacote: %v %s", err, out)
		}
		if out, err := cmd(t, "export", "-package", h, "-pub", key+".pub"); err != nil || !strings.Contains(out, subj) {
			t.Fatalf("export: %v %s", err, out)
		}
	}
	p, _ := history.ReadFileAt(holds[0])
	must(t, history.WriteFileAt(holds[0], bytes.Replace(p, []byte(`"status\":200`), []byte(`"status\":500`), 1), 0o600))
	if _, err := cmd(t, "verify", "-package", holds[0], "-pub", key+".pub"); err == nil {
		t.Fatal("pacote alterado conferiu")
	}
	ev, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "events.jsonl")))
	if strings.Count(string(ev), `"event":"history.freeze"`) != 2 {
		t.Fatalf("eventos:\n%s", ev)
	}
}

// Cofre pela CLI: concessão com prazo de outra pessoa, leitura e exportação só com ela, tudo na trilha de acesso
// (BK-EV04, BK-EV05, BK-EV06, BK-EV07, ST-411).
func TestVaultCLI(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "sign.pem")
	ring := filepath.Join(dir, "vault-keys.json")
	_, err := cmd(t, "signkey", "-out", key)
	must(t, err)
	_, err = cmd(t, "keygen", "-keyring", ring, "-id", "v1")
	must(t, err)
	cfgMap := map[string]any{"dir": filepath.Join(dir, "h"), "keyring": ring, "signing_key": key, "signing_key_id": "hist-1",
		"vault": map[string]any{"dir": filepath.Join(dir, "vault"), "keyring": ring, "retention_days": 90}}
	b, _ := json.Marshal(cfgMap)
	cfg := filepath.Join(dir, "history.json")
	must(t, os.WriteFile(cfg, b, 0o600))
	kr, err := history.LoadKeyring(ring)
	must(t, err)
	v, err := vault.New(vault.Config{Dir: filepath.Join(dir, "vault"), Keyring: kr})
	must(t, err)
	sid := "ZGVjZWl2ZS1zZXNzaW9uLTAx"
	must(t, v.Record(sid, vault.Record{At: time.Now(), Method: "POST", Target: "/orders", ReqHeaders: [][2]string{{"content-type", "application/json"}},
		ReqBody: []byte(`{"sku":"ABC-1234","quantity":1,"note":"x' OR 1=1 --"}`), Status: 201}))

	if _, err := cmd(t, "vault", "grant", "-config", cfg, "-to", "ana", "-by", "ana", "-session", sid, "-reason", "x"); err == nil {
		t.Fatal("concedeu a si mesmo")
	}
	out, err := cmd(t, "vault", "grant", "-config", cfg, "-to", "ana", "-by", "bruno", "-session", sid, "-hours", "2", "-reason", "incidente 9")
	must(t, err)
	gid := strings.Fields(out)[0]
	if _, err := cmd(t, "vault", "read", "-config", cfg, "-grant", gid, "-reader", "carla", "-session", sid); err == nil {
		t.Fatal("outra pessoa leu com a concessão de ana")
	}
	out, err = cmd(t, "vault", "read", "-config", cfg, "-grant", gid, "-reader", "ana", "-session", sid)
	if err != nil || !strings.Contains(out, `"method":"POST"`) {
		t.Fatalf("read: %v %s", err, out)
	}
	contracts := filepath.Join("..", "..", "..", "java", "guard", "src", "test", "resources", "orders.guard.json")
	out, err = cmd(t, "vault", "export", "-config", cfg, "-grant", gid, "-reader", "ana", "-session", sid, "-contracts", contracts)
	if err != nil || !strings.Contains(out, `"possessio-deceive-summary/1"`) || !strings.Contains(out, `block_route`) {
		t.Fatalf("export: %v %s", err, out)
	}
	if out, err := cmd(t, "vault", "verify", "-config", cfg, "-session", sid); err != nil || strings.TrimSpace(out) != "ok" {
		t.Fatalf("verify: %v %s", err, out)
	}
	old := time.Now().Add(-100 * 24 * time.Hour)
	must(t, os.Chtimes(vault.SessionPath(filepath.Join(dir, "vault"), sid), old, old))
	if out, err := cmd(t, "vault", "purge", "-config", cfg); err != nil || !strings.Contains(out, "removed 1") {
		t.Fatalf("purge: %v %s", err, out)
	}
	trail := readTrail(t, filepath.Join(dir, "vault", "access"), vault.AccessTrailID)
	for _, typ := range []string{"vault.grant", "vault.read", "vault.export", "vault.purge"} {
		if strings.Count(trail, `"type":"`+typ+`"`) != 1 {
			t.Fatalf("%s fora da trilha de acesso:\n%s", typ, trail)
		}
	}
	if strings.Contains(trail, "OR 1=1") {
		t.Fatal("conteúdo do cofre na trilha de acesso")
	}
}
