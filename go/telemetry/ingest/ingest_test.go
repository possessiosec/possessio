// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/telemetry"
)

func must(t *testing.T) func([]telemetry.Raw, error) []telemetry.Raw {
	return func(rs []telemetry.Raw, err error) []telemetry.Raw {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
}

// --- Tetragon (TT-18) ---

// cabeçalho à parte: a linha de comando com curl e Authorization literal é lida como segredo pelo gitleaks
const tetraBearer = "Authorization: Bearer eyJabc.def"

const tetraExec = `{"process_exec":{"process":{"exec_id":"a","pid":42,"uid":0,"cwd":"/tmp/secret-dir","binary":"/bin/sh","arguments":"-c curl -H '` + tetraBearer + `' http://x","pod":{"namespace":"possessio","name":"gate-7d9","container":{"id":"containerd://1","name":"gate","image":{"id":"i","name":"img"}},"pod_labels":{"possessio.component":"gate","app":"x"}}},"parent":{"binary":"/usr/bin/gate"}},"node_name":"node-1","time":"2027-01-15T08:00:00.000000000Z"}`

const tetraKprobe = `{"process_kprobe":{"process":{"binary":"/usr/bin/gate","arguments":"--token=s3cr3t","pod":{"namespace":"possessio","name":"gate-7d9","container":{"name":"gate"},"pod_labels":{"possessio.component":"gate"}}},"function_name":"tcp_connect","args":[{"sock_arg":{"family":"AF_INET","saddr":"10.0.0.2","daddr":"203.0.113.50","sport":40000,"dport":4444}}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-egress"},"node_name":"node-1","time":"2027-01-15T08:00:01Z"}`

func TestTetragonMapsLabelledPodsAndPossessioPolicies(t *testing.T) {
	tg := &Tetragon{}
	rs := must(t)(tg.Parse(tetraExec))
	if len(rs) != 1 || rs[0].Type != "tetragon.process_exec" || rs[0].Component != "gate" || rs[0].Reason != "tetragon.PROCESS_EXEC" ||
		rs[0].Attrs["binary"] != "/bin/sh" || rs[0].Attrs["pod"] != "gate-7d9" || rs[0].Attrs["node"] != "node-1" {
		t.Fatalf("exec: %+v", rs)
	}
	rs = must(t)(tg.Parse(tetraKprobe))
	if len(rs) != 1 || rs[0].Type != "tetragon.process_kprobe" || rs[0].Reason != "tetragon.egress" || rs[0].Attrs["policy"] != "possessio-egress" ||
		rs[0].Attrs["dst_ip"] != "203.0.113.50" || rs[0].Attrs["dst_port"] != int64(4444) || rs[0].Attrs["function"] != "tcp_connect" {
		t.Fatalf("kprobe: %+v", rs)
	}
	for _, r := range [][]telemetry.Raw{must(t)(tg.Parse(tetraExec)), must(t)(tg.Parse(tetraKprobe))} {
		for _, v := range r[0].Attrs {
			if s, ok := v.(string); ok && (strings.Contains(s, "curl") || strings.Contains(s, "s3cr3t") || strings.Contains(s, "secret-dir")) {
				t.Fatalf("argumento ou cwd saiu: %v", r[0].Attrs)
			}
		}
	}
	unlabelled := strings.Replace(tetraExec, `"possessio.component":"gate",`, "", 1)
	otherPolicy := strings.Replace(tetraKprobe, `"possessio-egress"`, `"cilium-default"`, 1)
	for _, l := range []string{unlabelled, otherPolicy, `{"process_exit":{}}`} {
		if rs := must(t)(tg.Parse(l)); len(rs) != 0 {
			t.Fatalf("deveria ignorar: %+v", rs)
		}
	}
	if tg.Ignored != 3 {
		t.Fatalf("ignorados: %d", tg.Ignored)
	}
}

// --- Coraza (TT-17) ---

const corazaTx = `{"transaction":{"timestamp":"2027/01/15 08:00:00","unix_timestamp":1800000000,"id":"tx-1","client_ip":"198.51.100.7","client_port":5555,"host_ip":"10.0.0.1","host_port":8080,"server_id":"","request":{"method":"POST","protocol":"HTTP/1.1","uri":"/login?user=admin&password=hunter2","headers":{"cookie":["session=abc"]},"body":"password=hunter2"},"response":{"status":403,"headers":{}},"producer":{"connector":"coraza-proxy-wasm","version":"0.5","server":"envoy","rule_engine":"On","rulesets":["OWASP_CRS/4.0"]},"highest_severity":"2","is_interrupted":true},"messages":[{"actionset":"","message":"SQL Injection Attack Detected via libinjection Matched Data: hunter2","data":{"file":"REQUEST-942.conf","line":1,"id":942100,"rev":"","msg":"SQL Injection Attack Detected via libinjection","data":"Matched Data: hunter2 found within ARGS:password","severity":2,"ver":"OWASP_CRS/4.0","tags":["attack-sqli","paranoia-level/1","OWASP_CRS"]}},{"message":"Inbound Anomaly Score Exceeded","data":{"id":949110,"severity":"CRITICAL","tags":["anomaly-evaluation"]}}]}`

func TestCorazaKeepsRuleIdsAndDropsRequestData(t *testing.T) {
	c := &Coraza{}
	rs := must(t)(c.Parse(corazaTx))
	if len(rs) != 1 {
		t.Fatalf("um evento por transação: %d", len(rs))
	}
	e := rs[0]
	if e.Type != "waf.match" || e.Reason != "waf.INTERRUPTED" || e.Level != "error" || e.Outcome != "deny" || e.Attrs["engine"] != "enforce" ||
		e.Attrs["rules"] != "942100,949110" || e.Attrs["tags"] != "attack-sqli,paranoia-level/1,OWASP_CRS,anomaly-evaluation" ||
		e.Attrs["status"] != int64(403) || e.Attrs["method"] != "POST" || e.Attrs["client_ip"] != "198.51.100.7" ||
		e.Attrs["waf_severity"] != int64(2) || e.Attrs["interrupted"] != true || e.Attrs["tx"] != "tx-1" {
		t.Fatalf("waf: %+v", e)
	}
	for _, v := range e.Attrs {
		if s, ok := v.(string); ok && (strings.Contains(s, "hunter2") || strings.Contains(s, "login") || strings.Contains(s, "session")) {
			t.Fatalf("dado da requisição saiu: %v", e.Attrs)
		}
	}
	det := strings.Replace(strings.Replace(corazaTx, `"rule_engine":"On"`, `"rule_engine":"DetectionOnly"`, 1), `"is_interrupted":true`, `"is_interrupted":false`, 1)
	e = must(t)(c.Parse(det))[0]
	if e.Attrs["engine"] != "monitor" || e.Reason != "waf.RULE_MATCH" || e.Level != "warning" || e.Outcome != "monitor_allow" {
		t.Fatalf("detection only: %+v", e)
	}
	if rs := must(t)(c.Parse(`{"transaction":{"id":"t","is_interrupted":false},"messages":[]}`)); len(rs) != 0 {
		t.Fatal("transação sem mensagem não é evento")
	}
}

// --- coletor (TT-19) ---

func TestCollectorLines(t *testing.T) {
	c := &Collector{}
	rs := must(t)(c.Parse(`{"at":"2027-01-15T08:00:00Z","result":"accepted","sensor":"web-01","seq":9,"kind":"event","event":"bypass_detected","alarm":"bypass","bypass":[{"remote":"10.9.9.9","port":8080,"source":"connection","count":3},{"remote":"10.9.9.8","port":8080,"source":"access_log","count":1}]}`))
	if len(rs) != 2 || rs[0].Type != "sensor.bypass_detected" || rs[0].Attrs["remote"] != "10.9.9.9" || rs[0].Attrs["via"] != "connection" ||
		rs[0].Attrs["count"] != int64(3) || rs[0].Attrs["sensor"] != "web-01" || rs[0].Reason != "sensor.BYPASS" {
		t.Fatalf("bypass: %+v", rs)
	}
	rs = must(t)(c.Parse(`{"result":"accepted","sensor":"web-01","kind":"event","event":"fence_command","fence_result":"refused","action":"apply","port":8080,"alarm":"fence_refused","reason":"lockout"}`))
	if len(rs) != 1 || rs[0].Type != "fence.alarm" || rs[0].Reason != "fence.FENCE_REFUSED" {
		t.Fatalf("fence refused: %+v", rs)
	}
	rs = must(t)(c.Parse(`{"result":"accepted","sensor":"web-01","kind":"event","event":"fence_command","fence_result":"applied","action":"apply","port":8080,"plan_hash":"abc"}`))
	if len(rs) != 1 || rs[0].Type != "fence.command" || rs[0].Reason != "fence.APPLIED" || rs[0].Attrs["plan_hash"] != "abc" {
		t.Fatalf("fence command: %+v", rs)
	}
	rs = must(t)(c.Parse(`{"result":"accepted","sensor":"web-01","kind":"event","event":"analysis_mode_change","alarm":"analysis_mode_change","from":"B","to":"A","reason":"budget","value":"x"}`))
	if len(rs) != 1 || rs[0].Type != "sensor.alarm" || rs[0].Attrs["from"] != "B" || rs[0].Reason != "sensor.ANALYSIS_MODE_CHANGE" {
		t.Fatalf("modo: %+v", rs)
	}
	rs = must(t)(c.Parse(`{"result":"refused","reason":"envelope: bad signature"}`))
	if len(rs) != 1 || rs[0].Type != "sensor.envelope_refused" {
		t.Fatalf("recusado: %+v", rs)
	}
	if rs := must(t)(c.Parse(`{"result":"accepted","sensor":"w","kind":"heartbeat"}`)); len(rs) != 0 {
		t.Fatal("heartbeat do sensor não vira evento")
	}
}

// --- log de decisão do gate (TT-08) ---

func TestGateLogVerifiesChainAndContinues(t *testing.T) {
	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 16, "cfg-hash")
	for i, d := range []string{"deny", "allow", "deny"} {
		l.Record(gate.DecisionRecord{At: time.Unix(1_800_000_000, 0), RID: "r" + string(rune('0'+i)), Route: "pix", Mode: "enforce", Decision: d,
			Status: 401, Reason: "proof.MISSING", JKT: "k", SubHash: "h"})
	}
	l.Close()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	lines[1] = strings.Replace(lines[1], `"decision":"allow"`, `"decision":"deny"`, 1)
	g := &GateLog{}
	var all []telemetry.Raw
	for _, ln := range lines {
		all = append(all, must(t)(g.Parse(ln))...)
	}
	var types []string
	for _, r := range all {
		types = append(types, r.Type)
	}
	if strings.Join(types, ",") != "gate.decision,audit.chain_broken,gate.decision,gate.decision" {
		t.Fatalf("tipos: %v", types)
	}
	if all[1].Attrs["line"] != int64(2) || all[1].Attrs["trail"] != "gate" {
		t.Fatalf("quebra: %+v", all[1])
	}
	if all[0].Attrs["sub"] != "h" || all[0].Attrs["jkt"] != "k" {
		t.Fatalf("pseudonimizáveis passam para o sanitizador: %+v", all[0].Attrs)
	}
}

// --- TT-20 ---

func TestIngestorsRefuseHostileLines(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 40) + "1" + strings.Repeat("}", 40)
	huge := `{"x":"` + strings.Repeat("a", MaxLine) + `"}`
	for _, p := range []Parser{&Tetragon{}, &Coraza{}, &Collector{}, &GateLog{}} {
		for _, l := range []string{deep, huge, "not json", `{"a":1,"a":2}`} {
			if _, err := p.Parse(l); err == nil {
				t.Fatalf("%T aceitou linha hostil", p)
			} else if strings.Contains(err.Error(), "aaaa") {
				t.Fatal("erro ecoou a entrada")
			}
		}
	}
}

// --- tail com rotação ---

func TestTailFollowsAppendsRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tetragon.log")
	if err := os.WriteFile(p, []byte("old-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tl := NewTail(p, false)
	if got := tl.Poll(); strings.Join(got, ",") != "old-1" {
		t.Fatalf("início: %v", got)
	}
	f, _ := os.OpenFile(filepath.Clean(p), os.O_APPEND|os.O_WRONLY, 0o600)
	if _, err := f.WriteString("a\npartial"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := tl.Poll(); strings.Join(got, ",") != "a" {
		t.Fatalf("linha parcial não sai: %v", got)
	}
	f, _ = os.OpenFile(filepath.Clean(p), os.O_APPEND|os.O_WRONLY, 0o600)
	if _, err := f.WriteString("-done\nlast-before-rotate\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("new-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := tl.Poll(); strings.Join(got, ",") != "partial-done,last-before-rotate,new-1" {
		t.Fatalf("rotação: %v", got)
	}
	if err := os.WriteFile(p, []byte("t\n"), 0o600); err != nil {
		t.Fatal(err)
	} // truncado e reescrito menor
	if got := tl.Poll(); strings.Join(got, ",") != "t" || tl.Truncations != 1 {
		t.Fatalf("truncamento: %v %d", got, tl.Truncations)
	}
	big := strings.Repeat("x", MaxLine+10) + "\nok\n"
	f, _ = os.OpenFile(filepath.Clean(p), os.O_APPEND|os.O_WRONLY, 0o600)
	if _, err := f.WriteString(big); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := tl.Poll(); strings.Join(got, ",") != "ok" || tl.Oversized != 1 {
		t.Fatalf("linha gigante: %v %d", len(got), tl.Oversized)
	}
	end := NewTail(p, true)
	if got := end.Poll(); len(got) != 0 {
		t.Fatalf("começar do fim: %v", got)
	}
}

// ST-1142: um log já grande sai em partes, na ordem e sem perder linha, também com rotação no meio do atraso.
func TestTailReadsABacklogInBoundedParts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gate.log")
	line := strings.Repeat("x", 1000)
	var old strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&old, "%d-%s\n", i, line)
	}
	if err := os.WriteFile(p, []byte(old.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	tl := NewTail(p, false)
	if tl.maxPoll != MaxPoll {
		t.Fatalf("teto %d", tl.maxPoll)
	}
	tl.maxPoll = 200 << 10
	got := tl.Poll()
	if len(got) == 0 || len(got) > 300 {
		t.Fatalf("primeira parte com %d linhas", len(got))
	}
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("1000-new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		got = append(got, tl.Poll()...)
	}
	if len(got) != 1001 || tl.Rotations != 1 {
		t.Fatalf("%d linhas, %d rotações", len(got), tl.Rotations)
	}
	for i, l := range got {
		if !strings.HasPrefix(l, fmt.Sprintf("%d-", i)) {
			t.Fatalf("linha %d fora de ordem: %.12s", i, l)
		}
	}
}

// BK-T77, BK-R15: eventos do sync do plano de controle já estão na cadeia do log do gate; saem como bundle.sync,
// sem segunda cópia na trilha da telemetria.
func TestGateLogMapsControlPlaneSyncEvents(t *testing.T) {
	g := &GateLog{}
	applied := `{"v":1,"seq":1,"ts":"2027-01-15T08:00:00Z","gate":"0.2.0-dev","event":"cpsync.applied","deadline":"2027-01-16T08:00:00Z","diff":"routes: pix mode enforce->monitor","digest":"AbC","loosening":"true","prev_version":"6","signers":"control:k1,local:k2","version":"7","prev":"g","hash":"x"}`
	rs := must(t)(g.Parse(applied))
	var b *telemetry.Raw
	for i := range rs {
		if rs[i].Type == "bundle.sync" {
			b = &rs[i]
		}
	}
	if b == nil || b.Source != "bundle" || b.Reason != "bundle.CPSYNC_APPLIED" || b.Level != "warning" || b.Attrs["version"] != int64(7) ||
		b.Attrs["prev_version"] != int64(6) || b.Attrs["loosening"] != true || b.Attrs["signers"] != "control:k1,local:k2" || b.Attrs["event"] != "cpsync.applied" {
		t.Fatalf("bundle: %+v", rs)
	}
	for _, r := range rs {
		if r.Type == "gate.decision" {
			t.Fatal("linha de evento não é decisão")
		}
	}
	refused := `{"v":1,"seq":2,"ts":"2027-01-15T08:00:01Z","event":"cpsync.refused","reason":"floor.SECOND_SIGNATURE","loosened":"pix","prev":"x","hash":"y"}`
	r := must(t)(g.Parse(refused))
	last := r[len(r)-1]
	if last.Reason != "floor.SECOND_SIGNATURE" || last.Level != "warning" || last.Attrs["loosened"] != "pix" {
		t.Fatalf("recusa: %+v", last)
	}
	stale := `{"v":1,"seq":3,"ts":"2027-01-15T08:00:02Z","event":"cpsync.stale","severity":"alarm","version":"7","prev":"y","hash":"z"}`
	if l := must(t)(g.Parse(stale)); l[len(l)-1].Level != "alert" {
		t.Fatalf("vencido é alerta: %+v", l)
	}
	if telemetry.Catalog["bundle.sync"].Audit {
		t.Fatal("bundle.sync já está na cadeia do gate; não duplica na trilha da telemetria")
	}
}

// TT-17, Q16: o log real do possessio-waf (feat/waf, S-0021: BK-WAF20..WAF22, SecAuditEngine Off). Formatos copiados
// de go/waf/inspect.go (redacted) e go/cmd/possessio-waf (linhas de modo e de alarme); a linha do wasm vem do teste
// de go/waf/logs_test.go.
func TestPossessioWAFLog(t *testing.T) {
	b, err := os.ReadFile("testdata/possessio-waf.log")
	if err != nil {
		t.Fatal(err)
	}
	w := &WAF{}
	var all []telemetry.Raw
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		all = append(all, must(t)(w.Parse(l))...)
	}
	var got []string
	for _, r := range all {
		got = append(got, r.Type+"/"+r.Reason+"/"+r.Level)
	}
	want := "waf.match/waf.RULE_MATCH/notice,waf.match/waf.RULE_MATCH/notice,waf.match/waf.WOULD_BLOCK/warning," +
		"waf.mode_change/waf.MONITOR_TO_ENFORCE/warning,waf.match/waf.INTERRUPTED/error,waf.match/waf.INTERRUPTED/error," +
		"waf.alarm/waf.MODE_FILE_UNREADABLE/alert,waf.alarm/waf.MODE_COMPILE_FAILED/alert,waf.alarm/waf.POSITIVE_KEY_MISMATCH/alert,waf.alarm/waf.POSITIVE_NO_FILE_TYPES/alert"
	if strings.Join(got, ",") != want {
		t.Fatalf("eventos:\n got %s\nwant %s", strings.Join(got, ","), want)
	}
	m := all[2]
	if m.Attrs["tx"] != "5f1c-req" || m.Attrs["rules"] != "949110" || m.Attrs["engine"] != "monitor" || m.Attrs["blocking"] != true ||
		m.Attrs["interrupted"] != false || m.Attrs["waf_severity"] != int64(0) || m.Outcome != "monitor_allow" {
		t.Fatalf("would block: %+v", m)
	}
	if !all[4].At.Equal(time.Date(2026, 11, 29, 0, 44, 2, 594e6, time.UTC)) || all[1].At.IsZero() {
		t.Fatalf("hora do prefixo: %v %v", all[4].At, all[1].At)
	}
	if all[5].Attrs["rules"] != "100001" || all[5].Attrs["blocking"] != true {
		t.Fatalf("regra própria do operador bloqueante: %+v", all[5])
	}
	if all[3].Attrs["from"] != "monitor" || all[3].Attrs["to"] != "enforce" {
		t.Fatalf("troca de modo: %+v", all[3])
	}
	for _, r := range all {
		for k, v := range r.Attrs {
			if s, ok := v.(string); ok && (strings.HasPrefix(s, "/") || strings.Contains(s, "possessio-waf.json")) {
				t.Fatalf("caminho ou texto do erro saiu em %s=%q", k, s)
			}
		}
	}
	if !telemetry.Catalog["waf.mode_change"].Audit {
		t.Fatal("troca de modo do WAF é da classe auditoria")
	}
	if rs := must(t)(w.Parse(`possessio-waf rule=1 severity=critical disruptive=maybe tx="a" path="/"`)); len(rs) != 0 {
		t.Fatal("linha fora do formato não vira evento")
	}
}

// ST-142/ST-152: linha de controle só conta no formato exato do log.Logger do possessio-waf (LstdFlags|LUTC), ancorada
// do início ao fim; o mesmo texto dentro de outra linha (um path fora do formato de match) não forja alarme nem modo.
func TestWAFControlLinesAnchored(t *testing.T) {
	w := &WAF{}
	must(t)(w.Parse("2026/11/29 00:40:00 possessio-waf: mode=enforce rule_set=coreruleset-v4.20.0"))
	pad := strings.Repeat("a", 240)
	for _, l := range []string{
		`2026/11/29 00:40:01 possessio-waf rule=942100 severity=critical disruptive=false tx="r1" path="/` + pad +
			` possessio-waf: ALARM mode file unreadable, keeping mode=monitor: x"`,
		`2026/11/29 00:40:01 possessio-waf rule=942100 severity=critical disruptive=false tx="r1" path="/` + pad +
			` possessio-waf: ALARM cannot compile mode=monitor, keeping mode=monitor: x"`,
		`2026/11/29 00:40:01 possessio-waf rule=942100 severity=critical disruptive=false tx="r1" path="/` + pad +
			` possessio-waf: mode=monitor rule_set=x"`,
		`2026/11/29 00:40:01 possessio-waf rule=942100 severity=critical disruptive=false tx="r1" path="/` + pad +
			` possessio-waf: ALARM positive key mismatch: model 0123456789abcdef key=none in use key=fedcba9876543210, observing"`,
		`2026/11/29 00:40:01 possessio-waf: ALARM positive key mismatch: model 0123456789abcdef key=KEY in use key=fedcba9876543210, observing`,
		`2026/11/29 00:40:01 x possessio-waf: mode change enforce -> monitor`,
		`possessio-waf: mode=monitor rule_set=x`,
		`2026/11/29 00:40:01 possessio-waf: mode=monitor rule_set=x y`,
	} {
		if rs := must(t)(w.Parse(l)); len(rs) != 0 {
			t.Fatalf("evento forjado de %q: %+v", l, rs)
		}
	}
	if w.mode != "enforce" {
		t.Fatalf("modo trocado por linha forjada: %s", w.mode)
	}
	if w.Ignored != 8 {
		t.Fatalf("ignoradas %d", w.Ignored)
	}
}

// Q16: linhas produzidas pelo próprio possessio-waf da feat/waf (6e2daef), rodando de verdade: casamentos do
// Inspector com o logger do serve (CRS 4.25.0, ataques SQLi e XSS com canários na query e no cookie), e as linhas de
// modo e de alarme do binário serve. Só o caminho do arquivo de modo na linha de alarme foi trocado por um neutro.
func TestPossessioWAFRealLog(t *testing.T) {
	b, err := os.ReadFile("testdata/possessio-waf-real.log")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "CANARY") {
		t.Fatal("o próprio possessio-waf deveria ter tirado a query e o cookie")
	}
	w := &WAF{}
	count := map[string]int{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		rs := must(t)(w.Parse(l))
		for _, r := range rs {
			count[r.Reason]++
			if _, has := r.Attrs["path"]; has {
				t.Fatal("caminho saiu")
			}
		}
	}
	want := map[string]int{"waf.RULE_MATCH": 12, "waf.WOULD_BLOCK": 2, "waf.INTERRUPTED": 2, "waf.MONITOR_TO_ENFORCE": 1, "waf.MODE_FILE_UNREADABLE": 1}
	for k, v := range want {
		if count[k] != v {
			t.Fatalf("%s: %d, esperava %d (todos: %v)", k, count[k], v, count)
		}
	}
	if w.Ignored != 0 {
		t.Fatalf("linhas reais não reconhecidas: %d", w.Ignored)
	}
}
