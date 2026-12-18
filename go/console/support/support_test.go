// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
)

var (
	fakeToken = strings.Repeat("tk9", 4) // built at run time: no secret-looking literal in the repository
	key       = bytes.Repeat([]byte{7}, 32)
	now       = time.Date(2026, 12, 12, 23, 30, 0, 0, time.UTC)
)

// Secrets leave no trace; personal data become stable pseudonyms; server
// addresses and request ids stay (BK-SUP04..SUP07, ST-1040, ST-1041).
func TestRedactText(t *testing.T) {
	r := NewRedactor(key)
	jwt := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlLXZhbHVl"
	in := []string{
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
		"DPoP: " + jwt,
		"token=" + jwt + "&x=1",
		`{"password":"hunter2hunter2"}`,
		"user maria.silva@example.com.br logged from 203.0.113.9 via 10.0.0.5",
		"cpf 529.982.247-25 cnpj 11.222.333/0001-81 raw 52998224725",
		"card 4111111111111111 order 12345678901",
		"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----",
		"postgres://gate:s3cr3tpass@db.internal:5432/possessio",
		"rid=6f1c2c56-3c3e-4f39-9a0b-2b7f6f1e9d10 jkt=0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiGQA4I",
		"client 2001:db8:85a3::8a2e:370:7334 and ::1",
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = r.Text(s)
	}
	all := strings.Join(out, "\n")
	for _, leak := range []string{"abcdefghijklmnopqrstuvwxyz0123456789", "eyJhbGci", "hunter2", "maria.silva", "203.0.113.9", "529.982.247-25",
		"52998224725", "11.222.333/0001-81", "4111111111111111", "MIIEvQIBADAN", "s3cr3tpass", "0ZcOCORZNYy", "2001:db8:85a3"} {
		if strings.Contains(all, leak) {
			t.Errorf("leaked %q in:\n%s", leak, all)
		}
	}
	for _, kept := range []string{"10.0.0.5", "6f1c2c56-3c3e-4f39-9a0b-2b7f6f1e9d10", "order 12345678901", "::1", "db.internal:5432"} {
		if !strings.Contains(all, kept) {
			t.Errorf("lost %q in:\n%s", kept, all)
		}
	}
	// the same address reads the same inside one package and differently in another
	a, b := r.Text("203.0.113.9"), r.Text("x 203.0.113.9")
	if !strings.HasSuffix(b, a) || !strings.HasPrefix(a, "ip4-") {
		t.Fatalf("pseudonym not stable: %q %q", a, b)
	}
	if NewRedactor(bytes.Repeat([]byte{8}, 32)).Text("203.0.113.9") == a {
		t.Fatal("pseudonym linkable across packages")
	}
	c := r.Counts()
	for _, k := range []string{"jwt", "cabecalho", "email", "ip4", "cpf", "cnpj", "cartao", "pem", "credencial"} {
		if c[k] == 0 {
			t.Errorf("no count for %s: %v", k, c)
		}
	}
}

func TestRedactJSONAndEnv(t *testing.T) {
	r := NewRedactor(key)
	line := r.Line(`{"ts":"2026-12-12T23:00:00Z","rid":"r1","route":"/pix/transfer","decision":"deny","reason":"gate.DPOP_INVALID","jkt":"abc","device_id":"dev-1","sub_hash":"s",` +
		`"client_secret":"zzz","nested":{"api_key":"kkk","email":"a@b.co","list":["Bearer qwertyuiopasdfghjkl"]},"status":401,"body":"cpf=1"}`)
	for _, leak := range []string{"zzz", "kkk", "a@b.co", "qwertyuiop", `"abc"`, "dev-1", "cpf=1"} {
		if strings.Contains(line, leak) {
			t.Errorf("leaked %q: %s", leak, line)
		}
	}
	for _, kept := range []string{`"route":"/pix/transfer"`, `"reason":"gate.DPOP_INVALID"`, `"rid":"r1"`, `"status":401`, `"decision":"deny"`} {
		if !strings.Contains(line, kept) {
			t.Errorf("lost %s: %s", kept, line)
		}
	}
	env := string(r.Env([]byte("POSSESSIO_APP_1_UPSTREAM=http://10.0.0.8:8080\nPOSSESSIO_CHALLENGE_SITE_KEY=0x4AAAA\nCF_API_TOKEN=abc\n# admin joao@example.com\n")))
	if strings.Contains(env, "0x4AAAA") || strings.Contains(env, "=abc") || strings.Contains(env, "joao@") || !strings.Contains(env, "http://10.0.0.8:8080") {
		t.Fatalf("env: %s", env)
	}
	doc := string(r.JSON([]byte(`{"routes":[{"path":"/a","signing_key":"PRIV"}],"tls":{"key_file":"/run/secrets/k"}}`)))
	if strings.Contains(doc, "PRIV") || strings.Contains(doc, "/run/secrets/k") || !strings.Contains(doc, `"/a"`) {
		t.Fatalf("json: %s", doc)
	}
}

func TestFileName(t *testing.T) {
	sp, _ := time.LoadLocation("America/Sao_Paulo")
	if n := FileName(now, sp, "0.4.2"); n != "2026-12-12_20-30_Possessio_v0.4.zip" {
		t.Fatal(n)
	}
	if n := FileName(now, nil, "v1.12.0-rc1"); n != "2026-12-12_23-30_Possessio_v1.12.zip" {
		t.Fatal(n)
	}
	if n := FileName(now, nil, "dev"); n != "2026-12-12_23-30_Possessio_v0.0.zip" {
		t.Fatal(n)
	}
}

// gateLines writes chained decision lines like the gate does: body up to
// "prev", then the hash of prev and body.
func gateLines(t *testing.T, recs []map[string]any) []string {
	t.Helper()
	prev := audit.Genesis("gate")
	var out []string
	for _, m := range recs {
		b, _ := json.Marshal(m)
		q, _ := json.Marshal(prev)
		body := strings.TrimSuffix(string(b), "}") + `,"prev":` + string(q)
		h := audit.Hash(prev, body)
		out = append(out, body+`,"hash":"`+h+`"}`)
		prev = h
	}
	return out
}

func write(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func unzip(t *testing.T, b []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		d, _ := io.ReadAll(rc)
		_ = rc.Close()
		out[f.Name] = string(d)
	}
	return out
}

// A full package: sources, period, redaction, summary, hints and manifest
// (BK-SUP02, BK-SUP03, BK-SUP08, BK-SUP11, BK-SUP12, ST-1040, ST-1041, ST-1044, ST-1046).
func TestBuild(t *testing.T) {
	dir := t.TempDir()
	var recs []map[string]any
	ts := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	recs = append(recs, map[string]any{"ts": ts(48 * time.Hour), "rid": "old", "route": "/old", "htm": "GET", "mode": "enforce", "decision": "deny", "reason": "gate.OLD", "status": 401})
	for i := 0; i < 4; i++ {
		recs = append(recs, map[string]any{"ts": ts(time.Duration(i+1) * time.Minute), "rid": fmt.Sprintf("rid-%d", i), "route": "/pix/transfer", "htm": "POST",
			"mode": "enforce", "decision": "deny", "reason": "gate.DPOP_INVALID", "status": 401, "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiGQA4I"})
	}
	recs = append(recs, map[string]any{"ts": ts(time.Minute), "rid": "a", "route": "/home", "htm": "GET", "mode": "enforce", "decision": "allow", "status": 200})
	recs = append(recs, map[string]any{"ts": ts(time.Minute), "rid": "e", "route": "/conta", "htm": "GET", "mode": "enforce", "decision": "deny", "reason": "gate.REGISTRY_DOWN", "status": 503})
	gl := gateLines(t, recs)
	write(t, filepath.Join(dir, "decisions.log"), gl)
	write(t, filepath.Join(dir, "refused.log"), []string{
		now.Add(-time.Minute).Format("2006-01-02T15:04:05Z") + " possessio-edge refused ip=198.51.100.7 peer=10.1.1.1 code=403 by=ext_authz_denied rid=rid-1",
		now.Add(-50*time.Hour).Format("2006-01-02T15:04:05Z") + " possessio-edge refused ip=198.51.100.8 peer=10.1.1.1 code=403 by=x rid=-",
	})
	spool := filepath.Join(dir, "spool")
	wl := []string{}
	for i := 0; i < 3; i++ {
		wl = append(wl, now.Add(-time.Minute).Format(time.RFC3339Nano)+" "+now.Add(-time.Minute).Format("2006/01/02 15:04:05")+
			` possessio-waf rule=949110 severity=critical disruptive=true tx="rid-9" path="/boleto/pagar"`)
	}
	wl = append([]string{now.Add(-time.Hour).Format(time.RFC3339Nano) + " " + now.Add(-time.Hour).Format("2006/01/02 15:04:05") + " possessio-waf: mode change monitor -> enforce"}, wl...)
	write(t, filepath.Join(spool, "waf.log"), wl)
	write(t, filepath.Join(spool, "gate.log"), []string{now.Format(time.RFC3339Nano) + ` {"level":"error","msg":"redis: connection refused","password":"pw"}`})
	if err := os.Symlink("/etc/passwd", filepath.Join(spool, "link.log")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "app.log"), []string{now.Format(time.RFC3339) + " ERROR payment failed for joana@example.com token=" + fakeToken})
	if err := os.WriteFile(filepath.Join(dir, "apps.env"), []byte("POSSESSIO_APP_1_NAME=loja\nPOSSESSIO_CHALLENGE_SECRET=nope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gate.json"), []byte(`{"routes":{"/pix/transfer":{"require":"dpop"}},"hmac_key":"K"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Build(Options{Now: now, Period: 24 * time.Hour, Version: "0.4.1", Key: key, Sources: []Source{
		{Name: "logs/gate-decisoes.log", Path: filepath.Join(dir, "decisions.log"), Kind: KindLog, Role: RoleGate, Rotated: true},
		{Name: "logs/borda-recusas.log", Path: filepath.Join(dir, "refused.log"), Kind: KindLog, Role: RoleEdge},
		{Name: "logs/conteineres", Path: spool, Kind: KindDir, Role: RoleContainer},
		{Name: "logs/aplicacao/loja.log", Path: filepath.Join(dir, "app.log"), Kind: KindLog, Role: RoleApp},
		{Name: "logs/waf.log", Path: filepath.Join(dir, "none.log"), Kind: KindLog, Role: RoleWAF},
		{Name: "config/apps.env", Path: filepath.Join(dir, "apps.env"), Kind: KindEnv, Role: RoleConfig},
		{Name: "config/possessio-gate.json", Path: filepath.Join(dir, "gate.json"), Kind: KindJSON, Role: RoleConfig},
	}, Docs: map[string]any{"estado/x.json": map[string]any{"operator": "operador"}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Name != "2026-12-12_23-30_Possessio_v0.4.zip" {
		t.Fatal(res.Name)
	}
	files := unzip(t, res.Zip)
	p := "2026-12-12_23-30_Possessio_v0.4/"
	for _, want := range []string{"LEIA-ME.md", "resumo.json", "manifest.json", "logs/gate-decisoes.log", "logs/borda-recusas.log", "logs/conteineres/waf.log",
		"logs/conteineres/gate.log", "logs/aplicacao/loja.log", "config/apps.env", "config/possessio-gate.json", "estado/x.json"} {
		if _, ok := files[p+want]; !ok {
			t.Errorf("missing %s", want)
		}
	}
	if _, ok := files[p+"logs/conteineres/link.log"]; ok {
		t.Error("followed a link")
	}
	all := ""
	for n, c := range files {
		if strings.Contains(n, "..") || !strings.HasPrefix(n, p) {
			t.Errorf("entry outside the folder: %s", n)
		}
		all += c
	}
	for _, leak := range []string{"0ZcOCORZNYy", "198.51.100.7", "joana@", fakeToken, `"pw"`, "nope", `"K"`, "operador", "root:x:0"} {
		if strings.Contains(all, leak) {
			t.Errorf("leaked %q", leak)
		}
	}
	if strings.Contains(files[p+"logs/gate-decisoes.log"], `"rid":"old"`) || strings.Contains(files[p+"logs/borda-recusas.log"], "198.51.100.8") {
		t.Error("line older than the period kept")
	}
	var sum Summary
	if err := json.Unmarshal([]byte(files[p+"resumo.json"]), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Gate.Totals["deny"] != 5 || sum.Gate.ChainBreaks != 0 || sum.Gate.ServerError != 1 {
		t.Fatalf("gate: %+v", sum.Gate)
	}
	top := sum.Gate.Patterns[0]
	if top.Route != "/pix/transfer" || top.Count != 4 || top.Reason != "gate.DPOP_INVALID" || len(top.SampleRIDs) != 4 {
		t.Fatalf("pattern: %+v", top)
	}
	if sum.WAF.Mode != "enforce" || sum.WAF.Interrupted != 3 || len(sum.WAF.TopPaths) != 1 || sum.WAF.TopPaths[0].Key != "949110 /boleto/pagar" {
		t.Fatalf("waf: %+v", sum.WAF)
	}
	if sum.Edge.Refusals != 1 || !strings.HasPrefix(sum.Edge.Clients[0].Key, "ip4-") {
		t.Fatalf("edge: %+v", sum.Edge)
	}
	kinds := map[string]bool{}
	for _, h := range sum.Hints {
		kinds[h.Kind] = true
	}
	for _, k := range []string{"business_flow_blocked", "gate_failing_closed", "waf_interrupts_path", "errors_in_output", "source_missing"} {
		if !kinds[k] {
			t.Errorf("no hint %s: %+v", k, sum.Hints)
		}
	}
	var man Manifest
	if err := json.Unmarshal([]byte(files[p+"manifest.json"]), &man); err != nil {
		t.Fatal(err)
	}
	if !man.VersionKnown || man.Version != "0.4.1" || man.Redactions["ip4"] == 0 {
		t.Fatalf("manifest: %+v", man)
	}
	missing := false
	for _, f := range man.Files {
		if f.Name == "logs/waf.log" && f.Missing == "not found" {
			missing = true
		}
		if f.Name == "logs/gate-decisoes.log" && f.Dropped != 1 {
			t.Errorf("dropped %d", f.Dropped)
		}
	}
	if !missing {
		t.Error("missing source not reported")
	}
	// the guide asks only for the narrowest exception, approved by an admin (ST-1047, BK-SUP11)
	if g := files[p+"LEIA-ME.md"]; !strings.Contains(g, "Pergunta pronta") || !strings.Contains(g, "mais estreita") || !strings.Contains(g, "aplicada por um administrador") {
		t.Error("guide without the prompt or the narrow-exception rule")
	}
}

// A chain break in the gate log is a hint of its own (lines removed or edited).
func TestChainBreak(t *testing.T) {
	dir := t.TempDir()
	gl := gateLines(t, []map[string]any{
		{"ts": now.Add(-3 * time.Minute).Format(time.RFC3339), "rid": "1", "route": "/a", "decision": "allow"},
		{"ts": now.Add(-2 * time.Minute).Format(time.RFC3339), "rid": "2", "route": "/a", "decision": "allow"},
		{"ts": now.Add(-1 * time.Minute).Format(time.RFC3339), "rid": "3", "route": "/a", "decision": "allow"},
	})
	write(t, filepath.Join(dir, "d.log"), []string{gl[0], gl[2]})
	res, err := Build(Options{Now: now, Key: key, Sources: []Source{{Name: "logs/g.log", Path: filepath.Join(dir, "d.log"), Kind: KindLog, Role: RoleGate}}})
	if err != nil {
		t.Fatal(err)
	}
	var sum Summary
	_ = json.Unmarshal([]byte(unzip(t, res.Zip)[strings.TrimSuffix(res.Name, ".zip")+"/resumo.json"]), &sum)
	if sum.Gate.ChainBreaks == 0 || sum.Hints[0].Kind != "gate_log_chain_broken" {
		t.Fatalf("%+v %+v", sum.Gate, sum.Hints)
	}
}

// Limits: per source the newest bytes, the period range, the zip ceiling (BK-SUP08).
func TestLimits(t *testing.T) {
	dir := t.TempDir()
	var lines []string
	for i := 0; i < 2000; i++ {
		lines = append(lines, fmt.Sprintf("%s line %04d %s", now.Format(time.RFC3339), i, strings.Repeat("x", 80)))
	}
	write(t, filepath.Join(dir, "big.log"), lines)
	src := []Source{{Name: "logs/big.log", Path: filepath.Join(dir, "big.log"), Kind: KindLog, Role: RoleApp}}
	res, err := Build(Options{Now: now, Key: key, Sources: src, PerFile: 10 << 10})
	if err != nil {
		t.Fatal(err)
	}
	got := unzip(t, res.Zip)[strings.TrimSuffix(res.Name, ".zip")+"/logs/big.log"]
	if len(got) > 10<<10 || !strings.Contains(got, "line 1999") || strings.Contains(got, "line 0000") {
		t.Fatalf("tail: %d bytes", len(got))
	}
	if !res.Manifest.Files[2].Truncated {
		t.Fatalf("not marked as cut: %+v", res.Manifest.Files)
	}
	for _, p := range []time.Duration{30 * time.Minute, 8 * 24 * time.Hour} {
		if _, err := Build(Options{Now: now, Key: key, Period: p, Sources: src}); err == nil {
			t.Errorf("period %s accepted", p)
		}
	}
	if _, err := Build(Options{Now: now, Key: key, Sources: src, MaxZip: 512}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("zip ceiling: %v", err)
	}
	if _, err := Build(Options{Now: now, Sources: src}); err == nil {
		t.Fatal("built without a key")
	}
	// the total budget leaves later sources out and says so
	res, err = Build(Options{Now: now, Key: key, PerFile: 8 << 10, Total: 8 << 10, Sources: append(src, Source{Name: "logs/b2.log", Path: filepath.Join(dir, "big.log"), Kind: KindLog, Role: RoleApp})})
	if err != nil {
		t.Fatal(err)
	}
	if f := res.Manifest.Files[len(res.Manifest.Files)-1]; f.Missing != "total size limit reached" {
		t.Fatalf("%+v", res.Manifest.Files)
	}
}

// The older half after a rotation is read when the current file is small.
func TestRotated(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.log.1"), []string{now.Format(time.RFC3339) + " older"})
	write(t, filepath.Join(dir, "a.log"), []string{now.Format(time.RFC3339) + " newer"})
	lines, _, _, err := readLines(Source{Path: filepath.Join(dir, "a.log"), Rotated: true}, now.Add(-time.Hour), 1<<20)
	if err != nil || len(lines) != 2 || !strings.HasSuffix(lines[0], "older") {
		t.Fatalf("%v %q", err, lines)
	}
}
