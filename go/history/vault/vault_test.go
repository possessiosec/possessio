// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vault

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/deceive/schema"
	"possessiosec.com/possessio/go/deceive/zone"
	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/history"
)

const sid = "ZGVjZWl2ZS1zZXNzaW9uLTAx"

func ring(t *testing.T) *history.Keyring {
	t.Helper()
	r, err := history.NewKeyring(map[string][]byte{"v1": bytes.Repeat([]byte{7}, 32)}, "v1")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func openAll(t *testing.T, dir, id string, r *history.Keyring) [][]byte {
	t.Helper()
	h, recs, err := ReadSession(SessionPath(dir, id))
	if err != nil {
		t.Fatal(err)
	}
	pts, res := Open(h, recs, r)
	if res != "ok" {
		t.Fatalf("abrir: %s", res)
	}
	return pts
}

const openAPI = `{"openapi":"3.0.3","paths":{"/v1/customers/{customerId}":{"get":{"responses":{"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"}}}}}}}}}}}`

// BK-EV01..EV03, ST-410, ST-412: a zona grava a sessão inteira do atacante (corpo incluído) cifrada e encadeada; o
// arquivo não tem o texto claro; trocar um byte quebra a cadeia.
func TestZoneRecordsAttackerSessionEncrypted(t *testing.T) {
	dir := t.TempDir()
	r := ring(t)
	v, err := New(Config{Dir: dir, Keyring: r, MaxBody: 32})
	if err != nil {
		t.Fatal(err)
	}
	sc, err := schema.LoadOpenAPI([]byte(openAPI))
	if err != nil {
		t.Fatal(err)
	}
	th := zone.DefaultStageThresholds()
	th.BaseLatency = time.Millisecond
	z := zone.NewZone(sc, []byte("zone-test-key-0123456789abcdef!!"), th, zone.DefaultReservedRanges(), nil,
		zone.NewCostBreaker(1e4, 1e5, 1e6, zone.SystemClock{}), zone.NewMetrics(), zone.SinkFunc(func(zone.Indicator) {}), zone.SystemClock{}, "/v1")
	srv, err := zone.StartRecording("127.0.0.1:0", z, zone.NewCapacityLimiter(10, 10), time.Sleep, ZoneRecorder{v}, 32)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	for _, body := range []string{"user=admin&pass=' or 1=1--", strings.Repeat("A", 100)} {
		req, _ := http.NewRequest("POST", "http://"+srv.Addr()+"/v1/customers/123?debug=true", strings.NewReader(body))
		req.Header.Set(zone.SessionHeader, sid)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	raw, _ := os.ReadFile(SessionPath(dir, sid))
	if bytes.Contains(raw, []byte("admin")) || bytes.Contains(raw, []byte("debug")) {
		t.Fatal("texto claro no arquivo do cofre")
	}
	if st, _ := os.Stat(SessionPath(dir, sid)); st.Mode().Perm() != 0o600 {
		t.Fatalf("permissão %v", st.Mode().Perm())
	}
	pts := openAll(t, dir, sid, r)
	var r0, r1 Record
	if len(pts) != 2 || json.Unmarshal(pts[0], &r0) != nil || json.Unmarshal(pts[1], &r1) != nil {
		t.Fatalf("%d registros", len(pts))
	}
	if string(r0.ReqBody) != "user=admin&pass=' or 1=1--" || r0.Target != "/v1/customers/123?debug=true" || r0.Status == 0 ||
		!r1.ReqTruncated || len(r1.ReqBody) != 32 {
		t.Fatalf("registros %+v %+v", r0, r1)
	}
	h, recs, _ := ReadSession(SessionPath(dir, sid))
	hdr, _ := ParseHeader(h)
	if VerifyChain(hdr, recs) != "ok" {
		t.Fatal("cadeia íntegra não confere")
	}
	recs[0] = strings.Replace(recs[0], `"seq":1`, `"seq":1 `, 1)
	if VerifyChain(hdr, recs) != "chain" {
		t.Fatal("alteração não detectada")
	}
}

// BK-EV01, ST-413: tetos por sessão e total.
func TestCeilings(t *testing.T) {
	dir := t.TempDir()
	v, _ := New(Config{Dir: dir, Keyring: ring(t), MaxSessionRecords: 2, MaxBytes: 1 << 20})
	for i := 0; i < 4; i++ {
		_ = v.Record(sid, Record{Method: "GET", Target: "/x"})
	}
	if pts := openAll(t, dir, sid, ring(t)); len(pts) != 2 || v.Capacity != 2 {
		t.Fatalf("%d registros, %d recusados", len(pts), v.Capacity)
	}
	v2, _ := New(Config{Dir: t.TempDir(), Keyring: ring(t), MaxBytes: 300})
	if err := v2.Record(sid, Record{Method: "GET", Target: "/x", ReqBody: bytes.Repeat([]byte("x"), 400)}); err == nil {
		t.Fatal("passou do teto total")
	}
	if err := v.Record("../../etc/passwd-xxxxxxxx", Record{}); err == nil {
		t.Fatal("id de sessão vira caminho")
	}
}

// BK-EV06, ST-415: sessão sai depois da retenção; as recentes ficam.
func TestPurgeAfterRetention(t *testing.T) {
	dir := t.TempDir()
	v, _ := New(Config{Dir: dir, Keyring: ring(t)})
	other := "b3RoZXItc2Vzc2lvbi0wMg"
	_ = v.Record(sid, Record{Method: "GET", Target: "/x"})
	_ = v.Record(other, Record{Method: "GET", Target: "/y"})
	old := time.Now().Add(-91 * 24 * time.Hour)
	if err := os.Chtimes(SessionPath(dir, sid), old, old); err != nil {
		t.Fatal(err)
	}
	removed, err := Purge(dir, time.Now(), DefaultRetentionDays*24*time.Hour)
	if err != nil || len(removed) != 1 || removed[0] != sid {
		t.Fatalf("removidas %v %v", removed, err)
	}
	if ids, _ := Sessions(dir); len(ids) != 1 || ids[0] != other {
		t.Fatalf("ficaram %v", ids)
	}
}

// BK-EV04: concessão a si mesmo, longa demais ou com nome inválido é recusada na criação.
func TestNewGrant(t *testing.T) {
	now := time.Now()
	if _, err := NewGrant("g", "ana", "ana", sid, "x", now, time.Hour); err == nil {
		t.Fatal("concedeu a si mesmo")
	}
	if _, err := NewGrant("g", "ana", "bruno", sid, "x", now, 9*time.Hour); err == nil {
		t.Fatal("mais de 8 horas")
	}
	if _, err := NewGrant("g", "ana", "bruno", "../x", "x", now, time.Hour); err == nil {
		t.Fatal("sessão inválida")
	}
	g, err := NewGrant("g", "ana", "bruno", "*", "investigação", now, 8*time.Hour)
	if err != nil || g.Check("ana", sid, now.Add(time.Hour)) != "ok" {
		t.Fatalf("%v %+v", err, g)
	}
}

// BK-EV07, ST-414: o resumo não tem corpo; cada candidato é block_route em monitor e compila no guard.
func TestSummaryAndCandidates(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "java", "guard", "src", "test", "resources", "orders.guard.json"))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := guard.CompileContracts(b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	recs := []Record{
		{At: now, Method: "POST", Target: "/orders", ReqHeaders: [][2]string{{"content-type", "application/json"}, {"authorization", "Bearer x"}},
			ReqBody: []byte(`{"sku":"ABC-1234","quantity":1,"note":"x' OR 1=1 --"}`), Status: 200},
		{At: now.Add(time.Second), Method: "POST", Target: "/orders", ReqBody: []byte(`{}`), Status: 400},
		{At: now.Add(2 * time.Second), Method: "GET", Target: "/.env?x=1", Status: 404},
	}
	var pts [][]byte
	for _, r := range recs {
		p, _ := json.Marshal(r)
		pts = append(pts, p)
	}
	s, got := Summarize(sid, pts)
	sb, _ := json.Marshal(s)
	if s.Requests != 3 || s.Methods["POST"] != 2 || len(s.Templates) != 2 || s.Templates[0].Template != "/orders" || strings.Contains(string(sb), "OR 1=1") {
		t.Fatalf("resumo %s", sb)
	}
	cands, err := Candidates(sid, got, cs, now)
	if err != nil || len(cands) != 1 {
		t.Fatalf("candidatos %d %v", len(cands), err)
	}
	if !strings.Contains(string(cands[0]), `"action":"block_route"`) || !strings.Contains(string(cands[0]), `"mode":"monitor"`) ||
		strings.Contains(string(cands[0]), "Bearer") {
		t.Fatalf("candidato %s", cands[0])
	}
	if _, err := guard.CompilePatch(cands[0], cs); err != nil {
		t.Fatal(err)
	}
}
