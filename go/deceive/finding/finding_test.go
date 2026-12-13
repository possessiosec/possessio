// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package finding

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/deceive"
)

func sqli(session string) Session {
	return Session{ID: session, Reason: deceive.JTIReplay, Requests: []Request{{
		Method: "POST", Target: "/orders",
		Headers: [][2]string{{"Content-Type", "application/json"}, {"Authorization", "DPoP abc.def.ghi"}, {"DPoP", "x"}, {"Cookie", "s=1"}},
		Body:    []byte(`{"sku":"ABC-1234","note":"x' OR 1=1 --"}`),
	}}}
}

type pentest struct {
	Format   string `json:"format"`
	Findings []struct {
		Reference string `json:"reference"`
		Expected  string `json:"expected"`
		Request   struct {
			Method  string      `json:"method"`
			Target  string      `json:"target"`
			Headers [][2]string `json:"headers"`
			Body    string      `json:"body"`
		} `json:"request"`
	} `json:"findings"`
}

func decode(t *testing.T, b []byte) pentest {
	t.Helper()
	var p pentest
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return p
}

// BK-V43: uma sessão sozinha não vira regra; a mesma forma em sessões distintas vira um achado.
func TestOneSessionAloneNeverBecomesAFinding(t *testing.T) { // ST-461
	c := NewCollector(Options{})
	if err := c.Add(sqli("p1:a")); err != nil {
		t.Fatal(err)
	}
	out, rep := c.Pentest()
	if p := decode(t, out); len(p.Findings) != 0 || rep.BelowThreshold != 1 {
		t.Fatalf("one session produced findings: %+v %+v", p, rep)
	}
	_ = c.Add(sqli("p1:a")) // a mesma sessão de novo não conta duas vezes
	if _, rep = c.Pentest(); rep.Emitted != 0 {
		t.Fatalf("same session counted twice: %+v", rep)
	}
	_ = c.Add(sqli("p1:b"))
	out, rep = c.Pentest()
	p := decode(t, out)
	if p.Format != "possessio-pentest/1" || len(p.Findings) != 1 || rep.Emitted != 1 {
		t.Fatalf("want one finding, got %+v %+v", p, rep)
	}
	f := p.Findings[0]
	if f.Expected != "refuse" || f.Request.Method != "POST" || f.Request.Target != "/orders" || !strings.Contains(f.Request.Body, "OR 1=1") {
		t.Fatalf("bad finding %+v", f)
	}
	if !strings.HasPrefix(f.Reference, "deceive:JTI_REPLAY:") {
		t.Fatalf("reference %q", f.Reference)
	}
}

// BK-V44: credenciais e cabeçalhos de identidade nunca saem no achado.
func TestCredentialHeadersAreRemoved(t *testing.T) { // ST-462
	c := NewCollector(Options{MinSessions: 1})
	_ = c.Add(sqli("p1:a"))
	out, _ := c.Pentest()
	for _, banned := range []string{"Authorization", "DPoP", "Cookie", "abc.def.ghi", "s=1"} {
		if strings.Contains(string(out), banned) {
			t.Fatalf("%q leaked: %s", banned, out)
		}
	}
	if !strings.Contains(string(out), "Content-Type") {
		t.Fatalf("harmless header dropped: %s", out)
	}
}

// BK-V44: requisição com cara de segredo (token, PEM, senha em formulário) é descartada e contada.
func TestSecretLookingRequestsAreDropped(t *testing.T) { // ST-462
	c := NewCollector(Options{MinSessions: 1})
	bodies := []string{
		`{"t":"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"}`,
		"-----BEGIN PRIVATE KEY-----",
		"user=a&password=hunter2",
	}
	for i, b := range bodies {
		_ = c.Add(Session{ID: "p1:" + string(rune('a'+i)), Reason: deceive.CanaryUsed, Requests: []Request{{Method: "POST", Target: "/login", Body: []byte(b)}}})
	}
	_ = c.Add(Session{ID: "p1:z", Reason: deceive.CanaryUsed, Requests: []Request{{Method: "GET", Target: "/a?access_token=abcdefgh"}}})
	out, rep := c.Pentest()
	if p := decode(t, out); len(p.Findings) != 0 || rep.DroppedSecret != 4 {
		t.Fatalf("secrets kept: %s %+v", out, rep)
	}
}

// BK-V43: só sessões desviadas por sinal de alta confiança alimentam a fábrica.
func TestOnlyHighConfidenceReasonsAreAccepted(t *testing.T) {
	c := NewCollector(Options{})
	for _, o := range []deceive.Outcome{deceive.Valid, deceive.ExpiredToken, deceive.ClockSkew, deceive.OtherRefusal} {
		s := sqli("p1:x")
		s.Reason = o
		if err := c.Add(s); err == nil {
			t.Fatalf("%v accepted", o)
		}
	}
	if err := c.Add(Session{ID: "", Reason: deceive.JTIReplay}); err == nil {
		t.Fatal("empty session id accepted")
	}
}

// BK-V43: uma sessão não inunda a fábrica; corpo acima do limite é descartado.
func TestPerSessionCapAndBodyLimit(t *testing.T) { // ST-463
	c := NewCollector(Options{MinSessions: 1, MaxPerSession: 3, MaxBody: 16})
	s := Session{ID: "p1:a", Reason: deceive.UnknownRoute}
	for i := 0; i < 10; i++ {
		s.Requests = append(s.Requests, Request{Method: "GET", Target: "/probe/" + string(rune('a'+i))})
	}
	s.Requests = append(s.Requests, Request{Method: "POST", Target: "/big", Body: []byte(strings.Repeat("x", 17))})
	_ = c.Add(s)
	out, rep := c.Pentest()
	if p := decode(t, out); len(p.Findings) != 3 || rep.DroppedPerSessionCap != 7 || rep.DroppedSize != 1 {
		t.Fatalf("cap not applied: %d findings %+v", len(p.Findings), rep)
	}
}

// A forma ignora valores: o mesmo ataque com payloads diferentes em duas sessões conta como uma forma.
func TestShapeIgnoresValuesButNotFieldNames(t *testing.T) {
	c := NewCollector(Options{})
	a := sqli("p1:a")
	b := sqli("p1:b")
	b.Requests[0].Body = []byte(`{"note":"1; DROP TABLE x","sku":"Z-1"}`)
	other := sqli("p1:c")
	other.Requests[0].Body = []byte(`{"sku":"A","admin":true}`)
	for _, s := range []Session{a, b, other} {
		_ = c.Add(s)
	}
	out, rep := c.Pentest()
	if p := decode(t, out); len(p.Findings) != 1 || rep.Shapes != 2 {
		t.Fatalf("shapes: %s %+v", out, rep)
	}
}

// Saída determinística: a mesma entrada em outra ordem gera os mesmos bytes (revisão e assinatura).
func TestOutputIsDeterministic(t *testing.T) {
	x, y := NewCollector(Options{}), NewCollector(Options{})
	ss := []Session{sqli("p1:a"), sqli("p1:b"), sqli("p1:c")}
	ss[2].Requests[0].Body = []byte(`{"note":"zzz","sku":"Q"}`)
	for i := range ss {
		_ = x.Add(ss[i])
		_ = y.Add(ss[len(ss)-1-i])
	}
	ox, _ := x.Pentest()
	oy, _ := y.Pentest()
	if string(ox) != string(oy) {
		t.Fatalf("not deterministic:\n%s\n%s", ox, oy)
	}
}

// Amostra compartilhada (spec/contract/deceive-finding-sample.json): o leitor de achados das ferramentas de
// autoria do guard precisa aceitar exatamente o que este pacote produz. Regenerar:
//
//	FINDING_WRITE_SAMPLE=1 go test ./deceive/finding -run TestSharedSample
const samplePath = "../../../spec/contract/deceive-finding-sample.json"

func TestSharedSample(t *testing.T) {
	c := NewCollector(Options{})
	a, b := sqli("p1:a"), sqli("p1:b")
	b.Requests[0].Body = []byte(`{"note":"1; DROP TABLE orders","sku":"Z-1"}`)
	_ = c.Add(a)
	_ = c.Add(b)
	_ = c.Add(Session{ID: "p1:c", Reason: deceive.UnknownRoute, Requests: []Request{{Method: "GET", Target: "/.env"}}})
	out, _ := c.Pentest()
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, out, "", "  "); err != nil {
		t.Fatal(err)
	}
	pretty.WriteByte('\n')
	if os.Getenv("FINDING_WRITE_SAMPLE") == "1" {
		if err := os.WriteFile(samplePath, pretty.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pretty.Bytes()) {
		t.Fatalf("sample drifted; regenerate with FINDING_WRITE_SAMPLE=1:\n%s", pretty.String())
	}
}

// Corpo do atacante só é lido pelo parser estrito: chave duplicada não é JSON e vira forma opaca, separada.
func TestAmbiguousJSONBodyIsOpaque(t *testing.T) {
	c := NewCollector(Options{MinSessions: 1})
	a := sqli("p1:a")
	b := sqli("p1:b")
	b.Requests[0].Body = []byte(`{"sku":"A","sku":"B","note":"x"}`)
	_ = c.Add(a)
	_ = c.Add(b)
	if _, rep := c.Pentest(); rep.Shapes != 2 {
		t.Fatalf("duplicate keys merged with the strict shape: %+v", rep)
	}
}
