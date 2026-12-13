// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package panel

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

type rec struct {
	mu  sync.Mutex
	evs []telemetry.Raw
}

func (r *rec) emit(e telemetry.Raw) {
	r.mu.Lock()
	r.evs = append(r.evs, e)
	r.mu.Unlock()
}

func (r *rec) last() telemetry.Raw {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.evs[len(r.evs)-1]
}

func (r *rec) types() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var s []string
	for _, e := range r.evs {
		s = append(s, e.Type)
	}
	return strings.Join(s, ",")
}

type fixture struct {
	h       http.Handler
	ev      *rec
	store   *Store
	applied [][]syslog.Destination
	probes  []string
	tests   []string
	clock   time.Time
}

func newFixture(t *testing.T, allowed []string) *fixture {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "siem.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{ev: &rec{}, store: st, clock: time.Unix(1_800_000_000, 0)}
	f.h = Handler(Options{Store: st, Emit: f.ev.emit, Lab: true, AllowedHosts: allowed,
		Actor: func(r *http.Request) (string, error) {
			if a := r.Header.Get("X-Test-Actor"); a != "" {
				return a, nil
			}
			return "", errors.New("no client certificate")
		},
		Apply: func(d []syslog.Destination) { f.applied = append(f.applied, d) },
		Probe: func(d syslog.Destination) error { f.probes = append(f.probes, d.ID); return nil },
		Test:  func(id string) error { f.tests = append(f.tests, id); return nil },
		Clock: func() time.Time { return f.clock }})
	return f
}

func (f *fixture) do(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-Test-Actor", "CN=op1,O=Example")
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			r.Header.Del(hdr[i])
		} else {
			r.Header.Set(hdr[i], hdr[i+1])
		}
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func code(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var v struct {
		Errors []syslog.Problem `json:"errors"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Errors) == 0 {
		return ""
	}
	return v.Errors[0].Code
}

const tlsDest = `{"id":"splunk","enabled":true,"transport":"tls","host":"siem.example.com","port":6514,"format":"json"}`

// TT-15
func TestCRUDWithVersionsAndAudit(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/v1/siem/destinations", tlsDest)
	if w.Code != 201 || w.Header().Get("ETag") != `"1"` {
		t.Fatalf("create: %d %s %s", w.Code, w.Header().Get("ETag"), w.Body)
	}
	ev := f.ev.last()
	if ev.Type != "panel.siem_destination_changed" || ev.Attrs["op"] != "create" || ev.Attrs["actor"] != "CN=op1,O=Example" ||
		ev.Attrs["destination"] != "splunk" || ev.Attrs["after"] == "" {
		t.Fatalf("auditoria do create: %+v", ev)
	}
	if len(f.applied) != 1 || len(f.applied[0]) != 1 {
		t.Fatalf("aplicação: %v", f.applied)
	}
	if w := f.do("POST", "/v1/siem/destinations", tlsDest); w.Code != 409 || code(t, w) != "siem.EXISTS" {
		t.Fatalf("duplicado: %d %s", w.Code, w.Body)
	}
	w = f.do("GET", "/v1/siem/destinations/splunk", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"version":1`) {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	upd := strings.Replace(tlsDest, `"port":6514`, `"port":6515`, 1)
	if w := f.do("PUT", "/v1/siem/destinations/splunk", upd); w.Code != 428 {
		t.Fatalf("PUT sem If-Match: %d", w.Code)
	}
	if w := f.do("PUT", "/v1/siem/destinations/splunk", upd, "If-Match", `"7"`); w.Code != 412 {
		t.Fatalf("PUT com versão velha: %d", w.Code)
	}
	if f.ev.last().Type != "panel.siem_change_refused" {
		t.Fatalf("recusa auditada: %s", f.ev.types())
	}
	w = f.do("PUT", "/v1/siem/destinations/splunk", upd, "If-Match", `"1"`)
	if w.Code != 200 || w.Header().Get("ETag") != `"2"` {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	if ev := f.ev.last(); ev.Attrs["op"] != "replace" || ev.Attrs["fields"] != "port" || ev.Attrs["before"] == ev.Attrs["after"] {
		t.Fatalf("auditoria do replace: %+v", ev.Attrs)
	}
	if w := f.do("PUT", "/v1/siem/destinations/splunk", strings.Replace(upd, `"id":"splunk"`, `"id":"other"`, 1), "If-Match", `"2"`); w.Code != 422 {
		t.Fatalf("id diferente do caminho: %d", w.Code)
	}
	if w := f.do("DELETE", "/v1/siem/destinations/splunk", "", "If-Match", `"2"`); w.Code != 204 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	ev = f.ev.last()
	if ev.Attrs["op"] != "delete" || ev.Level != "warning" {
		t.Fatalf("delete é warning: %+v", ev)
	}
	if w := f.do("GET", "/v1/siem/destinations/splunk", ""); w.Code != 404 {
		t.Fatalf("depois do delete: %d", w.Code)
	}
	// persistência
	st2, err := OpenStore(f.store.path)
	if err != nil || len(st2.List()) != 0 {
		t.Fatalf("persistido: %v %v", st2.List(), err)
	}
}

// TT-15: JSON estrito, campo desconhecido, segredo em linha, sem autor.
func TestStrictInputAndInlineSecrets(t *testing.T) {
	f := newFixture(t, nil)
	for body, want := range map[string]string{
		`{"id":"a","host":"h.example.com","port":1,"extra":1}`:                             "siem.UNKNOWN_FIELD",
		`{"id":"a","id":"b","host":"h.example.com","port":1}`:                              "siem.JSON",
		`{"id":"a","host":"h.example.com","port":"6514"}`:                                  "siem.TYPE",
		`{"id":"a","host":"h.example.com","port":6514,"ca_ref":"-----BEGIN CERTIFICATE-"}`: "siem.INLINE_SECRET",
		`{"id":"a","host":"h.example.com","port":6514,"transport":"udp"}`:                  "siem.PLAINTEXT_NOT_ALLOWED",
		`[1]`: "siem.JSON",
	} {
		w := f.do("POST", "/v1/siem/destinations", body)
		if w.Code != 422 || code(t, w) != want {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "BEGIN") {
			t.Fatal("erro ecoou o valor")
		}
	}
	big := `{"id":"a","name":"` + strings.Repeat("x", 70000) + `"}`
	if w := f.do("POST", "/v1/siem/destinations", big); w.Code != 413 {
		t.Fatalf("corpo grande: %d", w.Code)
	}
	if w := f.do("POST", "/v1/siem/destinations", tlsDest, "X-Test-Actor", ""); w.Code != 401 {
		t.Fatalf("sem autor: %d", w.Code)
	}
	if w := f.do("PATCH", "/v1/siem/destinations/a", "{}"); w.Code != 405 {
		t.Fatalf("método: %d", w.Code)
	}
}

// TT-16, BK-T65
func TestPlaintextAndAuditOffAlerts(t *testing.T) {
	f := newFixture(t, nil)
	f.do("POST", "/v1/siem/destinations", tlsDest)
	w := f.do("POST", "/v1/siem/destinations", `{"id":"udp1","enabled":true,"transport":"udp","allow_plaintext":true,"host":"10.0.0.5","port":514,"sources":["waf"]}`)
	if w.Code != 201 || !strings.Contains(w.Body.String(), `"alerts":["plaintext_transport"]`) {
		t.Fatalf("alerta de texto claro: %d %s", w.Code, w.Body)
	}
	if ev := f.ev.last(); ev.Level != "warning" {
		t.Fatalf("mudança para texto claro é warning: %+v", ev)
	}
	w = f.do("GET", "/v1/siem/destinations", "")
	if !strings.Contains(w.Body.String(), "plaintext_transport") {
		t.Fatalf("lista sem alerta: %s", w.Body)
	}
	// tirar audit do único destino que recebe auditoria
	noAudit := strings.Replace(tlsDest, `"format":"json"`, `"format":"json","sources":["gate"]`, 1)
	w = f.do("PUT", "/v1/siem/destinations/splunk", noAudit, "If-Match", `"1"`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "audit_export_off") {
		t.Fatalf("alerta de auditoria desligada: %d %s", w.Code, w.Body)
	}
	if ev := f.ev.last(); ev.Level != "warning" {
		t.Fatalf("auditoria desligada é warning: %+v", ev)
	}
}

// TT-16, BK-T66
func TestValidateAndTestLimitedToAllowedHostsAndRate(t *testing.T) {
	f := newFixture(t, []string{".siem.example.com", "10.0.0.5"})
	if w := f.do("POST", "/v1/siem/destinations", tlsDest); w.Code != 422 || code(t, w) != "siem.HOST_NOT_ALLOWED" {
		t.Fatalf("host fora da lista: %d %s", w.Code, w.Body)
	}
	ok := strings.Replace(tlsDest, `"siem.example.com"`, `"a.siem.example.com"`, 1)
	if w := f.do("POST", "/v1/siem/destinations", ok); w.Code != 201 {
		t.Fatalf("host na lista: %d %s", w.Code, w.Body)
	}
	if w := f.do("POST", "/v1/siem/destinations/splunk/validate", ""); w.Code != 200 || len(f.probes) != 1 {
		t.Fatalf("validate: %d %s", w.Code, w.Body)
	}
	if w := f.do("POST", "/v1/siem/destinations/splunk/test", ""); w.Code != 429 {
		t.Fatalf("segunda chamada no mesmo segundo: %d", w.Code)
	}
	f.clock = f.clock.Add(2 * time.Second)
	if w := f.do("POST", "/v1/siem/destinations/splunk/test", ""); w.Code != 202 || len(f.tests) != 1 {
		t.Fatalf("test: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(f.ev.types(), "panel.siem_test") {
		t.Fatalf("validate e test auditados: %s", f.ev.types())
	}
	if w := f.do("POST", "/v1/siem/destinations/nope/test", ""); w.Code != 404 {
		t.Fatalf("destino inexistente: %d", w.Code)
	}
}

func TestTooManyDestinations(t *testing.T) {
	f := newFixture(t, nil)
	for i := 0; i < syslog.MaxDestinations; i++ {
		b := strings.Replace(tlsDest, `"id":"splunk"`, `"id":"d`+string(rune('a'+i))+`"`, 1)
		if w := f.do("POST", "/v1/siem/destinations", b); w.Code != 201 {
			t.Fatalf("%d: %d %s", i, w.Code, w.Body)
		}
	}
	if w := f.do("POST", "/v1/siem/destinations", tlsDest); w.Code != 409 || code(t, w) != "siem.TOO_MANY" {
		t.Fatalf("17º destino: %d %s", w.Code, w.Body)
	}
}

// S-0019: a troca vale com a credencial do painel (uma assinatura), mas o evento vai aos destinos antigos antes.
func TestChangeEventIsAnnouncedBeforeApply(t *testing.T) {
	f := newFixture(t, nil)
	var order []string
	f.h = Handler(Options{Store: f.store, Lab: true,
		Actor:    func(*http.Request) (string, error) { return "CN=op1", nil },
		Emit:     func(r telemetry.Raw) { order = append(order, "emit:"+r.Type) },
		Announce: func(r telemetry.Raw) bool { order = append(order, "announce:"+r.Type); return true },
		Apply:    func([]syslog.Destination) { order = append(order, "apply") }})
	f.do("POST", "/v1/siem/destinations", tlsDest)
	if strings.Join(order, ",") != "announce:panel.siem_destination_changed,apply" {
		t.Fatalf("ordem: %v", order)
	}
}

// Pause and resume switch a destination off and on without resending it:
// If-Match required, announced to the destinations and audited like any change.
func TestPauseAndResume(t *testing.T) {
	f := newFixture(t, nil)
	if w := f.do("POST", "/v1/siem/destinations", tlsDest); w.Code != 201 {
		t.Fatalf("create %d", w.Code)
	}
	if w := f.do("POST", "/v1/siem/destinations/splunk/pause", ""); w.Code != 428 {
		t.Fatalf("pause without If-Match: %d", w.Code)
	}
	w := f.do("POST", "/v1/siem/destinations/splunk/pause", "", "If-Match", `"1"`)
	if w.Code != 200 || w.Header().Get("ETag") != `"2"` || !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatalf("pause: %d %s", w.Code, w.Body)
	}
	if ev := f.ev.last(); ev.Attrs["op"] != "pause" || ev.Attrs["fields"] != "enabled" {
		t.Fatalf("pause audit %+v", ev.Attrs)
	}
	if n := len(f.applied); n != 2 || f.applied[1][0].Enabled {
		t.Fatalf("applied %+v", f.applied)
	}
	if w := f.do("POST", "/v1/siem/destinations/splunk/resume", "", "If-Match", `"1"`); w.Code != 412 {
		t.Fatalf("stale resume: %d", w.Code)
	}
	w = f.do("POST", "/v1/siem/destinations/splunk/resume", "", "If-Match", `"2"`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":true`) || f.ev.last().Attrs["op"] != "resume" {
		t.Fatalf("resume: %d %s", w.Code, w.Body)
	}
	if w := f.do("POST", "/v1/siem/destinations/ghost/pause", "", "If-Match", `"1"`); w.Code != 404 {
		t.Fatalf("unknown: %d", w.Code)
	}
}

// The console calls the panel with its own client certificate and names the
// operator who acted; the trail records both (BK-T64).
func TestActorDelegatedByTrustedClient(t *testing.T) {
	actor := ActorDelegatedBy([]string{"possessio-console"})
	req := func(cn, hdr string) *http.Request {
		r := httptest.NewRequest("GET", "/v1/siem/destinations", nil)
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: cn}}}}}
		if hdr != "" {
			r.Header.Set(DelegatedActorHeader, hdr)
		}
		return r
	}
	if a, err := actor(req("possessio-console", "operador")); err != nil || a != "CN=possessio-console via operador" {
		t.Fatalf("delegated: %q %v", a, err)
	}
	if a, _ := actor(req("other-client", "operador")); a != "CN=other-client" {
		t.Fatalf("untrusted client named an operator: %q", a)
	}
	if _, err := actor(req("possessio-console", "bad name\n")); err == nil {
		t.Fatal("malformed operator accepted")
	}
	if a, _ := actor(req("possessio-console", "")); a != "CN=possessio-console" {
		t.Fatalf("no header: %q", a)
	}
	if _, err := actor(httptest.NewRequest("GET", "/", nil)); err == nil {
		t.Fatal("no certificate accepted")
	}
}
