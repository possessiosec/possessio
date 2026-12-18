// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ssfrecv

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type alarmLog []string

func (a *alarmLog) add(kind string, on bool, _ string) {
	s := kind + "-off"
	if on {
		s = kind + "-on"
	}
	*a = append(*a, s)
}

// BK-RV13, ST-899: stream parado abre o alarme uma vez, e um SET aceito o fecha.
func TestMonitorSilence(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var al alarmLog
	m := &Monitor{Clock: func() time.Time { return now }, Silence: time.Hour, Alarm: al.add}
	m.Tick()
	now = now.Add(59 * time.Minute)
	m.Tick()
	if len(al) != 0 {
		t.Fatalf("alarme antes do limite: %v", al)
	}
	now = now.Add(2 * time.Minute)
	m.Tick()
	m.Tick()
	if strings.Join(al, ",") != "silence-on" {
		t.Fatalf("silêncio deveria abrir uma vez: %v", al)
	}
	m.Seen(Outcome{JTI: "a"})
	m.Tick()
	if strings.Join(al, ",") != "silence-on,silence-off" {
		t.Fatalf("SET aceito deveria fechar: %v", al)
	}
}

// BK-RV14, ST-899: o transmissor que não devolve o state alarma; o que devolve fecha; pedido recusado alarma.
func TestMonitorVerification(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var al alarmLog
	var asked []string
	fail := false
	m := &Monitor{Clock: func() time.Time { return now }, Interval: time.Hour, Alarm: al.add,
		Request: func(s string) error {
			if fail {
				return errors.New("down")
			}
			asked = append(asked, s)
			return nil
		}}
	m.Tick() // pede
	if len(asked) != 1 || len(asked[0]) < 20 {
		t.Fatalf("primeiro pedido: %v", asked)
	}
	now = now.Add(time.Hour)
	m.Tick() // não voltou: alarma e pede de novo
	if strings.Join(al, ",") != "verification-on" || len(asked) != 2 || asked[0] == asked[1] {
		t.Fatalf("state não ecoado: %v %v", al, asked)
	}
	m.Seen(Outcome{State: "outro"})
	now = now.Add(time.Minute)
	m.Tick()
	if len(al) != 1 {
		t.Fatalf("state errado não fecha: %v", al)
	}
	m.Seen(Outcome{State: asked[1]})
	now = now.Add(time.Minute)
	m.Tick()
	if strings.Join(al, ",") != "verification-on,verification-off" {
		t.Fatalf("state ecoado fecha: %v", al)
	}
	fail = true
	now = now.Add(time.Hour)
	m.Tick()
	now = now.Add(time.Minute)
	m.Tick() // pedido falhou: continua aberto, não fecha por engano
	if strings.Join(al, ",") != "verification-on,verification-off,verification-on" {
		t.Fatalf("pedido recusado alarma e não fecha sozinho: %v", al)
	}
}

func TestVerificationRequester(t *testing.T) {
	var got, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 512)
		n, _ := r.Body.Read(b)
		got, auth = string(b[:n]), r.Header.Get("authorization")
		w.WriteHeader(204)
	}))
	defer srv.Close()
	req := VerificationRequester(srv.URL, "st-1", func() (string, error) { return "tok", nil }, srv.Client())
	if err := req("abc"); err != nil {
		t.Fatal(err)
	}
	if got != `{"stream_id":"st-1","state":"abc"}` || auth != "Bearer tok" {
		t.Fatalf("pedido: %s %s", got, auth)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }))
	defer bad.Close()
	if err := VerificationRequester(bad.URL, "st-1", func() (string, error) { return "tok", nil }, bad.Client())("x"); err == nil {
		t.Fatal("401 deveria ser erro")
	}
}

// BK-RV13, BK-RV14: configuração da verificação e padrão do silêncio.
func TestParseConfigMonitor(t *testing.T) {
	base := `"issuer":"https://idp","audience":"gate","jwksUri":"https://idp/jwks","delivery":"urn:ietf:rfc:8935"`
	f, err := ParseConfig(`{` + base + `,"verification":{"endpoint":"https://idp/verify","streamId":"s","tokenFile":"/t","intervalSeconds":600}}`)
	if err != nil || f.Verification == nil || f.Verification.IntervalSeconds != 600 || f.SilenceAlarmSeconds != 1200 {
		t.Fatalf("verificação: %+v %v", f, err)
	}
	f, err = ParseConfig(`{` + base + `,"silenceAlarmSeconds":3600}`)
	if err != nil || f.SilenceAlarmSeconds != 3600 || f.Verification != nil {
		t.Fatalf("silêncio: %+v %v", f, err)
	}
	for _, bad := range []string{
		`"verification":{"endpoint":"http://idp/verify","streamId":"s","tokenFile":"/t"}`,
		`"verification":{"endpoint":"https://idp/verify","tokenFile":"/t"}`,
		`"verification":{"endpoint":"https://idp/verify","streamId":"s","tokenFile":"/t","intervalSeconds":10}`,
		`"verification":"sim"`,
		`"silenceAlarmSeconds":-1`,
	} {
		if _, err := ParseConfig(`{` + base + `,` + bad + `}`); err == nil {
			t.Fatalf("deveria recusar %s", bad)
		}
	}
}

// o state do evento de verificação chega ao Outcome.
func TestVerificationEventState(t *testing.T) {
	fx := newFix(t)
	out, err := fx.r.Process(fx.set(SSF+"verification", map[string]any{"state": "xyz"}, map[string]any{"format": "opaque", "id": "stream-1"}, nil))
	if err != nil || out.State != "xyz" {
		t.Fatalf("state: %+v %v", out, err)
	}
}

// ST-899: SET repetido não fecha o alarme de silêncio; só um SET novo fecha.
func TestMonitorDuplicateDoesNotMaskSilence(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var al alarmLog
	m := &Monitor{Clock: func() time.Time { return now }, Silence: time.Hour, Alarm: al.add}
	m.Tick()
	now = now.Add(61 * time.Minute)
	m.Tick()
	m.Seen(Outcome{JTI: "velho", Duplicate: true})
	m.Tick()
	if strings.Join(al, ",") != "silence-on" {
		t.Fatalf("SET repetido fechou o silêncio: %v", al)
	}
	m.Seen(Outcome{JTI: "novo"})
	m.Tick()
	if strings.Join(al, ",") != "silence-on,silence-off" {
		t.Fatalf("SET novo deveria fechar: %v", al)
	}
}
