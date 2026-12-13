// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ssf

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/keys"
)

var t0 = time.Unix(1_800_000_000, 0)

func signer(t *testing.T) keys.Signer {
	t.Helper()
	s, err := keys.Open("generate", keys.Options{Lab: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func cfg(urls ...string) Config {
	c := Config{Issuer: "https://enroll.example.com", SubjectIssuer: "https://idp.example.com"}
	for _, u := range urls {
		c.Receivers = append(c.Receivers, Receiver{URL: u, Audience: "https://idp.example.com"})
	}
	return c
}

// decode confere a assinatura ES256 e devolve cabeçalho e corpo.
func decode(t *testing.T, s keys.Signer, jwt string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT: %q", jwt)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(s.Public(), h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("assinatura não confere")
	}
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	pb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	hm, err := jsonstrict.ParseObject(string(hb))
	if err != nil {
		t.Fatal(err)
	}
	pm, err := jsonstrict.ParseObject(string(pb))
	if err != nil {
		t.Fatal(err)
	}
	return hm, pm
}

// BK-SSF01, BK-SSF02; ST-830, ST-832
func TestSessionRevokedSET(t *testing.T) {
	s := signer(t)
	tr, err := New(cfg("https://idp.example.com/push"), s, func() time.Time { return t0 }, nil)
	if err != nil {
		t.Fatal(err)
	}
	set, err := tr.build(Event{Kind: SessionRevoked, Subject: "user-123"}, tr.cfg.Receivers[0])
	if err != nil {
		t.Fatal(err)
	}
	h, p := decode(t, s, set)
	if h["typ"] != "secevent+jwt" || h["alg"] != "ES256" || h["kid"] != s.KeyID() {
		t.Fatalf("cabeçalho %v", h)
	}
	if p["iss"] != "https://enroll.example.com" || p["aud"] != "https://idp.example.com" || p["iat"] != t0.Unix() || p["jti"] == "" {
		t.Fatalf("corpo %v", p)
	}
	if _, has := p["exp"]; has {
		t.Fatal("SET não leva exp (RFC 8417)")
	}
	sub := p["sub_id"].(map[string]any)
	if sub["format"] != "iss_sub" || sub["iss"] != "https://idp.example.com" || sub["sub"] != "user-123" {
		t.Fatalf("sub_id %v", sub)
	}
	ev := p["events"].(map[string]any)
	body, ok := ev["https://schemas.openid.net/secevent/caep/event-type/session-revoked"].(map[string]any)
	if !ok || len(ev) != 1 || body["event_timestamp"] != t0.Unix() || body["initiating_entity"] != "system" {
		t.Fatalf("events %v", ev)
	}
}

// BK-SSF02; ST-832
func TestCredentialChangeSETCarriesNoDeviceData(t *testing.T) {
	s := signer(t)
	tr, _ := New(cfg("https://idp.example.com/push"), s, func() time.Time { return t0 }, nil)
	set, _ := tr.build(Event{Kind: DeviceEnrolled, Subject: "user-123"}, tr.cfg.Receivers[0])
	_, p := decode(t, s, set)
	body := p["events"].(map[string]any)["https://schemas.openid.net/secevent/caep/event-type/credential-change"].(map[string]any)
	if body["change_type"] != "create" || body["credential_type"] != "x509" || body["initiating_entity"] != "user" {
		t.Fatalf("%v", body)
	}
	for _, k := range []string{"friendly_name", "x509_issuer", "x509_serial", "fido2_aaguid"} {
		if _, has := body[k]; has {
			t.Fatalf("campo %s com dado do aparelho", k)
		}
	}
}

// BK-SSF03
func TestNotifierMapsEnrollEvents(t *testing.T) {
	tr, _ := New(cfg("https://idp.example.com/push"), signer(t), func() time.Time { return t0 }, nil)
	tr.NewDevice("u1", "dev-1", []string{"dev-0"})
	tr.Revoked("u2", "dev-9", []string{"jkt"})
	tr.Revoked("", "dev-9", nil) // sem sujeito: nada sai
	got := tr.pending()
	if len(got) != 2 || got[0].Kind != DeviceEnrolled || got[0].Subject != "u1" || got[1].Kind != SessionRevoked || got[1].Subject != "u2" {
		t.Fatalf("%+v", got)
	}
}

// BK-SSF04; ST-833
func TestQueueDropsOldestAndCounts(t *testing.T) {
	c := cfg("https://idp.example.com/push")
	c.QueueSize = 2
	tr, _ := New(c, signer(t), func() time.Time { return t0 }, nil)
	for _, u := range []string{"a", "b", "c"} {
		tr.Revoked(u, "d", nil)
	}
	got := tr.pending()
	if len(got) != 2 || got[0].Subject != "b" || got[1].Subject != "c" || tr.Stats().Dropped != 1 {
		t.Fatalf("%+v %+v", got, tr.Stats())
	}
}

type sink struct {
	mu     sync.Mutex
	bodies []string
	auth   []string
	calls  atomic.Int32
	status func(n int32) int
}

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := s.calls.Add(1)
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies = append(s.bodies, string(b))
	s.auth = append(s.auth, r.Header.Get("authorization")+"|"+r.Header.Get("content-type"))
	s.mu.Unlock()
	w.WriteHeader(s.status(n))
}

// BK-SSF05; ST-834
func TestPushRetriesThenDelivers(t *testing.T) {
	sk := &sink{status: func(n int32) int {
		if n < 3 {
			return 503
		}
		return 202
	}}
	srv := httptest.NewTLSServer(sk)
	defer srv.Close()
	c := cfg(srv.URL + "/push")
	c.Receivers[0].Authorization = "Bearer abc"
	tr, _ := New(c, signer(t), time.Now, srv.Client())
	tr.backoff = func(int) time.Duration { return time.Millisecond }
	tr.Revoked("u1", "d", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tr.drain(ctx)
	if sk.calls.Load() != 3 || tr.Stats().Delivered != 1 || tr.Stats().Failed != 0 {
		t.Fatalf("%d %+v", sk.calls.Load(), tr.Stats())
	}
	if sk.auth[0] != "Bearer abc|application/secevent+jwt" {
		t.Fatalf("%q", sk.auth[0])
	}
}

// BK-SSF05; ST-834
func TestPushGivesUpOn400AndAfterMaxAttempts(t *testing.T) {
	for name, st := range map[string]int{"400": 400, "500": 500} {
		code := st
		sk := &sink{status: func(int32) int { return code }}
		srv := httptest.NewTLSServer(sk)
		tr, _ := New(cfg(srv.URL+"/push"), signer(t), time.Now, srv.Client())
		tr.backoff = func(int) time.Duration { return time.Millisecond }
		tr.Revoked("u1", "d", nil)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		tr.drain(ctx)
		cancel()
		srv.Close()
		want := int32(MaxAttempts)
		if code == 400 {
			want = 1
		}
		if sk.calls.Load() != want || tr.Stats().Failed != 1 {
			t.Fatalf("%s: %d chamadas, %+v", name, sk.calls.Load(), tr.Stats())
		}
	}
}

// BK-SSF05; ST-835
func TestPushDoesNotFollowRedirects(t *testing.T) {
	sk := &sink{status: func(int32) int { return 202 }}
	other := httptest.NewTLSServer(sk)
	defer other.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	tr, _ := New(cfg(redir.URL+"/push"), signer(t), time.Now, redir.Client())
	tr.backoff = func(int) time.Duration { return time.Millisecond }
	tr.Revoked("u1", "d", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tr.drain(ctx)
	if sk.calls.Load() != 0 || tr.Stats().Failed != 1 {
		t.Fatalf("seguiu o redirecionamento: %d %+v", sk.calls.Load(), tr.Stats())
	}
}

// BK-SSF06; ST-831
func TestParseConfig(t *testing.T) {
	c, err := ParseConfig(`{"issuer":"https://enroll.example.com","subjectIssuer":"https://idp.example.com","receivers":[{"url":"https://idp.example.com/ssf","audience":"https://idp.example.com"}]}`)
	if err != nil || len(c.Receivers) != 1 || c.QueueSize != 1000 {
		t.Fatalf("%+v %v", c, err)
	}
	for name, doc := range map[string]string{
		"http":        `{"issuer":"https://e.example.com","subjectIssuer":"https://i.example.com","receivers":[{"url":"http://i.example.com/ssf","audience":"a"}]}`,
		"sem destino": `{"issuer":"https://e.example.com","subjectIssuer":"https://i.example.com","receivers":[]}`,
		"sem emissor": `{"subjectIssuer":"https://i.example.com","receivers":[{"url":"https://i.example.com/ssf","audience":"a"}]}`,
		"campo duplo": `{"issuer":"https://e.example.com","issuer":"https://x.example.com","subjectIssuer":"https://i.example.com","receivers":[{"url":"https://i.example.com/ssf","audience":"a"}]}`,
		"fila enorme": `{"issuer":"https://e.example.com","subjectIssuer":"https://i.example.com","queueSize":10000000,"receivers":[{"url":"https://i.example.com/ssf","audience":"a"}]}`,
		"com usuário": `{"issuer":"https://e.example.com","subjectIssuer":"https://i.example.com","receivers":[{"url":"https://usuario@i.example.com/ssf","audience":"a"}]}`,
	} {
		if _, err := ParseConfig(doc); err == nil {
			t.Fatalf("%s: aceitou", name)
		}
	}
}

// BK-SSF07
func TestMetadataAndJWKS(t *testing.T) {
	s := signer(t)
	tr, _ := New(cfg("https://idp.example.com/push"), s, time.Now, nil)
	rec := httptest.NewRecorder()
	tr.Handler().ServeHTTP(rec, httptest.NewRequest("GET", WellKnown, nil))
	m, err := jsonstrict.ParseObject(rec.Body.String())
	if err != nil || m["issuer"] != "https://enroll.example.com" || m["jwks_uri"] != "https://enroll.example.com"+JWKSPath {
		t.Fatalf("%v %s", err, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tr.Handler().ServeHTTP(rec, httptest.NewRequest("GET", JWKSPath, nil))
	j, err := jsonstrict.ParseObject(rec.Body.String())
	if err != nil || len(j["keys"].([]any)) != 1 || strings.Contains(rec.Body.String(), `"d"`) {
		t.Fatalf("%v %s", err, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tr.Handler().ServeHTTP(rec, httptest.NewRequest("POST", WellKnown, nil))
	if rec.Code != 405 {
		t.Fatalf("POST: %d", rec.Code)
	}
}

// BK-SSF01; ST-836
func TestEachSETHasItsOwnJTI(t *testing.T) {
	s := signer(t)
	tr, _ := New(cfg("https://idp.example.com/push"), s, func() time.Time { return t0 }, nil)
	a, _ := tr.build(Event{Kind: SessionRevoked, Subject: "u"}, tr.cfg.Receivers[0])
	b, _ := tr.build(Event{Kind: SessionRevoked, Subject: "u"}, tr.cfg.Receivers[0])
	_, pa := decode(t, s, a)
	_, pb := decode(t, s, b)
	if pa["jti"] == pb["jti"] {
		t.Fatal("jti repetido")
	}
}
