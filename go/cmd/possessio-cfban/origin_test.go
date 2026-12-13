// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const zone = "0123456789abcdef0123456789abcdef"

// aopAPI is a small per-hostname Authenticated Origin Pulls API: certificates and name bindings.
type aopAPI struct {
	mu    sync.Mutex
	certs map[string]map[string]any
	hosts map[string]map[string]any
	urls  []string
	n     int
}

func (a *aopAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.urls = append(a.urls, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
	out := func(code int, res any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": code == 200, "errors": []any{}, "result": res})
	}
	base := "/zones/" + zone + "/origin_tls_client_auth/hostnames"
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == "POST" && r.URL.Path == base+"/certificates":
		var in struct{ Certificate string }
		_ = json.Unmarshal(body, &in)
		b, _ := pem.Decode([]byte(in.Certificate))
		c, _ := x509.ParseCertificate(b.Bytes)
		a.n++
		id := "cert-" + strconv.Itoa(a.n)
		a.certs[id] = map[string]any{"id": id, "status": "active", "issuer": "CN=" + c.Issuer.CommonName, "expires_on": c.NotAfter.Format(time.RFC3339)}
		out(200, a.certs[id])
	case r.Method == "GET" && r.URL.Path == base+"/certificates":
		l := []any{}
		for _, c := range a.certs {
			l = append(l, c)
		}
		out(200, l)
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, base+"/certificates/"):
		delete(a.certs, strings.TrimPrefix(r.URL.Path, base+"/certificates/"))
		out(200, map[string]any{})
	case r.Method == "PUT" && r.URL.Path == base:
		var raw struct {
			Config []map[string]any `json:"config"`
		}
		_ = json.Unmarshal(body, &raw)
		for _, it := range raw.Config {
			h, _ := it["hostname"].(string)
			id, _ := it["cert_id"].(string)
			if it["enabled"] == nil {
				delete(a.hosts, h)
				continue
			}
			a.hosts[h] = map[string]any{"hostname": h, "cert_id": id, "enabled": it["enabled"], "status": "active",
				"cert_status": "active", "expires_on": a.certs[id]["expires_on"]}
		}
		out(200, []any{})
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, base+"/"):
		h, ok := a.hosts[strings.TrimPrefix(r.URL.Path, base+"/")]
		if !ok {
			out(404, nil)
			return
		}
		out(200, h)
	default:
		out(404, nil)
	}
}

// BK-BAN17..BAN21 through the command: prepare writes the trust file (0644, CAs only), enable needs a trusted
// certificate, a second prepare does nothing, rotation keeps the old CA until prune, the token never leaves the
// header.
func TestOriginCommand(t *testing.T) {
	a := &aopAPI{certs: map[string]map[string]any{}, hosts: map[string]map[string]any{}}
	srv := httptest.NewServer(a)
	defer srv.Close()
	dir := setup(t)
	cf := filepath.Join(dir, "cloudflare.env")
	trust := filepath.Join(dir, "trust.crt")
	if err := os.WriteFile(cf, []byte("POSSESSIO_CF_ZONE="+zone+"\nPOSSESSIO_CF_ORIGIN_HOSTS=app.example.com,api.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := func(sub string, extra ...string) (int, string, string) {
		args := append([]string{"origin", sub, "-env", cf, "-token", filepath.Join(dir, "token"), "-trust", trust, "-api", srv.URL}, extra...)
		return call(args...)
	}
	if code, _, _ := o("check"); code != 0 {
		t.Fatal("check")
	}
	if code, _, _ := o("status"); code != 1 {
		t.Fatal("status of a fresh zone must not be ready")
	}
	code, out, _ := o("prepare")
	if code != 0 || !strings.Contains(out, "new cert_id=cert-1") {
		t.Fatalf("prepare: %d %s", code, out)
	}
	st, err := os.Stat(trust)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("trust file: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Clean(trust))
	if strings.Contains(string(raw), "PRIVATE") || strings.Count(string(raw), "BEGIN CERTIFICATE") != 1 {
		t.Fatal("trust file must hold one CA and no key")
	}
	if code, _, _ := o("enable", "-cert-id", "cert-9"); code != 1 {
		t.Fatal("enabled a certificate missing from the trust file")
	}
	if code, _, e := o("enable", "-cert-id", "cert-1"); code != 0 {
		t.Fatal(e)
	}
	if code, out, _ := o("status"); code != 0 || !strings.Contains(out, "ready (cert_id=cert-1)") {
		t.Fatalf("status: %s", out)
	}
	if _, out, _ := o("prepare"); !strings.Contains(out, "nothing to do") {
		t.Fatal("prepare must be idempotent")
	}
	if _, out, _ := o("prepare", "-force"); !strings.Contains(out, "new cert_id=cert-2") {
		t.Fatal("forced rotation")
	}
	raw, _ = os.ReadFile(filepath.Clean(trust))
	if strings.Count(string(raw), "BEGIN CERTIFICATE") != 2 {
		t.Fatal("rotation must keep the old CA")
	}
	_, _, _ = o("enable", "-cert-id", "cert-2")
	if code, out, e := o("prune"); code != 0 || !strings.Contains(out, "1 certificate(s) removed, 1 CA(s) kept") {
		t.Fatalf("prune: %s %s", out, e)
	}
	raw, _ = os.ReadFile(filepath.Clean(trust))
	if !strings.Contains(string(raw), "cert_id=cert-2") || strings.Contains(string(raw), "cert_id=cert-1") {
		t.Fatal("prune kept the wrong CA")
	}
	if code, out, _ := o("off"); code != 0 || len(a.hosts) != 0 || len(a.certs) != 0 || !strings.Contains(out, "1 certificate(s) removed") {
		t.Fatalf("off: %s", out)
	}
	for _, u := range a.urls {
		before, auth, _ := strings.Cut(u, " Bearer ")
		if strings.Contains(before, tok) || auth != tok {
			t.Fatalf("token outside the header: %s", u)
		}
	}
}
