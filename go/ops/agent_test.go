// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ops

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/ops/alert"
	"possessiosec.com/possessio/go/ops/rollout"
)

func repoFile(p ...string) string {
	return filepath.Join(append([]string{"..", ".."}, p...)...)
}

func testConfig(t *testing.T, appURL string) *Config {
	t.Helper()
	d := t.TempDir()
	abs := func(p string) string {
		a, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for _, k := range []string{"trail", "waf", "pcap"} {
		if err := os.MkdirAll(filepath.Join(d, k), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return &Config{
		HostName: "prot-01", DataDir: d,
		CapacityConf: abs(repoFile("deploy", "hardening", "capacity.conf")),
		Compose:      []string{abs(repoFile("deploy", "hardening", "compose", "compose.production.yaml")), abs(repoFile("deploy", "hardening", "compose", "compose.keycloak.yaml"))},
		Kinds: map[string]KindDir{
			"trail": {Dir: filepath.Join(d, "trail")},
			"waf":   {Dir: filepath.Join(d, "waf"), Pattern: "*.log"},
			"pcap":  {Dir: filepath.Join(d, "pcap")},
		},
		PauseFlag: filepath.Join(d, "pcap.paused"),
		StateDir:  filepath.Join(d, "state"),
		Probes:    []rollout.Target{{Name: "app", Role: rollout.RoleApp, Side: rollout.SideStable, URL: appURL}},
		Update: &Update{Dir: filepath.Join(d, "update"), SwitchDir: filepath.Join(d, "switch"),
			Current: rollout.Release{Version: "1.0.0", Digest: "sha256:" + strings.Repeat("a", 64)}},
	}
}

// BK-OP26: one round writes a 0600 status with machine, storage, latency,
// versions and alarms; a protected app that stops answering raises a critical
// alarm and a mail.
func TestRoundStatusAndAlarms(t *testing.T) {
	up := true
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !up {
			w.WriteHeader(503)
		}
	}))
	defer app.Close()
	cfg := testConfig(t, app.URL)
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	var sent []alert.Message
	a.sendMail = func(_ context.Context, m alert.Message) error { sent = append(sent, m); return nil }
	a.mailSt.Configured = true
	if err := os.WriteFile(filepath.Join(cfg.Kinds["waf"].Dir, "a.log"), []byte(`{"ts":"2026-01-02T03:04:05Z"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := a.Round(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(cfg.StateDir, StatusFile))
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(cfg.StateDir, StatusFile))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("modo %v", fi.Mode())
	}
	var back Status
	if err := json.Unmarshal(b, &back); err != nil || back.Host != "prot-01" || back.Update.Current.Version != "1.0.0" {
		t.Fatalf("%v %+v", err, back)
	}
	var waf bool
	for _, k := range st.Storage.Kinds {
		if k.Kind == "waf" && k.OldestExact && k.Oldest.Format("2006-01-02") == "2026-01-02" {
			waf = true
		}
	}
	if !waf || st.Latency.Samples != 1 || st.Machine.CPUs < 1 {
		t.Fatalf("%+v", st)
	}
	up = false
	for i := 0; i < 3; i++ {
		st, _ = a.Round(context.Background())
	}
	if st.Health != "critical" {
		t.Fatalf("saúde %s, alarmes %+v", st.Health, st.Alarms)
	}
	found := false
	for _, m := range sent {
		if strings.Contains(m.Body, "Aplicação protegida fora do ar") {
			found = true
		}
	}
	if !found {
		t.Fatalf("sem e-mail do alarme: %+v", sent)
	}
	if r := Report(st); !strings.Contains(r.Body, "waf") || !strings.Contains(r.Body, "mais antigo 2026-01-02") {
		t.Fatalf("%s", r.Body)
	}
}

// BK-OP03 + BK-OP34: an offer is taken from offer.json; a host that cannot
// run the canary defers it with the exact shortfall, audited and mailed.
func TestOfferDeferredByCapacity(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer app.Close()
	cfg := testConfig(t, app.URL)
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	var sent []alert.Message
	a.sendMail = func(_ context.Context, m alert.Message) error { sent = append(sent, m); return nil }
	// Make the canary need more disk than any test machine has.
	a.prof.ImagesBytes = 1 << 50
	if err := os.MkdirAll(cfg.Update.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	offer := `{"version":"1.1.0","digest":"sha256:` + strings.Repeat("b", 64) + `","services":["gate"]}`
	if err := os.WriteFile(filepath.Join(cfg.Update.Dir, "offer.json"), []byte(offer), 0o600); err != nil {
		t.Fatal(err)
	}
	st, _ := a.Round(context.Background())
	if len(st.Update.Events) != 1 || st.Update.Events[0].Type != "deferred" || !strings.Contains(st.Update.Events[0].Reason, "faltam") {
		t.Fatalf("%+v", st.Update.Events)
	}
	if _, err := os.Stat(filepath.Join(cfg.Update.Dir, "offer.json")); err == nil {
		t.Fatal("oferta não consumida")
	}
	if len(sent) == 0 || !strings.Contains(sent[0].Subject, "deferred") {
		t.Fatalf("%+v", sent)
	}
}

func TestConfigRejects(t *testing.T) {
	good := testConfig(t, "https://app.test/health")
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(c *Config){
		func(c *Config) { c.DataDir = "relativo" },
		func(c *Config) { c.Probes = append(c.Probes, c.Probes[0]) },
		func(c *Config) { c.Interval = "-1s" },
		func(c *Config) { c.Kinds["x"] = KindDir{Dir: "/a/../b"} },
		func(c *Config) { h := 25; c.SMTP = &SMTP{ReportHour: &h} },
	}
	for i, f := range bad {
		c := testConfig(t, "https://app.test/health")
		f(c)
		if c.validate() == nil {
			t.Errorf("caso %d aceito", i)
		}
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "ops.json")
	_ = os.WriteFile(p, []byte(`{"host_name":"x","desconhecido":1}`), 0o600)
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("campo desconhecido aceito")
	}
}

// The example shipped next to the profile is a valid configuration.
func TestExampleConfig(t *testing.T) {
	if _, err := LoadConfig(repoFile("deploy", "hardening", "ops", "ops.example.json")); err != nil {
		t.Fatal(err)
	}
}

// ops.json and offer.json go through the strict parser: a duplicated key is
// refused, so two readers can never see two different values.
func TestStrictJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ops.json")
	_ = os.WriteFile(p, []byte(`{"host_name":"a","host_name":"b"}`), 0o600)
	if _, err := LoadConfig(p); err == nil || !strings.Contains(err.Error(), "estrito") {
		t.Fatalf("duplicado aceito: %v", err)
	}
	app := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer app.Close()
	cfg := testConfig(t, app.URL)
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	_ = os.MkdirAll(cfg.Update.Dir, 0o700)
	d := strings.Repeat("b", 64)
	_ = os.WriteFile(filepath.Join(cfg.Update.Dir, "offer.json"), []byte(`{"version":"1.1.0","version":"9.9.9","digest":"sha256:`+d+`"}`), 0o600)
	if _, ok := a.takeOffer(); ok {
		t.Fatal("oferta com chave duplicada aceita")
	}
}
