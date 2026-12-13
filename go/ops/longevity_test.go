// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ops

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/ops/alert"
	"possessiosec.com/possessio/go/ops/dbmaint"
	"possessiosec.com/possessio/go/ops/rollout"
)

func writeCert(t *testing.T, path string, notAfter time.Time) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: filepath.Base(path)},
		NotBefore: notAfter.Add(-400 * 24 * time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(path, ".ca.pem") {
		c, _ := x509.ParseCertificate(der)
		crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
			ThisUpdate: time.Now().Add(-2 * time.Hour), NextUpdate: time.Now().Add(-time.Hour)}, c, k)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(strings.TrimSuffix(path, ".ca.pem")+".crl", crl, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func longAgent(t *testing.T, srv *httptest.Server) (*Agent, *Config) {
	t.Helper()
	cfg := testConfig(t, srv.URL)
	d := cfg.DataDir
	now := time.Now()
	writeCert(t, filepath.Join(d, "gate.pem"), now.Add(5*24*time.Hour))
	writeCert(t, filepath.Join(d, "edge.pem"), now.Add(25*24*time.Hour))
	writeCert(t, filepath.Join(d, "root.ca.pem"), now.Add(3000*24*time.Hour))
	_ = os.WriteFile(filepath.Join(d, "os-release"), []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(d, "os-support.txt"), []byte("ubuntu 22.04 "+now.Add(20*24*time.Hour).Format("2006-01-02")+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(d, "db-url"), []byte("postgres://possessio_maint@db/possessio\n"), 0o600)
	cfg.Probes = append(cfg.Probes, rollout.Target{Name: "gate", Role: rollout.RoleGate, Side: rollout.SideStable, URL: srv.URL + "/gate", Service: "gate"})
	cfg.Longevity = &Longevity{
		Watch: []Watched{{Name: "gate-tls", Path: filepath.Join(d, "gate.pem"), Owner: "infra"}, {Name: "edge-tls", Path: filepath.Join(d, "edge.pem"), Owner: "infra"},
			{Name: "raiz", Path: filepath.Join(d, "root.ca.pem"), Owner: "pki"}, {Name: "crl", Path: filepath.Join(d, "root.crl"), Kind: "crl", Owner: "pki"}},
		OSRelease: filepath.Join(d, "os-release"), OSSupport: filepath.Join(d, "os-support.txt"),
		Database:    &Database{URLFile: filepath.Join(d, "db-url"), ObservationDays: 90},
		AutoRestart: &AutoRestart{After: "1ns", MaxPerHour: 2},
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a, cfg
}

type fakeDB struct{ removed int64 }

func (f *fakeDB) DeleteObservationsBefore(context.Context, time.Time, int) (int64, error) {
	n := f.removed
	f.removed = 0
	return n, nil
}
func (f *fakeDB) TableSize(context.Context, string) (int64, bool, error) { return 1 << 20, true, nil }
func (f *fakeDB) DatabaseSize(context.Context) (int64, error)            { return 3 << 30, nil }

func keys(al []alert.Active) map[string]string {
	m := map[string]string{}
	for _, a := range al {
		m[a.Key] = a.Severity
	}
	return m
}

// BK-LG30..LG34, LG10, LG50: certificates at 7 and 30 days, a stale CRL, the
// OS end of support, a clock 3 minutes off and the database maintenance all
// show up in the status and as alarms.
func TestLongevityChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", time.Now().Add(-3*time.Minute).UTC().Format(http.TimeFormat))
	}))
	defer srv.Close()
	a, _ := longAgent(t, srv)
	db := &fakeDB{removed: 1234}
	var dsn string
	a.long.openDB = func(_ context.Context, u string) (dbmaint.DB, func(), error) { dsn = u; return db, func() {}, nil }
	st, err := a.Round(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k := keys(st.Alarms)
	want := map[string]string{"watch.gate-tls": alert.Critical, "watch.edge-tls": alert.Warn, "watch.crl": alert.Critical,
		"os.support": alert.Critical, "clock.skew": alert.Critical}
	for key, sev := range want {
		if k[key] != sev {
			t.Errorf("%s = %q, quero %q (%v)", key, k[key], sev, k)
		}
	}
	if _, ok := k["watch.raiz"]; ok {
		t.Error("raiz longe do vencimento deu alarme")
	}
	lg := st.Long
	if lg.Database == nil || lg.Database.Removed != 1234 || lg.Database.DatabaseBytes != 3<<30 || dsn != "postgres://possessio_maint@db/possessio" {
		t.Fatalf("banco: %+v dsn=%q", lg.Database, dsn)
	}
	if !lg.ClockMeasured || lg.ClockSkew < 2*time.Minute {
		t.Fatalf("relógio %v", lg.ClockSkew)
	}
	if runtime.GOOS == "linux" && lg.Inodes == 0 {
		t.Fatal("inodes não medidos")
	}
	if !strings.Contains(Report(st).Body, "Longo prazo:") {
		t.Fatal("relatório sem a seção de longo prazo")
	}
	// The database runs once per period, not every round.
	db.removed = 99
	st, _ = a.Round(context.Background())
	if st.Long.Database.Removed != 1234 {
		t.Fatal("manutenção do banco rodou de novo antes do período")
	}
}

// BK-LG40 (option A): a gate that stops answering is restarted through the
// executor, at most max_per_hour times; then a critical alarm asks a person.
// The protected application is never restarted.
func TestAutoRestart(t *testing.T) {
	gateUp := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gate" && !gateUp {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	a, _ := longAgent(t, srv)
	a.long.openDB = func(context.Context, string) (dbmaint.DB, func(), error) { return nil, nil, errors.New("sem banco") }
	var asked []string
	a.long.restartReq = func(_ context.Context, svc string, _ rollout.Release) error { asked = append(asked, svc); return nil }
	ctx := context.Background()
	gateUp = false
	for i := 0; i < 8; i++ {
		_, _ = a.Round(ctx)
	}
	if strings.Join(asked, ",") != "gate,gate" {
		t.Fatalf("pedidos %v", asked)
	}
	st, _ := a.Round(ctx)
	if keys(st.Alarms)["restart.gate"] != alert.Critical {
		t.Fatalf("sem alarme de desistência: %v", keys(st.Alarms))
	}
	if keys(st.Alarms)["db.maintenance"] != alert.Warn {
		t.Fatal("falha do banco sem alarme")
	}
	gateUp = true
	for i := 0; i < 2; i++ {
		st, _ = a.Round(ctx)
	}
	if _, ok := keys(st.Alarms)["restart.gate"]; ok {
		t.Fatal("alarme continuou depois de o gate voltar")
	}
	bad := rollout.Target{Name: "x", Role: rollout.RoleApp, Side: rollout.SideStable, URL: "https://a/", Service: "legado"}
	if bad.Validate() == nil {
		t.Fatal("aceitou reiniciar a aplicação protegida")
	}
}

// No restart while an update is in progress: the guard owns the stack then.
func TestNoRestartDuringUpdate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gate" {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	a, _ := longAgent(t, srv)
	a.long.openDB = func(context.Context, string) (dbmaint.DB, func(), error) { return &fakeDB{}, func() {}, nil }
	asked := 0
	a.long.restartReq = func(context.Context, string, rollout.Release) error { asked++; return nil }
	a.guard.Switcher = noopSwitch{}
	ev := a.guard.Offer(context.Background(), rollout.Release{Version: "1.1.0", Digest: "sha256:" + strings.Repeat("c", 64)}, nil, nil)
	if len(ev) == 0 || ev[0].Type != "canary-started" {
		t.Fatalf("%+v", ev)
	}
	for i := 0; i < 5; i++ {
		_, _ = a.Round(context.Background())
	}
	if asked != 0 {
		t.Fatalf("reiniciou durante a atualização: %d", asked)
	}
}

type noopSwitch struct{}

func (noopSwitch) StartCanary(context.Context, rollout.Release) error               { return nil }
func (noopSwitch) SetWeight(context.Context, rollout.Release, int) error            { return nil }
func (noopSwitch) Promote(context.Context, rollout.Release) error                   { return nil }
func (noopSwitch) Rollback(context.Context, rollout.Release, rollout.Release) error { return nil }

// BK-LG20..LG23: the daily series project the disk, memory, p99 and database.
func TestTrendAlarms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	a, _ := longAgent(t, srv)
	now := time.Now().UTC()
	gib := float64(1 << 30)
	reserve := float64(a.prof.DiskReserve)
	for i := 30; i >= 1; i-- {
		day := now.Add(-time.Duration(i) * 24 * time.Hour)
		a.long.trend.Add("disk_free", day, reserve+float64(i)*gib)           // 1 GiB a day: reserve in about a day
		a.long.trend.Add("mem_available", day, 8*gib-float64(30-i)*0.15*gib) // loses about 4.5 GiB in 30 days
		p99 := 100.0
		if i <= 7 {
			p99 = 300
		}
		a.long.trend.Add("p99_ms", day, p99)
		a.long.trend.Add("db_bytes", day, 9.5*gib+float64(30-i)*0.1*gib)
	}
	tr := a.trends(now, Machine{Mem: 16 << 30})
	if tr.DiskFullDays == nil || *tr.DiskFullDays > 2 || tr.MemDropPct == nil || *tr.MemDropPct < 20 || tr.P99Ratio == nil || *tr.P99Ratio < 2.9 || tr.DBFullDays == nil {
		t.Fatalf("%+v", tr)
	}
	got := map[string]string{}
	a.longevityAlarms(&LongevityStatus{Trends: tr}, func(k, s, _, _ string) { got[k] = s })
	for _, k := range []string{"trend.disk", "trend.memory", "trend.p99", "trend.db"} {
		if got[k] == "" {
			t.Errorf("sem %s: %v", k, got)
		}
	}
	if got["trend.disk"] != alert.Critical {
		t.Errorf("disco em 1 dia deveria ser crítico")
	}
}

func TestLongevityConfigRejects(t *testing.T) {
	bad := []Longevity{
		{Watch: []Watched{{Name: "a", Path: "/etc/x/tls.key", Owner: "o"}}},
		{Watch: []Watched{{Name: "a", Path: "/etc/x/tls.pem"}}},
		{Watch: []Watched{{Name: "a", Path: "/a.pem", Owner: "o"}, {Name: "a", Path: "/b.pem", Owner: "o"}}},
		{OSRelease: "/etc/os-release"},
		{Database: &Database{URLFile: "/x", ObservationDays: 500}},
		{AutoRestart: &AutoRestart{MaxPerHour: 50}},
		{ClockSkewWarn: "x"},
	}
	for i, l := range bad {
		if l.validate() == nil {
			t.Errorf("caso %d aceito", i)
		}
	}
}

// A certificate file holding a private key is refused, never read further.
func TestWatchRefusesKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bundle.pem")
	_ = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE" + " KEY", Bytes: []byte{1}}), 0o600)
	st := watchFile(Watched{Name: "b", Path: p, Owner: "o"}, time.Now())
	if len(st) != 1 || st[0].Level != alert.Critical || !strings.Contains(st[0].Error, "chave privada") {
		t.Fatalf("%+v", st)
	}
}
