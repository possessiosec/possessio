// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"possessio/sensor/internal/analysis"
	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/flows"
	"possessio/sensor/internal/netconn"
	"possessio/sensor/internal/tail"
	"possessio/sensor/internal/webcode"
)

func writePEM(t *testing.T, p, typ string, der []byte) {
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func selfSigned(t *testing.T, ip bool) (tls.Certificate, []byte, []byte, *x509.Certificate) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	if ip {
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	c, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, der, kd, c
}

type sink struct {
	mu   sync.Mutex
	got  []collector.Result
	errs []error
}

func (s *sink) Accepted(r collector.Result) { s.mu.Lock(); s.got = append(s.got, r); s.mu.Unlock() }
func (s *sink) Refused(err error)           { s.mu.Lock(); s.errs = append(s.errs, err); s.mu.Unlock() }

func (s *sink) kinds() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]int{}
	for _, r := range s.got {
		m[r.Envelope.Kind]++
	}
	return m
}

func snapshot(t *testing.T, dir string) map[string]string {
	m := map[string]string{}
	// Lido por os.DirFS: o caminho visitado e o lido são o mesmo, relativos a dir, sem corrida entre o
	// Walk e o ReadFile (G122).
	fsys := os.DirFS(dir)
	if err := fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		b, _ := fs.ReadFile(fsys, rel)
		m[filepath.Join(dir, rel)] = info.Mode().String() + info.ModTime().String() + string(b)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

type env struct {
	cfgPath, base, root, state, logFile string
	sink                                *sink
}

func setup(t *testing.T) env {
	base := t.TempDir()
	root := filepath.Join(base, "www")
	logs := filepath.Join(base, "logs")
	state := filepath.Join(base, "state")
	if err := os.MkdirAll(root, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(logs, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.php"), []byte("<?php echo 'ok';"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "site.css"), []byte("body{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(logs, "access.log")
	if err := os.WriteFile(logFile, []byte("GET /login?password=hunter2 200\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	keyPath := filepath.Join(base, "sensor.key")
	pub, err := Keygen(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, _, _, srvParsed := selfSigned(t, true)
	_, cliDer, cliKey, _ := selfSigned(t, false)
	writePEM(t, filepath.Join(base, "client.crt"), "CERTIFICATE", cliDer)
	writePEM(t, filepath.Join(base, "client.key"), "PRIVATE KEY", cliKey)

	v := collector.NewVerifier()
	v.Register("web-01", pub)
	sk := &sink{}
	srv := httptest.NewUnstartedServer(collector.Handler(v, sk))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h := sha256.Sum256(srvParsed.RawSubjectPublicKeyInfo)

	cfg := Config{
		SensorID: "web-01", StateDir: state, KeyFile: keyPath,
		Collector: Collector{URL: srv.URL, PinSHA256: hex.EncodeToString(h[:]),
			ClientCert: filepath.Join(base, "client.crt"), ClientKey: filepath.Join(base, "client.key")},
		Roots: []Root{{Path: root, DocRoot: true, UploadExecutables: true}},
		Logs:  []string{logFile},
	}
	b, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(base, "sensor.json")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return env{cfgPath: cfgPath, base: base, root: root, state: state, logFile: logFile, sink: sk}
}

func TestOnceShipsHeartbeatScanAndRedactedLogs(t *testing.T) {
	e := setup(t)
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	appendLog(t, e.logFile, "GET /login?password=hunter2 200\n") // after the start: the past is skipped
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	k := e.sink.kinds()
	if k[envelope.KindHeartbeat] != 1 || k[envelope.KindScan] != 1 || k[envelope.KindLog] != 1 || len(e.sink.errs) != 0 {
		t.Fatalf("kinds %v errs %v", k, e.sink.errs)
	}
	for _, r := range e.sink.got {
		if strings.Contains(string(r.Envelope.Payload), "hunter2") {
			t.Fatal("secret left the host")
		}
		if r.Envelope.Kind == envelope.KindScan && !strings.Contains(string(r.Envelope.Payload), `"/index.php"`) {
			t.Fatal("scan without route map")
		}
	}
}

// NT-12 end to end, and NT-21 (BK-N20): nothing outside the state directory
// is written, and a new executable in the docroot raises the event with
// content because upload is enabled for that root.
func TestNT21ReadOnlyAndExecutableEvent(t *testing.T) {
	e := setup(t)
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	// Hermético: no Linux o agente também mandaria um evento "flows" com as conexões reais da máquina (no macOS não
	// há fonte de conexões). O mapa de conexões tem testes próprios, com conexões injetadas; aqui o assunto é o evento
	// do arquivo executável.
	a.flows = false
	// Hermético também no orçamento do modo B: num runner carregado, a carga da máquina ou o heap do binário de teste
	// inteiro (outros testes, ordem embaralhada) virava o sensor para o modo A no meio do teste e o evento saía sem
	// indicadores. A virada por orçamento tem testes próprios em internal/analysis; aqui a máquina é fixa e quieta.
	a.analysis = analysis.New(analysis.State{}, analysis.Params{Version: "0.1.0", ConfigSHA: a.configSHA, Tier: "modern", Probe: quietProbe{}})
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "shell.php"), []byte(`<?php system($_GET['c']);`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, e.base)
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, e.base)
	for p, v := range after {
		if strings.HasPrefix(p, e.state) {
			continue
		}
		if before[p] != v {
			t.Fatalf("sensor changed %s outside its state directory", p)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok && !strings.HasPrefix(p, e.state) {
			t.Fatalf("sensor removed %s", p)
		}
	}
	var ev *collector.Result
	for i, r := range e.sink.got {
		if r.Envelope.Kind == envelope.KindEvent {
			ev = &e.sink.got[i]
		}
	}
	if ev == nil {
		t.Fatalf("no event; kinds %v", e.sink.kinds())
	}
	var p EventPayload
	if err := json.Unmarshal(ev.Envelope.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Event != webcode.EventWebExecutableChange || p.Path != "shell.php" || !strings.Contains(string(p.Content), "system(") {
		t.Fatalf("event %+v", p)
	}
	// NT-22: mode B is the default, so the host already ran the indicators.
	if len(p.Indicators) != 1 || p.Indicators[0] != "exec_fed_by_request" {
		t.Fatalf("indicators %v", p.Indicators)
	}
}

// BK-N54, BK-N57: configured mode A records the change, ships no indicators,
// and every heartbeat carries the mode and the reason.
func TestModeAConfiguredIsRecorded(t *testing.T) {
	e := setup(t)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.CodeAnalysis = "collector"
	c.Roots[0].UploadExecutables = false
	b, _ = json.Marshal(c)
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "shell.php"), []byte(`<?php system($_GET['c']);`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	var modeChange, exec int
	for _, r := range e.sink.got {
		var p EventPayload
		if err := json.Unmarshal(r.Envelope.Payload, &p); err != nil {
			t.Fatal(err)
		}
		switch {
		case r.Envelope.Kind == envelope.KindEvent && p.Event == "analysis_mode_change":
			modeChange++
		case r.Envelope.Kind == envelope.KindEvent && p.Event == webcode.EventWebExecutableChange:
			exec++
			if len(p.Indicators) != 0 || len(p.Content) != 0 || p.NotEvaluated != "mode_a" {
				t.Fatalf("mode A event %+v", p)
			}
		case r.Envelope.Kind == envelope.KindHeartbeat:
			var hb HeartbeatPayload
			if err := json.Unmarshal(r.Envelope.Payload, &hb); err != nil {
				t.Fatal(err)
			}
			if hb.AnalysisMode != "collector" || hb.AnalysisReason != "configured" {
				t.Fatalf("heartbeat %+v", hb)
			}
		}
	}
	if modeChange != 1 || exec != 1 {
		t.Fatalf("mode changes %d exec events %d", modeChange, exec)
	}
}

// NT-23 end to end: a legacy tier starts in A, recorded once across restarts.
func TestLegacyTierRecordedOnce(t *testing.T) {
	e := setup(t)
	a, _ := Load(e.cfgPath, "0.1.0", "legacy-linux")
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	b, _ := Load(e.cfgPath, "0.1.0", "legacy-linux")
	if err := b.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range e.sink.got {
		var p EventPayload
		if err := json.Unmarshal(r.Envelope.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if p.Event == "analysis_mode_change" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("recorded %d times", n)
	}
}

func TestStateSurvivesRestartWithoutReplay(t *testing.T) {
	e := setup(t)
	a, _ := Load(e.cfgPath, "0.1.0", "modern")
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	b, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(e.sink.errs) != 0 {
		t.Fatalf("refusals after restart: %v", e.sink.errs)
	}
	for _, r := range e.sink.got {
		if r.Alarm == collector.AlarmRestart {
			t.Fatal("a restart with state must continue the chain")
		}
	}
}

// BK-N22
func TestBudgetsAboveDefaultsNeedExplicitFlag(t *testing.T) {
	e := setup(t)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.ReadBytesPerSecond = 100 << 20
	b, _ = json.Marshal(c)
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(e.cfgPath, "0.1.0", "modern"); err == nil || !strings.Contains(err.Error(), "allow_higher_budget") {
		t.Fatalf("got %v", err)
	}
	c.AllowHigherBudget = true
	b, _ = json.Marshal(c)
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(e.cfgPath, "0.1.0", "modern"); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownConfigFieldRefused(t *testing.T) {
	e := setup(t)
	if err := os.WriteFile(e.cfgPath, []byte(`{"sensor_id":"a","bogus":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(e.cfgPath, "0.1.0", "modern"); err == nil {
		t.Fatal("accepted unknown field")
	}
}

func TestCollectorDownKeepsEnvelopesAndNeverFails(t *testing.T) {
	e := setup(t)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.Collector.URL = "https://127.0.0.1:1"
	b, _ = json.Marshal(c)
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := Load(e.cfgPath, "0.1.0", "modern")
	if err := a.Once(time.Now()); err != nil {
		t.Fatalf("collector down must not be fatal: %v", err)
	}
	if a.Pending() < 3 {
		t.Fatalf("pending %d", a.Pending())
	}
}

// NT-27, NT-28 end to end (BK-N100..N103): connections and access log
// lines that skip the gate leave as one bypass_detected event.
func TestBypassDetectedEvent(t *testing.T) {
	e := setup(t)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.Bypass = &BypassConfig{Ports: []uint16{80}, GateSources: []string{"10.0.0.5/32"}}
	b, _ = json.Marshal(c)
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	appendLog(t, e.logFile, "10.0.0.5 - - [28/Nov/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1\n203.0.113.9 - - [28/Nov/2026:10:00:01 +0000] \"GET /admin HTTP/1.1\" 200 1\n")
	a.conns = func() ([]netconn.Conn, error) {
		return []netconn.Conn{
			{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("198.51.100.1:5000")},
			{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("10.0.0.5:5001")},
		}, nil
	}
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range e.sink.got {
		var p EventPayload
		if err := json.Unmarshal(r.Envelope.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if r.Envelope.Kind == envelope.KindEvent && p.Event == EventBypassDetected {
			for _, f := range p.Bypass {
				got = append(got, f.Remote+"/"+f.Source)
			}
		}
	}
	if strings.Join(got, ",") != "198.51.100.1/connection,203.0.113.9/access_log" {
		t.Fatalf("got %v", got)
	}
}

func TestBypassConfigRefusesBadNetwork(t *testing.T) {
	e := setup(t)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.Bypass = &BypassConfig{Ports: []uint16{80}, GateSources: []string{"10.0.0.5/40"}}
	b, _ = json.Marshal(c)
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(e.cfgPath, "0.1.0", "modern"); err == nil {
		t.Fatal("bad gate network accepted")
	}
}

// The scan cycle ships the aggregated flows the console draws on its map:
// read only, loopback left out; "flows": false turns it off.
func TestFlowsEvent(t *testing.T) {
	e := setup(t)
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	a.conns = func() ([]netconn.Conn, error) {
		return []netconn.Conn{
			{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("10.0.0.5:5001")},
			{Local: netip.MustParseAddrPort("10.0.2.15:52000"), Remote: netip.MustParseAddrPort("10.0.3.9:3306")},
		}, nil
	}
	a.listen = func() (map[uint16]bool, error) { return map[uint16]bool{80: true}, nil }
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	var fl []flows.Flow
	for _, r := range e.sink.got {
		var p EventPayload
		if r.Envelope.Kind == envelope.KindEvent && json.Unmarshal(r.Envelope.Payload, &p) == nil && p.Event == EventFlows {
			fl = p.Flows
		}
	}
	if len(fl) != 2 || fl[0].Count != 1 {
		t.Fatalf("flows %+v", fl)
	}
	dirs := map[string]bool{}
	for _, f := range fl {
		dirs[f.Dir+":"+strconv.Itoa(int(f.Port))] = true
	}
	if !dirs["in:80"] || !dirs["out:3306"] {
		t.Fatalf("dirs %v", dirs)
	}
}

// NT-121 end to end (BK-N270, BK-N272): the first cycle ships one os_updates event read from the host tree, and the
// next cycles within a day do not repeat it.
func TestOSUpdatesOnceADay(t *testing.T) {
	e := setup(t)
	osr := filepath.Join(e.base, "osroot")
	if err := os.MkdirAll(filepath.Join(osr, "etc"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(osr, "etc/os-release"), []byte("ID=ubuntu\nVERSION_ID=\"16.04\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := OSRoot
	OSRoot = osr
	t.Cleanup(func() { OSRoot = old })
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{t0, t0.Add(time.Hour), t0.Add(25 * time.Hour)} {
		if err := a.Cycle(at, false); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, r := range e.sink.got {
		if r.Envelope.Kind == envelope.KindEvent && strings.Contains(string(r.Envelope.Payload), `"event":"os_updates"`) {
			n++
			if !strings.Contains(string(r.Envelope.Payload), `"supported":"no"`) || !strings.Contains(string(r.Envelope.Payload), `"eol":"2021-04-30"`) {
				t.Fatalf("payload %s", r.Envelope.Payload)
			}
		}
	}
	if n != 2 {
		t.Fatalf("os_updates events = %d, want 2 (start and after 24 h)", n)
	}
}

// Without saved tail state each log starts at its end: the log's past is not
// shipped and raises no bypass events at installation; lines written after
// the start are shipped. A log that appears later is read from its start.
func TestFirstStartSkipsLogPast(t *testing.T) {
	e := setup(t) // the access log already holds a line from the past
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	appendLog(t, e.logFile, "GET /after-start 200\n")
	if err := a.Once(time.Now()); err != nil {
		t.Fatal(err)
	}
	var shipped []string
	for _, r := range e.sink.got {
		if r.Envelope.Kind == envelope.KindLog {
			shipped = append(shipped, string(r.Envelope.Payload))
		}
	}
	all := strings.Join(shipped, "\n")
	if !strings.Contains(all, "/after-start") || strings.Contains(all, "/login") {
		t.Fatalf("shipped %s", all)
	}
}

func appendLog(t *testing.T, p, s string) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(p)) // o log fica no diretório temporário do teste
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(filepath.Base(p), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// Two logs whose paths differ only in case are two files on Linux: their
// saved offsets survive a restart, so no line written while the sensor was
// stopped is lost.
func TestTailStateKeepsPathsThatDifferInCase(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tail.json")
	in := map[string]tail.State{"/var/log/App.log": {Offset: 10}, "/var/log/app.log": {Offset: 20}}
	if err := writeJSON(p, in); err != nil {
		t.Fatal(err)
	}
	var out map[string]tail.State
	if err := readJSON(p, &out); err != nil || len(out) != 2 || out["/var/log/app.log"].Offset != 20 {
		t.Fatalf("%v %v", err, out)
	}
}

// quietProbe is a host with a stopped clock, no heap and no load: the mode B budgets never trip.
type quietProbe struct{}

func (quietProbe) Now() time.Time             { return time.Unix(1_800_000_000, 0) }
func (quietProbe) Heap() uint64               { return 0 }
func (quietProbe) Load() (float64, int, bool) { return 0, 1, true }
