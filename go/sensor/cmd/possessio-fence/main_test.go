// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/fence"
	"possessio/sensor/internal/netconn"
)

type fakeRunner struct {
	mu      sync.Mutex
	present bool
	runs    [][]string
}

func (r *fakeRunner) Run(argv []string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runs = append(r.runs, argv)
	j := strings.Join(argv, " ")
	switch {
	case strings.Contains(j, " -S INPUT"):
		if r.present {
			return []byte("-A INPUT -p tcp -m tcp --dport 80 -j POSSESSIO-FENCE-80\n"), nil
		}
		return []byte("-P INPUT ACCEPT\n"), nil
	case strings.Contains(j, "-I INPUT"):
		r.present = true
	case strings.Contains(j, "-D INPUT"):
		r.present = false
	}
	return nil, nil
}

type sink struct {
	mu  sync.Mutex
	got []collector.Result
	bad []error
}

func (s *sink) Accepted(r collector.Result) { s.mu.Lock(); s.got = append(s.got, r); s.mu.Unlock() }
func (s *sink) Refused(err error)           { s.mu.Lock(); s.bad = append(s.bad, err); s.mu.Unlock() }

func (s *sink) reports(t *testing.T) []fence.Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []fence.Report
	for _, r := range s.got {
		if r.Envelope.Kind != envelope.KindEvent {
			continue
		}
		var rep fence.Report
		if err := json.Unmarshal(r.Envelope.Payload, &rep); err != nil {
			t.Fatal(err)
		}
		out = append(out, rep)
	}
	return out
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

type env struct {
	base, cfgPath, opKey string
	sink                 *sink
	mu                   sync.Mutex
	queue                [][]byte
	seq                  uint64
	after                []string
}

func (e *env) push(w []byte) { e.mu.Lock(); e.queue = append(e.queue, w); e.mu.Unlock() }

func setup(t *testing.T) *env {
	base := t.TempDir()
	e := &env{base: base, sink: &sink{}}
	prev := toolExists
	toolExists = func(string) bool { return true } // the runner is a fake; no firewall needed here
	t.Cleanup(func() { toolExists = prev })
	fenceKey := filepath.Join(base, "fence.key")
	fpub, err := agent.Keygen(fenceKey)
	if err != nil {
		t.Fatal(err)
	}
	e.opKey = filepath.Join(base, "ana.key")
	opub, _ := agent.Keygen(e.opKey)
	srvCert, _, _, srvParsed := selfSigned(t, true)
	_, cliDer, cliKey, _ := selfSigned(t, false)
	if err := os.WriteFile(filepath.Join(base, "c.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDer}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "c.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: cliKey}), 0o600); err != nil {
		t.Fatal(err)
	}
	v := collector.NewVerifier()
	v.Register("web-01-fence", fpub)
	mux := http.NewServeMux()
	mux.Handle("/v1/envelopes", collector.Handler(v, e.sink))
	mux.HandleFunc("/v1/fence/commands", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.after = append(e.after, r.URL.Query().Get("after"))
		q := e.queue
		e.queue = nil
		if len(q) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw := make([]json.RawMessage, len(q))
		for i := range q {
			raw[i] = q[i]
		}
		if err := json.NewEncoder(w).Encode(raw); err != nil {
			t.Error(err)
		}
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h := sha256.Sum256(srvParsed.RawSubjectPublicKeyInfo)
	cfg := Config{
		FenceID: "web-01-fence", Host: "web-01", StateDir: filepath.Join(base, "state"), KeyFile: fenceKey,
		Ports: []uint16{80}, Operators: map[string]string{"ana": base64.StdEncoding.EncodeToString(opub)},
		Backend: "iptables", Paths: Paths{IPTables: "/sbin/iptables", IP6Tables: "/sbin/ip6tables"},
		Collector: CollectorConfig{URL: srv.URL + "/v1/envelopes", CommandsURL: srv.URL + "/v1/fence/commands",
			PinSHA256: hex.EncodeToString(h[:]), ClientCert: filepath.Join(base, "c.crt"), ClientKey: filepath.Join(base, "c.key")},
	}
	b, _ := json.Marshal(cfg)
	e.cfgPath = filepath.Join(base, "fence.json")
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) sign(t *testing.T, action, planHash string, extra ...string) []byte {
	e.seq++
	args := []string{"sign", "--key", e.opKey, "--key-id", "ana", "--host", "web-01", "--seq", itoa(e.seq),
		"--action", action, "--port", "80", "--allow", "10.0.0.5/32"}
	if planHash != "" {
		args = append(args, "--plan-hash", planHash)
	}
	args = append(args, extra...)
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code != 0 {
		t.Fatalf("sign: %d %s", code, errb.String())
	}
	return bytes.TrimSpace(out.Bytes())
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

func TestConfigRefusals(t *testing.T) {
	e := setup(t)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Config){
		"ssh port":     func(c *Config) { c.Ports = []uint16{22} },
		"no operators": func(c *Config) { c.Operators = nil },
		"threshold":    func(c *Config) { c.RequiredApply = 2 },
		"relative":     func(c *Config) { c.Paths.IPTables = "iptables" },
		"http":         func(c *Config) { c.Collector.CommandsURL = "http://x/" },
	} {
		cc := c
		cc.Ports = append([]uint16(nil), c.Ports...)
		mut(&cc)
		b, _ := json.Marshal(cc)
		p := filepath.Join(e.base, "bad.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := newDaemonFromFile(p, &fakeRunner{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// NT-41 (BK-N121): simulate, apply, confirm and remove through the control
// plane, one audited envelope per step on a chain the collector verifies.
func TestNT41FullSequenceAudited(t *testing.T) {
	e := setup(t)
	run := &fakeRunner{}
	d, err := newDaemonFromFile(e.cfgPath, run)
	if err != nil {
		t.Fatal(err)
	}
	d.fence.Conns = func() []netconn.Conn {
		return []netconn.Conn{{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("10.0.0.5:4000")}}
	}
	now := time.Now()
	e.push(e.sign(t, "simulate", ""))
	d.cycle(now)
	reps := e.sink.reports(t)
	if len(reps) != 1 || reps[0].Result != fence.ResultOK || reps[0].PlanHash == "" {
		t.Fatalf("simulate %+v bad %v", reps, e.sink.bad)
	}
	e.push(e.sign(t, "apply", reps[0].PlanHash))
	d.cycle(now)
	if !run.present {
		t.Fatal("rule not applied")
	}
	e.push(e.sign(t, "confirm", ""))
	d.cycle(now)
	e.push(e.sign(t, "remove", ""))
	d.cycle(now)
	if run.present {
		t.Fatal("rule not removed")
	}
	reps = e.sink.reports(t)
	var actions []string
	for _, r := range reps {
		if r.Event == fence.EventCommand {
			if r.Result != fence.ResultOK {
				t.Fatalf("refused %+v", r)
			}
			actions = append(actions, r.Action)
		}
	}
	if strings.Join(actions, ",") != "simulate,apply,confirm,remove" || len(e.sink.bad) != 0 {
		t.Fatalf("actions %v refused %v", actions, e.sink.bad)
	}
	if e.after[len(e.after)-1] != "3" {
		t.Fatalf("fence must ask only for commands after its last sequence, asked %v", e.after)
	}
	if fi, err := os.Stat(filepath.Join(e.base, "state", "audit.log")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("local audit log: %v", err)
	}
}

// BK-N122: the local break-glass clears without the control plane and is
// reported at the next contact, also to a daemon that is already running.
func TestClearIsReportedAtNextContact(t *testing.T) {
	e := setup(t)
	run := &fakeRunner{}
	d, _ := newDaemonFromFile(e.cfgPath, run)
	d.fence.Conns = func() []netconn.Conn {
		return []netconn.Conn{{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("10.0.0.5:4000")}}
	}
	now := time.Now()
	e.push(e.sign(t, "simulate", ""))
	d.cycle(now)
	e.push(e.sign(t, "apply", e.sink.reports(t)[0].PlanHash))
	d.cycle(now)
	e.push(e.sign(t, "confirm", ""))
	d.cycle(now)
	var out, errb bytes.Buffer
	if code := runClear(e.cfgPath, run, &out, &errb); code != 0 || run.present {
		t.Fatalf("clear %d %s present=%v", code, errb.String(), run.present)
	}
	d.cycle(now) // the running daemon must not reapply it as drift
	if run.present {
		t.Fatal("running daemon reapplied a cleared rule")
	}
	var cleared, drift int
	for _, r := range e.sink.reports(t) {
		switch r.Event {
		case fence.EventCleared:
			cleared++
		case fence.EventDriftReapplied:
			drift++
		}
	}
	if cleared != 1 || drift != 0 {
		t.Fatalf("cleared %d drift %d", cleared, drift)
	}
}

func TestAddSignature(t *testing.T) {
	e := setup(t)
	w := e.sign(t, "simulate", "")
	in := filepath.Join(e.base, "cmd.json")
	if err := os.WriteFile(in, w, 0o600); err != nil {
		t.Fatal(err)
	}
	bk := filepath.Join(e.base, "bruno.key")
	if _, err := agent.Keygen(bk); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"add-signature", "--key", bk, "--key-id", "bruno", "--in", in}, &out, &errb); code != 0 {
		t.Fatalf("%d %s", code, errb.String())
	}
	var wire fence.Wire
	if json.Unmarshal(out.Bytes(), &wire) != nil || len(wire.Sigs) != 2 {
		t.Fatalf("got %s", out.String())
	}
}

// BK-N119, BK-N16: the firewall tool is found where each distribution puts
// it (/sbin on EL6 and Alpine, /usr/sbin on Debian 10+ and Ubuntu), and a
// host without one is refused with a clear reason instead of a failed apply.
func TestBackendDiscoveryAcrossDistros(t *testing.T) {
	defer func(f func(string) bool) { toolExists = f }(toolExists)
	for name, c := range map[string]struct {
		present []string
		kind    string
		paths   string
	}{
		"el6":         {[]string{"/sbin/iptables", "/sbin/ip6tables"}, "iptables", "/sbin/iptables,/sbin/ip6tables"},
		"debian12":    {[]string{"/usr/sbin/nft", "/usr/sbin/iptables"}, "nft", "/usr/sbin/nft"},
		"debian10ipt": {[]string{"/usr/sbin/iptables", "/usr/sbin/ip6tables"}, "iptables", "/usr/sbin/iptables,/usr/sbin/ip6tables"},
		"alpine-nft":  {[]string{"/sbin/nft"}, "nft", "/sbin/nft"},
	} {
		have := map[string]bool{}
		for _, p := range c.present {
			have[p] = true
		}
		toolExists = func(p string) bool { return have[p] }
		b, paths, err := backendOf(Config{})
		if err != nil || b.Name() != c.kind || strings.Join(paths, ",") != c.paths {
			t.Errorf("%s: %v %v %v", name, b, paths, err)
		}
	}
	toolExists = func(string) bool { return false }
	if _, _, err := backendOf(Config{}); err == nil || !strings.Contains(err.Error(), "no firewall tool") {
		t.Fatalf("host without a firewall tool: %v", err)
	}
	if _, _, err := backendOf(Config{Backend: "iptables", Paths: Paths{IPTables: "/opt/iptables"}}); err == nil {
		t.Fatal("configured path that does not exist accepted")
	}
}

func TestFenceExampleConfigIsStrictlyValid(t *testing.T) {
	if _, err := readConfig("../../packaging/examples/fence.json.example"); err != nil {
		t.Fatal(err)
	}
}

func TestStateDirMustBeAbsoluteWithoutDotDot(t *testing.T) {
	for _, bad := range []string{"state", "./state", "/var/lib/../../etc", "/var/lib/possessio-fence/..", "../x"} {
		if _, err := stateDirOf(bad); err == nil {
			t.Errorf("%q aceito", bad)
		}
	}
	if got, err := stateDirOf("/var/lib/possessio-fence/"); err != nil || got != "/var/lib/possessio-fence" {
		t.Fatalf("%q %v", got, err)
	}
}

// At start the fence tells the panel its accepted operator keys and quorum.
func TestStartReportsPolicy(t *testing.T) {
	e := setup(t)
	d, err := newDaemonFromFile(e.cfgPath, &fakeRunner{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	d.start(now)
	d.cycle(now)
	reps := e.sink.reports(t)
	if len(reps) == 0 || reps[0].Event != fence.EventPolicy || reps[0].Policy == nil || len(reps[0].Policy.Operators) == 0 {
		t.Fatalf("reports %+v bad %v", reps, e.sink.bad)
	}
}

// O diretório de estado é lido por os.Root: um chain.json que é link para fora dele não é seguido, e o selador
// recomeça a cadeia em vez de continuar de uma sequência forjada.
func TestStateDirLinkOutsideIsNotFollowed(t *testing.T) {
	e := setup(t)
	state := filepath.Join(e.base, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(e.base, "outside.json")
	if err := os.WriteFile(outside, []byte(`{"seq":99,"prev":"forjado"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(state, "chain.json")); err != nil {
		t.Fatal(err)
	}
	d, err := newDaemonFromFile(e.cfgPath, &fakeRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if !d.sealer.Restart {
		t.Fatal("chain.json fora do diretório de estado foi seguido")
	}
}
