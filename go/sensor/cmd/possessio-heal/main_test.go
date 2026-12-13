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
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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
	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/heal"
)

// pathFS is a test double of the privileged file system on plain paths,
// so the daemon's wiring runs on any system; the real implementation is
// internal/heal LinuxFS, tested on Linux.
type pathFS struct{ q string }

func (p pathFS) Scan(root string, maxNodes int, maxHash int64) ([]heal.Node, error) {
	res, err := fim.Scan(root, fim.Options{MaxFileSize: maxHash})
	if err != nil {
		return nil, err
	}
	var out []heal.Node
	for _, e := range res.Entries {
		out = append(out, heal.Node{Path: e.Path, Type: e.Type, Size: e.Size, Mode: e.Mode, UID: e.UID, GID: e.GID, SHA256: e.SHA256, Target: e.Target})
	}
	return out, nil
}

func (p pathFS) Quarantine(root, rel string, rec heal.Record) (string, error) {
	q := heal.QuarantineName(time.Now(), uint64(time.Now().UnixNano()), root, rel)
	return q, os.Rename(filepath.Join(root, rel), filepath.Join(p.q, q))
}

func (p pathFS) WriteFile(root, rel string, c io.Reader, sha string, mode uint32, uid, gid int) error {
	b, _ := io.ReadAll(c)
	if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != sha {
		return heal.ErrVerify
	}
	return os.WriteFile(filepath.Join(root, rel), b, os.FileMode(mode))
}

func (p pathFS) Mkdir(root, rel string, mode uint32, uid, gid int) error {
	return os.Mkdir(filepath.Join(root, rel), os.FileMode(mode))
}

func (p pathFS) Symlink(root, rel, target string, uid, gid int) error {
	return os.Symlink(target, filepath.Join(root, rel))
}

func (p pathFS) SetMeta(root, rel string, mode uint32, uid, gid int) error {
	return os.Chmod(filepath.Join(root, rel), os.FileMode(mode))
}

func (p pathFS) QuarantinedFiles() (map[string]string, error) { return map[string]string{}, nil }

func (p pathFS) ReadQuarantined(string, int64) ([]byte, error) { return nil, errors.New("none") }

func (p pathFS) Read(root, rel string, max int64) ([]byte, error) {
	b, err := os.ReadFile(filepath.Clean(filepath.Join(root, rel)))
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return b, err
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
	mu  sync.Mutex
	got []heal.Report
	bad []error
}

func (s *sink) Accepted(r collector.Result) {
	if r.Envelope.Kind != envelope.KindEvent {
		return
	}
	var rep heal.Report
	_ = json.Unmarshal(r.Envelope.Payload, &rep)
	s.mu.Lock()
	s.got = append(s.got, rep)
	s.mu.Unlock()
}
func (s *sink) Refused(err error) { s.mu.Lock(); s.bad = append(s.bad, err); s.mu.Unlock() }

type env struct {
	base, cfgPath, www, q string
	ops                   []string
	sink                  *sink
	mu                    sync.Mutex
	queue                 [][]byte
	lists                 map[string][]byte
	seq                   uint64
}

var keyBlock = strings.Join([]string{"PRIVATE", "KEY"}, " ")

func setup(t *testing.T) *env {
	t.Helper()
	base, _ := filepath.EvalSymlinks(t.TempDir())
	e := &env{base: base, sink: &sink{}, lists: map[string][]byte{}, www: filepath.Join(base, "srv", "www"), q: filepath.Join(base, "q")}
	pf, pp := newFS, prepare
	newFS = func(q string) (heal.FS, error) { return pathFS{q: q}, nil }
	prepare = func(q string, _ []heal.Root) error { return os.MkdirAll(q, 0o700) }
	t.Cleanup(func() { newFS, prepare = pf, pp })
	if err := os.MkdirAll(filepath.Join(e.www, "lib"), 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(e.www, "index.php"), []byte("<?php include 'lib/db.php';"), 0o600)
	_ = os.WriteFile(filepath.Join(e.www, "lib", "db.php"), []byte("<?php $db = 1;"), 0o600)
	hk := filepath.Join(base, "heal.key")
	hpub, _ := agent.Keygen(hk)
	ops := map[string]string{}
	for _, id := range []string{"ana", "bruno"} {
		p := filepath.Join(base, id+".key")
		pub, _ := agent.Keygen(p)
		ops[id] = base64.StdEncoding.EncodeToString(pub)
		e.ops = append(e.ops, p)
	}
	srvCert, _, _, srvParsed := selfSigned(t, true)
	_, cliDer, cliKey, _ := selfSigned(t, false)
	_ = os.WriteFile(filepath.Join(base, "c.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDer}), 0o600)
	_ = os.WriteFile(filepath.Join(base, "c.key"), pem.EncodeToMemory(&pem.Block{Type: keyBlock, Bytes: cliKey}), 0o600)
	v := collector.NewVerifier()
	v.Register("web-01-heal", hpub)
	mux := http.NewServeMux()
	mux.Handle("/v1/envelopes", collector.Handler(v, e.sink))
	mux.HandleFunc("/v1/heal/commands", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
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
		_ = json.NewEncoder(w).Encode(raw)
	})
	mux.HandleFunc("/v1/heal/lists/", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		b, ok := e.lists[strings.TrimPrefix(r.URL.Path, "/v1/heal/lists/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h := sha256.Sum256(srvParsed.RawSubjectPublicKeyInfo)
	cfg := Config{HealID: "web-01-heal", Host: "web-01", StateDir: filepath.Join(base, "state"), QuarantineDir: e.q, KeyFile: hk,
		Operators: ops, Roots: []RootConfig{{Path: e.www, Mutable: []string{"uploads"}}},
		Collector: CollectorConfig{URL: srv.URL + "/v1/envelopes", CommandsURL: srv.URL + "/v1/heal/commands", ListsURL: srv.URL + "/v1/heal/lists",
			PinSHA256: hex.EncodeToString(h[:]), ClientCert: filepath.Join(base, "c.crt"), ClientKey: filepath.Join(base, "c.key")}}
	b, _ := json.Marshal(cfg)
	e.cfgPath = filepath.Join(base, "heal.json")
	_ = os.WriteFile(e.cfgPath, b, 0o600)
	return e
}

func (e *env) cli(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code != 0 {
		t.Fatalf("%v: %d %s", args, code, errb.String())
	}
	return strings.TrimSpace(out.String())
}

func (e *env) sign(t *testing.T, extra ...string) []byte {
	e.seq++
	w := e.cli(t, append([]string{"sign", "--key", e.ops[0], "--key-id", "ana", "--host", "web-01", "--seq", strconv.FormatUint(e.seq, 10)}, extra...)...)
	return []byte(w)
}

func (e *env) push(w []byte) { e.mu.Lock(); e.queue = append(e.queue, w); e.mu.Unlock() }

func (e *env) reports() []heal.Report {
	e.sink.mu.Lock()
	defer e.sink.mu.Unlock()
	return append([]heal.Report(nil), e.sink.got...)
}

// TestHealThroughTheControlPlane (NT-94, NT-98 end to end): manifest, release
// notice, simulate, freeze, healing within a cycle, thaw by two operators,
// every step audited on a chain the collector verifies.
func TestHealThroughTheControlPlane(t *testing.T) {
	e := setup(t)
	listFile := filepath.Join(e.base, "list.json")
	sha := e.cli(t, "manifest", "--root", e.www, "--source", "pipeline", "--out", listFile)
	b, _ := os.ReadFile(filepath.Clean(listFile))
	e.lists[sha] = b
	d, err := newDaemonFromFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.push(e.sign(t, "--action", "release", "--list-sha256", sha, "--source", "pipeline", "--reason", "release 1.0"))
	e.push(e.sign(t, "--action", "simulate", "--list-sha256", sha, "--posture", "paranoia"))
	_ = os.WriteFile(filepath.Join(e.www, "lib", "x.php"), []byte(`<?php eval($_POST[1]);`), 0o600)
	d.poll(now)
	reps := e.reports()
	if len(reps) != 2 || reps[0].Result != heal.ResultOK || reps[0].Copied != 2 || reps[1].Plan == nil || len(reps[1].Plan.Diffs) != 1 {
		t.Fatalf("reports %+v bad %v", reps, e.sink.bad)
	}
	e.push(e.sign(t, "--action", "freeze", "--list-sha256", sha, "--posture", "paranoia", "--plan-hash", reps[1].PlanHash))
	d.poll(now)
	if _, err := os.Stat(filepath.Join(e.www, "lib", "x.php")); !os.IsNotExist(err) {
		t.Fatal("shell present after freeze")
	}
	_ = os.WriteFile(filepath.Join(e.www, "index.php"), []byte(`<?php system($_GET[1]);`), 0o600)
	d.heal(now.Add(10 * time.Second))
	if got, _ := os.ReadFile(filepath.Clean(filepath.Join(e.www, "index.php"))); string(got) != "<?php include 'lib/db.php';" {
		t.Fatalf("not restored: %s", got)
	}
	// Thaw: one signature is refused, two end the freeze.
	e.push(e.sign(t, "--action", "thaw", "--reason", "incident closed"))
	d.poll(now)
	in := filepath.Join(e.base, "thaw.json")
	_ = os.WriteFile(in, e.sign(t, "--action", "thaw", "--reason", "incident closed"), 0o600)
	e.push([]byte(e.cli(t, "add-signature", "--key", e.ops[1], "--key-id", "bruno", "--in", in)))
	d.poll(now)
	reps = e.reports()
	last, prev := reps[len(reps)-1], reps[len(reps)-2]
	if prev.Reason != heal.ReasonSignatures || last.Result != heal.ResultOK || last.Frozen || d.ctl.State().Frozen {
		t.Fatalf("thaw: %+v / %+v", prev, last)
	}
	if len(e.sink.bad) != 0 {
		t.Fatalf("collector refused: %v", e.sink.bad)
	}
	if fi, err := os.Stat(filepath.Join(e.base, "state", "audit.log")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("local audit log")
	}
	d2, err := newDaemonFromFile(e.cfgPath)
	if err != nil || d2.ctl.State().ListSHA256 != sha || d2.ctl.State().Frozen {
		t.Fatalf("restart: %v", err)
	}
}

// TestLocalThaw (BK-N242): root ends the freeze without the control plane;
// the running daemon applies it within a cycle and reports it.
func TestLocalThaw(t *testing.T) {
	e := setup(t)
	listFile := filepath.Join(e.base, "list.json")
	sha := e.cli(t, "manifest", "--root", e.www, "--source", "operator", "--out", listFile)
	b, _ := os.ReadFile(filepath.Clean(listFile))
	e.lists[sha] = b
	d, err := newDaemonFromFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.push(e.sign(t, "--action", "release", "--list-sha256", sha, "--source", "operator", "--reason", "baseline"))
	e.push(e.sign(t, "--action", "simulate", "--list-sha256", sha, "--posture", "paranoia"))
	d.poll(now)
	e.push(e.sign(t, "--action", "freeze", "--list-sha256", sha, "--posture", "paranoia", "--plan-hash", e.reports()[1].PlanHash))
	d.poll(now)
	if !d.ctl.State().Frozen {
		t.Fatalf("not frozen: %+v", e.reports())
	}
	if out := e.cli(t, "thaw", "--config", e.cfgPath); !strings.Contains(out, "thaw requested") {
		t.Fatal(out)
	}
	d.heal(now.Add(time.Second))
	d.poll(now.Add(2 * time.Second)) // shipped at the next contact
	reps := e.reports()
	last := reps[len(reps)-1]
	if d.ctl.State().Frozen || last.Event != heal.EventLocalThaw || last.Reason != heal.ReasonBreakGlass {
		t.Fatalf("local thaw: %+v", last)
	}
}

func TestHealConfigRefusals(t *testing.T) {
	e := setup(t)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	_ = json.Unmarshal(b, &c)
	for name, mut := range map[string]func(*Config){
		"one operator":      func(c *Config) { c.Operators = map[string]string{"ana": c.Operators["ana"]} },
		"root /etc":         func(c *Config) { c.Roots = []RootConfig{{Path: "/etc"}} },
		"home dir":          func(c *Config) { c.Roots = []RootConfig{{Path: "/home/ana"}} },
		"quarantine inside": func(c *Config) { c.QuarantineDir = filepath.Join(e.www, "q") },
		"state inside":      func(c *Config) { c.StateDir = filepath.Join(e.www, "s") },
		"http lists":        func(c *Config) { c.Collector.ListsURL = "http://x/" },
		"slow cycle":        func(c *Config) { c.CycleSeconds = 11 },
		"relative state":    func(c *Config) { c.StateDir = "state" },
		"thaw with one":     func(c *Config) { c.RequiredThaw = 1 },
		"mutable escapes":   func(c *Config) { c.Roots = []RootConfig{{Path: e.www, Mutable: []string{"../x"}}} },
	} {
		cc := c
		cc.Operators = map[string]string{}
		for k, v := range c.Operators {
			cc.Operators[k] = v
		}
		mut(&cc)
		b, _ := json.Marshal(cc)
		p := filepath.Join(e.base, "bad.json")
		_ = os.WriteFile(p, b, 0o600)
		if _, err := newDaemonFromFile(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestManifestAndSignRefusals(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"manifest", "--root", "/etc", "--source", "operator", "--out", filepath.Join(t.TempDir(), "l.json")}, &out, &errb); code == 0 {
		t.Fatal("manifest of /etc")
	}
	k := filepath.Join(t.TempDir(), "k")
	if _, err := agent.Keygen(k); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"sign", "--key", k, "--key-id", "a", "--host", "h", "--seq", "1", "--action", "freeze", "--accept", "bad"}, &out, &errb); code == 0 {
		t.Fatal("a malformed accept")
	}
}

func TestHealExampleConfigIsStrictlyValid(t *testing.T) {
	if _, err := readConfig("../../packaging/examples/heal.json.example"); err != nil {
		t.Fatal(err)
	}
}
