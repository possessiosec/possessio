// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-fence is the optional, privileged companion of the
// sensor (spec/suite/fence.md): it pulls signed commands from the control
// plane and keeps at most one firewall rule per application port that lets
// only the gate in. It never listens on a socket.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/cli"
	"possessio/sensor/internal/dnsq"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/fence"
	"possessio/sensor/internal/outbound"
	"possessio/sensor/internal/signed"
	"possessio/sensor/internal/spool"
	"possessio/sensor/internal/statefile"
	"possessio/sensor/internal/strictjson"
	"possessio/sensor/internal/transport"
)

var version = "0.1.0-dev"

// Paths of the firewall tools; only these run (BK-N119).
type Paths struct {
	IPTables  string `json:"iptables,omitempty"`
	IP6Tables string `json:"ip6tables,omitempty"`
	NFT       string `json:"nft,omitempty"`
	Netsh     string `json:"netsh,omitempty"`
}

// CollectorConfig is where envelopes go and commands come from.
type CollectorConfig struct {
	URL         string `json:"url"`
	CommandsURL string `json:"commands_url"`
	PinSHA256   string `json:"pin_sha256"`
	ClientCert  string `json:"client_cert"`
	ClientKey   string `json:"client_key"`
}

// Config is the local, root-owned file (BK-N113). It shares nothing with
// the sensor's configuration.
type Config struct {
	FenceID              string            `json:"fence_id"`
	Host                 string            `json:"host"`
	StateDir             string            `json:"state_dir"`
	KeyFile              string            `json:"key_file"`
	Ports                []uint16          `json:"ports"`
	Operators            map[string]string `json:"operators"`
	RequiredApply        int               `json:"required_apply,omitempty"`
	ConfirmWindowSeconds int               `json:"confirm_window_seconds,omitempty"`
	Backend              string            `json:"backend,omitempty"` // auto, nft, iptables, netsh
	Paths                Paths             `json:"paths,omitempty"`
	Collector            CollectorConfig   `json:"collector"`
	HealthURL            string            `json:"health_url,omitempty"`
	PollSeconds          int               `json:"poll_seconds,omitempty"`
	SpoolBytes           int64             `json:"spool_bytes,omitempty"`
	// NoIPv6 skips ip6tables on hosts whose kernel has no IPv6 filter
	// table; otherwise an apply there fails and is rolled back.
	NoIPv6 bool `json:"no_ipv6,omitempty"`
	// Egress enables the egress capability (host-containment.md section 4). Off when absent.
	Egress *EgressConfig `json:"egress,omitempty"`
}

// AllowEntry is a destination the local configuration always allows (BK-N213).
type AllowEntry struct {
	Addr  string `json:"addr"`
	Port  uint16 `json:"port"`
	Proto string `json:"proto"`
	Why   string `json:"why"`
}

// EgressConfig is the local, root-owned part of the egress capability.
type EgressConfig struct {
	Enabled        bool         `json:"enabled"`
	Resolvers      []string     `json:"resolvers"`
	TimeServers    []string     `json:"time_servers,omitempty"`
	AlwaysAllow    []AllowEntry `json:"always_allow,omitempty"`
	MetadataExtra  []string     `json:"metadata_extra,omitempty"`
	AllowMetadata  bool         `json:"allow_metadata,omitempty"`
	RequiredLoosen int          `json:"required_loosen,omitempty"`
}

const (
	defaultPoll   = 30 * time.Second
	heartbeatGap  = 60 * time.Second
	clearRequest  = "clear.request"
	maxCommands   = 20
	healthTimeout = 10 * time.Second
)

type daemon struct {
	cfg       Config
	fence     *fence.Fence
	sealer    *envelope.Sealer
	spool     *spool.Spool
	client    *transport.Client
	reached   bool
	lastBeat  time.Time
	errors    int64
	healthCli *http.Client
	root      *os.Root // diretório de estado, aberto uma vez: nenhum nome sai dele
}

// openInDir abre um arquivo passado pelo operador pela pasta que o contém (os.Root): o nome final não pode ser
// um link que leve para fora dessa pasta.
func openInDir(path string) (*os.File, error) {
	p := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() // o arquivo aberto continua válido
	return root.Open(filepath.Base(p))
}

// readInDir lê até 1 MiB de um arquivo passado pelo operador, aberto por openInDir.
func readInDir(path string) ([]byte, error) {
	f, err := openInDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

func readConfig(path string) (Config, error) {
	var c Config
	f, err := openInDir(path) // arquivo de configuração passado pelo operador (root)
	if err != nil {
		return c, err
	}
	defer func() { _ = f.Close() }() // só leitura
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return c, err
	}
	if err := strictjson.Decode(raw, &c); err != nil {
		return c, fmt.Errorf("config: %v", err)
	}
	return c, nil
}

func absOK(p string) bool { return p == "" || filepath.IsAbs(p) }

// stateDirOf confere o state_dir da configuração: absoluto e sem componente "..", devolvido limpo. Todo
// arquivo do fence fica abaixo dele (d.state junta só o Base do nome).
func stateDirOf(p string) (string, error) {
	for _, part := range strings.Split(filepath.ToSlash(p), "/") {
		if part == ".." {
			return "", errors.New("config: state_dir must not contain parent (dot-dot) elements")
		}
	}
	c := filepath.Clean(p)
	if !filepath.IsAbs(c) {
		return "", errors.New("config: state_dir must be an absolute path")
	}
	return c, nil
}

// egressLookup is replaced in tests; nil resolves through the configured resolvers.
var egressLookup fence.LookupFunc

// toolExists is replaced in tests.
var toolExists = func(p string) bool {
	fi, err := os.Stat(p) // follows the alternatives symlinks of Debian and EL
	return err == nil && fi.Mode().IsRegular()
}

// find returns the configured path, or the first candidate that exists.
func find(configured string, candidates ...string) string {
	if configured != "" {
		if toolExists(configured) {
			return configured
		}
		return ""
	}
	for _, c := range candidates {
		if toolExists(c) {
			return c
		}
	}
	return ""
}

// backendOf picks the host's own firewall tool (BK-N119). Distributions put
// it in /sbin (EL6, Alpine) or /usr/sbin (Debian 10+, Ubuntu, EL8+). The
// fence brings no firewall of its own: a host without one is refused.
func backendOf(c Config) (fence.Backend, []string, error) {
	p := c.Paths
	if !absOK(p.IPTables) || !absOK(p.IP6Tables) || !absOK(p.NFT) || !absOK(p.Netsh) {
		return nil, nil, errors.New("config: tool paths must be absolute")
	}
	nft := find(p.NFT, "/usr/sbin/nft", "/sbin/nft")
	ipt := find(p.IPTables, "/usr/sbin/iptables", "/sbin/iptables")
	ip6 := find(p.IP6Tables, "/usr/sbin/ip6tables", "/sbin/ip6tables")
	if p.IPTables == "" && ipt != "" && ip6 != "" && filepath.Dir(ipt) != filepath.Dir(ip6) {
		ip6 = find("", filepath.Join(filepath.Dir(ipt), "ip6tables"))
	}
	kind := c.Backend
	if kind == "" || kind == "auto" {
		switch {
		case runtime.GOOS == "windows":
			kind = "netsh"
		case nft != "":
			kind = "nft"
		case ipt != "":
			kind = "iptables"
		default:
			return nil, nil, errors.New("config: no firewall tool found (nft or iptables in /usr/sbin or /sbin); the fence uses the host firewall and brings none")
		}
	}
	var b fence.Backend
	switch kind {
	case "nft":
		if nft == "" {
			return nil, nil, errors.New("config: nft not found")
		}
		b = fence.NFT{Path: nft}
	case "iptables":
		if ipt == "" {
			return nil, nil, errors.New("config: iptables not found")
		}
		if c.NoIPv6 {
			ip6 = ""
		}
		b = fence.IPTables{IPTables: ipt, IP6Tables: ip6}
	case "netsh":
		b = fence.Netsh{Path: or(p.Netsh, `C:\Windows\System32\netsh.exe`)}
	default:
		return nil, nil, errors.New("config: backend must be auto, nft, iptables or netsh")
	}
	return b, b.Paths(), nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func https(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// newDaemonFromFile loads and checks everything before any command runs.
func newDaemonFromFile(path string, runner fence.Runner) (*daemon, error) {
	c, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	switch {
	case c.FenceID == "" || c.Host == "" || c.StateDir == "" || c.KeyFile == "":
		return nil, errors.New("config: fence_id, host, state_dir and key_file are required")
	case !https(c.Collector.URL) || !https(c.Collector.CommandsURL):
		return nil, errors.New("config: collector url and commands_url must be https")
	case c.HealthURL != "" && !strings.HasPrefix(c.HealthURL, "http://") && !strings.HasPrefix(c.HealthURL, "https://"):
		return nil, errors.New("config: health_url must be http or https")
	}
	if c.StateDir, err = stateDirOf(c.StateDir); err != nil {
		return nil, err
	}
	ops := map[string]ed25519.PublicKey{}
	for id, b64 := range c.Operators {
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("config: operator %s: not a raw Ed25519 public key", id)
		}
		ops[id] = b
	}
	b, paths, err := backendOf(c)
	if err != nil {
		return nil, err
	}
	if runner == nil {
		runner = fence.ExecRunner{Allowed: paths}
	}
	pin, err := hex.DecodeString(c.Collector.PinSHA256)
	if err != nil || len(pin) != 32 {
		return nil, errors.New("config: pin_sha256 must be 64 hex characters")
	}
	key, err := agent.LoadKey(c.KeyFile)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(c.Collector.ClientCert, c.Collector.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("config: client certificate: %v", err)
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(c.StateDir)
	if err != nil {
		return nil, err
	}
	var st fence.State
	_ = readJSON(root, "state.json", &st) // ausente no primeiro início: sem regras
	ep, err := egressOf(c, b, egressLookup)
	if err != nil {
		return nil, err
	}
	pol := fence.Policy{Host: c.Host, Ports: c.Ports, Operators: ops, RequiredApply: c.RequiredApply,
		ConfirmWindow: time.Duration(c.ConfirmWindowSeconds) * time.Second, Egress: ep}
	f, err := fence.New(pol, b, runner, st)
	if err != nil {
		return nil, err
	}
	sp, err := spool.Open(filepath.Join(c.StateDir, "spool"), c.SpoolBytes)
	if err != nil {
		return nil, err
	}
	d := &daemon{cfg: c, fence: f, spool: sp, root: root, client: transport.New(c.Collector.URL, cert, pin),
		healthCli: &http.Client{Timeout: healthTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	var ch struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev"`
	}
	if readJSON(root, "chain.json", &ch) == nil && ch.Seq > 0 {
		d.sealer = envelope.NewSealer(c.FenceID, key, ch.Seq, ch.Prev)
	} else {
		d.sealer = envelope.NewSealer(c.FenceID, key, 0, "")
		d.sealer.Restart = true
	}
	f.Health = d.healthy
	return d, nil
}

// state é o nome de um arquivo do diretório de estado, relativo a d.root; Base tira qualquer pasta do nome.
func (d *daemon) state(name string) string { return filepath.Base(name) }

// healthy: the control plane answered the last poll and, when set, the
// health URL through the gate answers 2xx or 3xx (BK-N118).
func (d *daemon) healthy() bool {
	if !d.reached {
		return false
	}
	if d.cfg.HealthURL == "" {
		return true
	}
	resp, err := d.healthCli.Get(d.cfg.HealthURL)
	if err != nil {
		return false
	}
	_ = resp.Body.Close() // corpo não é lido
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

// record seals a report, writes it to the root-only local log (BK-N121).
func (d *daemon) record(r fence.Report, now time.Time) {
	if b, err := json.Marshal(map[string]interface{}{"at": now.UTC().Format(time.RFC3339), "report": r}); err == nil {
		// Trilha local de auditoria (BK-N121): falha de escrita conta como erro e vai no próximo heartbeat.
		if f, err := d.root.OpenFile(d.state("audit.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600); err == nil {
			_, werr := f.Write(append(b, '\n'))
			if cerr := f.Close(); werr != nil || cerr != nil {
				d.errors++
			}
		} else {
			d.errors++
		}
	}
	d.seal(envelope.KindEvent, r, now)
}

func (d *daemon) seal(kind string, payload interface{}, now time.Time) {
	w, err := d.sealer.Seal(kind, payload, now)
	if err != nil {
		d.errors++
		return
	}
	if err := d.spool.Put(w); err != nil {
		d.errors++
	}
	seq, prev := d.sealer.Position()
	if err := writeJSON(d.root, d.state("chain.json"), map[string]interface{}{"seq": seq, "prev": prev}); err != nil {
		d.errors++
	}
}

func (d *daemon) persist() {
	if err := writeJSON(d.root, d.state("state.json"), d.fence.State()); err != nil {
		d.errors++
	}
}

// clearIfRequested honours a local break-glass made while running.
func (d *daemon) clearIfRequested(now time.Time) {
	if _, err := d.root.Stat(d.state(clearRequest)); err != nil {
		return
	}
	reps := d.fence.Clear()
	// The clear command already wrote its own reports to cleared.json; this
	// second pass only drops the rules from memory, so it is not reported
	// twice.
	if _, err := d.root.Stat(d.state("cleared.json")); err != nil {
		for _, r := range reps {
			d.record(r, now)
		}
	}
	// Pedido que não sai seria atendido de novo a cada ciclo, desfazendo regras aplicadas depois.
	if err := d.root.Remove(d.state(clearRequest)); err != nil && !os.IsNotExist(err) {
		d.errors++
	}
	d.persist()
}

func (d *daemon) start(now time.Time) {
	d.record(d.fence.PolicyReport(), now) // the panel shows the keys and quorum read here
	for _, r := range d.fence.Start(now) {
		d.record(r, now)
	}
	d.persist()
}

// cycle pulls commands, runs the timers and ships the audit.
func (d *daemon) cycle(now time.Time) {
	d.clearIfRequested(now)
	d.flushPendingClear(now)
	u := d.cfg.Collector.CommandsURL
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	body, err := d.client.Get(u + sep + "host=" + url.QueryEscape(d.cfg.Host) + "&after=" + strconv.FormatUint(d.fence.State().LastSeq, 10))
	d.reached = err == nil
	if err != nil {
		d.errors++
	} else if len(body) > 0 {
		var cmds []json.RawMessage
		if json.Unmarshal(body, &cmds) != nil {
			d.errors++
		}
		if len(cmds) > maxCommands {
			cmds = cmds[:maxCommands]
		}
		for _, w := range cmds {
			d.clearIfRequested(now)
			r, _ := d.fence.Handle(w, now)
			d.record(r, now)
			d.persist()
		}
	}
	d.clearIfRequested(now)
	for _, r := range d.fence.Tick(now) {
		d.record(r, now)
	}
	d.persist()
	if now.Sub(d.lastBeat) >= heartbeatGap {
		d.lastBeat = now
		st := d.fence.State()
		var active []fence.Active
		for _, a := range st.Active {
			active = append(active, *a)
		}
		d.seal(envelope.KindHeartbeat, map[string]interface{}{
			"version": version, "component": "possessio-fence", "os": runtime.GOOS, "arch": runtime.GOARCH,
			"last_seq": st.LastSeq, "active": active, "errors": d.errors, "egress": st.Egress,
			"dropped": d.spool.Dropped(), "pending": d.spool.Len(),
		}, now)
	}
	if _, err := transport.Flush(d.spool, d.client); err != nil {
		d.errors++
	}
}

// flushPendingClear seals the reports of a clear made while no daemon ran.
func (d *daemon) flushPendingClear(now time.Time) {
	p := d.state("cleared.json")
	var reps []fence.Report
	if readJSON(d.root, p, &reps) != nil {
		return
	}
	for _, r := range reps {
		d.record(r, now)
	}
	// Se o arquivo não sai, os mesmos relatórios seriam selados de novo no próximo início.
	if err := d.root.Remove(p); err != nil && !os.IsNotExist(err) {
		d.errors++
	}
}

// runClear is the break-glass of BK-N122: it needs no control plane.
func runClear(cfgPath string, runner fence.Runner, stdout, stderr io.Writer) (code int) {
	cout := cli.New(stdout)
	cerr := cli.New(stderr)
	defer func() { code = cli.Exit(code, cout, cerr) }() // saída que falhou não passa por lida
	d, err := newDaemonFromFile(cfgPath, runner)
	if err != nil {
		cerr.Println(err)
		return 1
	}
	reps := d.fence.Clear()
	d.persist()
	var prev []fence.Report
	_ = readJSON(d.root, d.state("cleared.json"), &prev) // ausente: nenhum clear pendente
	if err := writeJSON(d.root, d.state("cleared.json"), append(prev, reps...)); err != nil {
		cerr.Println(err)
	}
	// A running daemon drops its in-memory rule on its next cycle.
	if err := d.root.WriteFile(d.state(clearRequest), []byte("1"), 0o600); err != nil {
		// As regras do firewall já saíram; só o daemon em execução não vai saber. Avisa e falha.
		cerr.Println("regras removidas, mas o pedido ao daemon não foi gravado:", err)
		return 1
	}
	for _, r := range reps {
		for _, x := range r.Ran {
			cout.Printf("%s exit=%d\n", strings.Join(x.Argv, " "), x.Exit)
		}
	}
	cout.Printf("cleared %d port(s); reported at the next contact\n", len(reps))
	return 0
}

// readJSON lê name dentro de root (o diretório de estado).
func readJSON(root *os.Root, name string, v interface{}) error {
	b, err := root.ReadFile(name)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeJSON grava name dentro de root por arquivo temporário e rename, sem sair do diretório de estado.
func writeJSON(root *os.Root, name string, v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := name + ".tmp"
	if err := root.WriteFile(tmp, b, 0o600); err != nil {
		_ = root.Remove(tmp) // limpeza; o erro que importa é o da escrita
		return err
	}
	return root.Rename(tmp, name)
}

const usage = `usage: possessio-fence <command>
  version                          print version and platform
  keygen --out FILE                create an Ed25519 key (fence or operator)
  sign --key F --key-id ID --host H --seq N --action A --port P [--allow NETS]
       [--plan-hash H] [--accept-unseen-gate] [--ttl 10m]
  sign ... --action A (--egress-file POLICY.json | --egress) [--plan-hash H]
                                   an egress command (host-containment.md)
                                   print a signed command (stand-in for the panel)
  add-signature --key F --key-id ID --in FILE
                                   add a second operator's signature
  run --config FILE [--once]       run the fence
  clear --config FILE              remove every fence rule now, without the control plane
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) (code int) {
	cout := cli.New(stdout)
	cerr := cli.New(stderr)
	defer func() { code = cli.Exit(code, cout, cerr) }() // saída que falhou não passa por lida
	if len(args) == 0 {
		cerr.Print(usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "version":
		cout.Printf("possessio-fence %s os=%s arch=%s go=%s\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "keygen":
		out := fs.String("out", "", "key file")
		if fs.Parse(args[1:]) != nil || *out == "" {
			return 2
		}
		pub, err := agent.Keygen(*out)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		cout.Printf("public key: %s\n", base64.StdEncoding.EncodeToString(pub))
		return 0
	case "sign":
		key := fs.String("key", "", "operator key")
		kid := fs.String("key-id", "", "operator id in the fence configuration")
		host := fs.String("host", "", "target host id")
		seq := fs.Uint64("seq", 0, "sequence, greater than the last executed")
		action := fs.String("action", "", "simulate, apply, confirm or remove")
		port := fs.Uint("port", 0, "application port")
		allow := fs.String("allow", "", "comma separated allowed networks (the gate)")
		plan := fs.String("plan-hash", "", "plan hash of the simulation (apply)")
		unseen := fs.Bool("accept-unseen-gate", false, "apply although no allowed source was seen")
		ttl := fs.Duration("ttl", 10*time.Minute, "validity, at most 15m")
		egressFile := fs.String("egress-file", "", "egress policy JSON (posture, dests, reason): an egress command")
		egressRemove := fs.Bool("egress", false, "an egress command without a policy (remove)")
		if fs.Parse(args[1:]) != nil || *key == "" || *kid == "" || *host == "" || *seq == 0 || *action == "" || *port > 65535 ||
			(*port == 0 && *egressFile == "" && !*egressRemove) {
			cerr.Print(usage)
			return 2
		}
		priv, err := agent.LoadKey(*key)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		id := make([]byte, 16)
		rand.Read(id)
		now := time.Now().UTC()
		c := fence.Command{V: 1, ID: hex.EncodeToString(id), Host: *host, Seq: *seq,
			IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(*ttl).Format(time.RFC3339),
			Action: *action, Rule: fence.Rule{Port: uint16(*port), Proto: "tcp", Allow: split(*allow)},
			PlanHash: *plan, AcceptUnseenGate: *unseen}
		if *egressFile != "" || *egressRemove {
			c.Rule = fence.Rule{}
			c.Egress = &fence.EgressRule{}
			if *egressFile != "" {
				raw, err := statefile.ReadCapped(*egressFile, signed.MaxWire) // política passada pelo operador
				if err != nil {
					cerr.Println(err)
					return 1
				}
				if err := strictjson.Decode(raw, c.Egress); err != nil {
					cerr.Println("egress-file:", err)
					return 1
				}
			}
		}
		w, err := fence.Sign(c, nil, *kid, priv)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		cout.Println(string(w))
		return 0
	case "add-signature":
		key := fs.String("key", "", "operator key")
		kid := fs.String("key-id", "", "operator id")
		in := fs.String("in", "", "signed command file")
		if fs.Parse(args[1:]) != nil || *key == "" || *kid == "" || *in == "" {
			return 2
		}
		priv, err := agent.LoadKey(*key)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		b, err := readInDir(*in) // comando a assinar, passado pelo operador
		if err != nil {
			cerr.Println(err)
			return 1
		}
		w, err := fence.AddSignature([]byte(strings.TrimSpace(string(b))), *kid, priv)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		cout.Println(string(w))
		return 0
	case "clear":
		cfg := fs.String("config", "", "configuration file")
		if fs.Parse(args[1:]) != nil || *cfg == "" {
			return 2
		}
		return runClear(*cfg, nil, stdout, stderr)
	case "run":
		cfg := fs.String("config", "", "configuration file")
		once := fs.Bool("once", false, "one cycle and exit")
		if fs.Parse(args[1:]) != nil || *cfg == "" {
			return 2
		}
		d, err := newDaemonFromFile(*cfg, nil)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		d.start(time.Now())
		d.cycle(time.Now())
		if *once {
			return 0
		}
		poll := defaultPoll
		if d.cfg.PollSeconds >= 10 {
			poll = time.Duration(d.cfg.PollSeconds) * time.Second
		}
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		tk := time.NewTicker(poll)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				// Rules stay: a confirmed rule outlives a restart by design,
				// and a provisional one is removed at the next start.
				return 0
			case <-tk.C:
				d.cycle(time.Now())
			}
		}
	}
	cerr.Print(usage)
	return 2
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// lookupThrough resolves a name only through the configured resolvers, in
// order, and keeps the first answer (BK-N212). AAAA is asked only when the
// backend filters IPv6.
func lookupThrough(resolvers []netip.Addr, v6 bool) fence.LookupFunc {
	return func(name string) ([]netip.Addr, time.Duration, error) {
		var lastErr error = errors.New("no resolver answered")
		for _, r := range resolvers {
			srv := netip.AddrPortFrom(r, 53)
			as, ttl, err := dnsq.Query(srv, name, dnsq.TypeA, 3*time.Second)
			if err != nil {
				lastErr = err
				continue
			}
			if v6 {
				if as6, ttl6, err6 := dnsq.Query(srv, name, dnsq.TypeAAAA, 3*time.Second); err6 == nil {
					as = append(as, as6...)
					if len(as6) > 0 && (ttl6 < ttl || len(as) == len(as6)) {
						ttl = ttl6
					}
				}
			}
			return as, ttl, nil
		}
		return nil, 0, lastErr
	}
}

func addrs(list []string, what string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range list {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("config: egress %s: %q is not an address", what, s)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// fixedOf is the destination of one URL of the configuration: the fence
// must always reach its control plane, its collector and the health URL
// (BK-N213). A name is resolved now, through the configured resolvers.
func fixedOf(raw, why string, lookup fence.LookupFunc) ([]fence.Fixed, error) {
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("config: %s: bad url", why)
	}
	port := uint16(443)
	if u.Scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("config: %s: bad port", why)
		}
		port = uint16(n)
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		return []fence.Fixed{{Addr: a.Unmap(), Port: port, Proto: "tcp", Why: why}}, nil
	}
	as, _, err := lookup(strings.ToLower(u.Hostname()))
	if err != nil || len(as) == 0 {
		return nil, fmt.Errorf("config: egress: %s %s does not resolve through the configured resolvers", why, u.Hostname())
	}
	var out []fence.Fixed
	for _, a := range as {
		out = append(out, fence.Fixed{Name: u.Hostname(), Addr: a.Unmap(), Port: port, Proto: "tcp", Why: why})
	}
	return out, nil
}

// egressOf builds the egress capability on the same firewall tool as the
// inbound rules. lookup nil means the configured resolvers over the network.
func egressOf(c Config, inbound fence.Backend, lookup fence.LookupFunc) (*fence.EgressPolicy, error) {
	e := c.Egress
	if e == nil || !e.Enabled {
		return nil, nil
	}
	ep := &fence.EgressPolicy{AllowMetadata: e.AllowMetadata, RequiredLoosen: e.RequiredLoosen}
	var err error
	if ep.Resolvers, err = addrs(e.Resolvers, "resolvers"); err != nil {
		return nil, err
	}
	if len(ep.Resolvers) == 0 {
		return nil, errors.New("config: egress needs at least one resolver: name lookups go only there")
	}
	if ep.TimeServers, err = addrs(e.TimeServers, "time_servers"); err != nil {
		return nil, err
	}
	switch b := inbound.(type) {
	case fence.IPTables:
		ep.Backend = fence.IPTablesEgress(b)
	case fence.NFT:
		ep.Backend = fence.NFTEgress(b)
	case fence.Netsh:
		ep.Backend = fence.NetshEgress(b)
	default:
		return nil, errors.New("config: egress: unknown backend")
	}
	if lookup == nil {
		lookup = lookupThrough(ep.Resolvers, ep.Backend.FiltersIPv6())
	}
	ep.Lookup = lookup
	ep.Metadata = append([]netip.Prefix(nil), outbound.MetadataDefault...)
	for _, m := range e.MetadataExtra {
		p, err := netip.ParsePrefix(m)
		if err != nil {
			a, aerr := netip.ParseAddr(m)
			if aerr != nil {
				return nil, fmt.Errorf("config: egress metadata_extra: %q", m)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		ep.Metadata = append(ep.Metadata, p.Masked())
	}
	for _, x := range e.AlwaysAllow {
		a, err := netip.ParseAddr(x.Addr)
		if err != nil || (x.Proto != "tcp" && x.Proto != "udp") || x.Port == 0 || x.Why == "" {
			return nil, fmt.Errorf("config: egress always_allow: %q needs an address, tcp or udp, a port and why", x.Addr)
		}
		ep.Fixed = append(ep.Fixed, fence.Fixed{Addr: a.Unmap(), Port: x.Port, Proto: x.Proto, Why: x.Why})
	}
	for _, u := range []struct{ raw, why string }{{c.Collector.URL, "collector"}, {c.Collector.CommandsURL, "control plane"}, {c.HealthURL, "health"}} {
		fx, err := fixedOf(u.raw, u.why, lookup)
		if err != nil {
			return nil, err
		}
		ep.Fixed = append(ep.Fixed, fx...)
	}
	return ep, nil
}
