// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-collector is a minimal reference collector for pilots:
// mTLS, chain verification, silence alarms and code indicators, one JSON line
// per result on stdout for a SIEM. It runs on a supported, hardened host.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/enroll"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/indicators"
)

type jsonSink struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *jsonSink) emit(v map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v["at"] = time.Now().UTC().Format(time.RFC3339)
	// Saída de log do coletor de referência: sem para onde relatar uma falha de escrita.
	_ = json.NewEncoder(s.w).Encode(v)
}

// Accepted logs metadata; event content is evaluated and never echoed.
func (s *jsonSink) Accepted(r collector.Result) {
	e := r.Envelope
	out := map[string]interface{}{"result": "accepted", "sensor": e.Sensor, "seq": e.Seq, "kind": e.Kind}
	if r.Alarm != "" {
		out["alarm"] = r.Alarm
	}
	if e.Kind == envelope.KindHeartbeat {
		if h := heartbeatHost(e.Payload); h != nil {
			out["host"] = h
		}
	}
	if e.Kind == envelope.KindEvent {
		var ev struct {
			Event        string   `json:"event"`
			Path         string   `json:"path"`
			Content      []byte   `json:"content"`
			Indicators   []string `json:"indicators"`
			NotEvaluated string   `json:"not_evaluated"`
			From         string   `json:"from"`
			To           string   `json:"to"`
			Reason       string   `json:"reason"`
			Value        string   `json:"value"`
			Result       string   `json:"result"`
			Port         uint16   `json:"port"`
			Action       string   `json:"action"`
			PlanHash     string   `json:"plan_hash"`
			CommandSeq   uint64   `json:"seq"`
			Flows        []struct {
				Dir   string `json:"dir"`
				Local string `json:"local"`
				Peer  string `json:"peer"`
				Port  uint16 `json:"port"`
				Proto string `json:"proto"`
				Count int    `json:"count"`
			} `json:"flows"`
			Policy *struct {
				Host           string   `json:"host"`
				Ports          []uint16 `json:"ports"`
				RequiredApply  int      `json:"required_apply"`
				ConfirmSeconds int      `json:"confirm_seconds"`
				Operators      []struct {
					ID     string `json:"id"`
					SHA256 string `json:"sha256"`
				} `json:"operators"`
			} `json:"policy"`
			Plan *struct {
				WouldBlock        []string `json:"would_block"`
				AllowedSourceSeen bool     `json:"allowed_source_seen"`
			} `json:"plan"`
			Updates *struct {
				ID           string   `json:"id"`
				Version      string   `json:"version"`
				Pretty       string   `json:"pretty"`
				EOL          string   `json:"eol"`
				Supported    string   `json:"supported"`
				Source       string   `json:"source"`
				Pending      int      `json:"pending"`
				Security     int      `json:"security"`
				ListsAge     int      `json:"lists_age_days"`
				Packages     []string `json:"packages"`
				Note         string   `json:"note"`
				MinSupported string   `json:"min_supported"`
				Recommend    string   `json:"recommend"`
				RecommendEOL string   `json:"recommend_eol"`
				Shirudo      *struct {
					Present  bool     `json:"present"`
					Evidence []string `json:"evidence"`
					BPFLSM   bool     `json:"bpf_lsm"`
					TPM      bool     `json:"tpm"`
					Signed   bool     `json:"signed_loader"`
					Ready    string   `json:"ready"`
				} `json:"shirudo"`
			} `json:"updates"`
			Bypass []struct {
				Remote string `json:"remote"`
				Port   uint16 `json:"port"`
				Source string `json:"source"`
				Count  int    `json:"count"`
			} `json:"bypass"`
			Capability string          `json:"capability"`
			Learn      json.RawMessage `json:"learn"`
			Frozen     bool            `json:"frozen"`
			Blocked    []struct {
				Kind  string `json:"kind"`
				Dst   string `json:"dst"`
				Port  uint16 `json:"port"`
				Proto string `json:"proto"`
				UID   string `json:"uid"`
				Count int    `json:"count"`
				Last  string `json:"last"`
			} `json:"blocked"`
			Egress *struct {
				Phase string            `json:"phase"`
				Dests []json.RawMessage `json:"dests"`
			} `json:"egress"`
			EgressPlan *struct {
				WouldBlock         []json.RawMessage `json:"would_block"`
				EstablishedBlocked []string          `json:"established_blocked"`
			} `json:"egress_plan"`
			Events []struct {
				Root   string `json:"root"`
				Path   string `json:"path"`
				Action string `json:"action"`
				Result string `json:"result"`
				Reason string `json:"reason"`
			} `json:"events"`
		}
		if json.Unmarshal(e.Payload, &ev) == nil {
			out["event"] = ev.Event
			if ev.Path != "" {
				out["path"] = ev.Path
			}
			switch {
			case ev.Event == "analysis_mode_change": // BK-N57: every fallback is an alarm
				out["alarm"] = "analysis_mode_change"
				out["from"], out["to"], out["reason"], out["value"] = ev.From, ev.To, ev.Reason, ev.Value
			case strings.HasPrefix(ev.Event, "learn_"): // sensor-learn.md BK-AP24: what the console builds the profile from
				if l, alarm := learnOut(ev.Event, ev.Learn); l != nil {
					out["learn"] = l
					if alarm != "" {
						out["alarm"] = alarm
					}
				}
			case ev.Event == "bypass_detected": // BK-N103
				out["alarm"], out["bypass"] = "bypass", ev.Bypass
			case ev.Event == "egress_blocked": // host-containment BK-N217: blocked attempts, the console counts them
				bl := []map[string]interface{}{}
				out["alarm"] = "egress_blocked"
				for i, b := range ev.Blocked {
					if i >= 256 {
						break
					}
					if b.Kind == "newint" {
						out["alarm"] = "egress.new_internal" // section 4: internal never seen
					}
					bl = append(bl, map[string]interface{}{"kind": capped(b.Kind), "dst": capped(b.Dst), "port": b.Port, "proto": capped(b.Proto),
						"uid": capped(b.UID), "count": b.Count, "last": capped(b.Last)})
				}
				out["blocked"] = bl
			case ev.Event == "egress_learned" && ev.Egress != nil: // BK-N205: the proposal an operator signs
				out["egress_phase"], out["egress_dests"] = capped(ev.Egress.Phase), len(ev.Egress.Dests)
			case strings.HasPrefix(ev.Event, "heal_"): // host-containment BK-N251: every heal step is audited
				out["heal_result"], out["action"], out["reason"], out["frozen"] = ev.Result, capped(ev.Action), capped(ev.Reason), ev.Frozen
				if ev.PlanHash != "" { // BK-N232: the freeze must name it
					out["plan_hash"] = capped(ev.PlanHash)
				}
				if ev.CommandSeq > 0 {
					out["command_seq"] = ev.CommandSeq
				}
				switch {
				case ev.Event == "heal_command" && ev.Result == "refused":
					out["alarm"] = "heal_refused"
				case ev.Event == "heal_cycle" || (ev.Event == "heal_command" && ev.Action == "freeze"):
					if len(ev.Events) > 0 {
						out["alarm"] = "heal_acted"
					}
				case ev.Event == "heal_local_thaw":
					out["alarm"] = "heal_thawed_locally"
				case ev.Event == "heal_quarantine_quota":
					out["alarm"] = "heal_quota"
				}
				evs := []map[string]string{}
				for i, x := range ev.Events {
					if i >= 100 {
						break
					}
					evs = append(evs, map[string]string{"root": capped(x.Root), "path": capped(x.Path), "action": capped(x.Action), "result": capped(x.Result), "reason": capped(x.Reason)})
				}
				if len(evs) > 0 {
					out["heal_events"] = evs
				}
			case ev.Event == "rolled_back" || ev.Event == "cleared" || ev.Event == "drift_reapplied" ||
				(ev.Event == "fence_command" && ev.Result == "refused"): // BK-N118, BK-N121, BK-N122
				out["alarm"] = map[string]string{"rolled_back": "fence_rolled_back", "cleared": "fence_cleared",
					"drift_reapplied": "fence_drift", "fence_command": "fence_refused"}[ev.Event]
				out["reason"], out["port"] = ev.Reason, ev.Port
				if ev.Capability != "" {
					out["capability"] = capped(ev.Capability)
				}
				if ev.CommandSeq > 0 { // which command was refused, for the console and the operator
					out["command_seq"] = ev.CommandSeq
				}
			case ev.Event == "flows": // aggregated connections for the console's map, capped
				fl := []map[string]interface{}{}
				for i, f := range ev.Flows {
					if i >= 256 {
						break
					}
					fl = append(fl, map[string]interface{}{"dir": capped(f.Dir), "local": capped(f.Local), "peer": capped(f.Peer),
						"port": f.Port, "proto": capped(f.Proto), "count": f.Count})
				}
				out["flows"] = fl
			case ev.Event == "os_updates" && ev.Updates != nil: // BK-N273: what the legacy host is missing; never acted on
				u := ev.Updates
				pk := []string{}
				for i, n := range u.Packages {
					if i >= 20 {
						break
					}
					pk = append(pk, capped(n))
				}
				out["os_updates"] = map[string]interface{}{"id": capped(u.ID), "version": capped(u.Version), "pretty": capped(u.Pretty),
					"eol": capped(u.EOL), "supported": capped(u.Supported), "source": capped(u.Source), "pending": u.Pending,
					"security": u.Security, "lists_age_days": u.ListsAge, "packages": pk, "note": capped(u.Note),
					"min_supported": capped(u.MinSupported), "recommend": capped(u.Recommend), "recommend_eol": capped(u.RecommendEOL)}
				if sh := u.Shirudo; sh != nil { // S-0053: protected base seen on the legacy host, read from files only
					out["os_updates"].(map[string]interface{})["shirudo"] = map[string]interface{}{"present": sh.Present,
						"evidence": capped(strings.Join(sh.Evidence, " ")), "bpf_lsm": sh.BPFLSM, "tpm": sh.TPM, "signed_loader": sh.Signed, "ready": capped(sh.Ready)}
				}
				if u.Supported == "no" {
					out["alarm"] = "os_unsupported"
				}
			case ev.Event == "policy" && ev.Policy != nil: // keys and quorum the fence accepts, for the console
				p := ev.Policy
				ops := []map[string]string{}
				for i, o := range p.Operators {
					if i >= 32 {
						break
					}
					ops = append(ops, map[string]string{"id": capped(o.ID), "sha256": capped(o.SHA256)})
				}
				ports := p.Ports
				if len(ports) > 16 {
					ports = ports[:16]
				}
				out["policy"] = map[string]interface{}{"host": capped(p.Host), "ports": ports, "required_apply": p.RequiredApply,
					"confirm_seconds": p.ConfirmSeconds, "operators": ops}
			case ev.Event == "fence_command" || ev.Event == "start":
				out["fence_result"], out["action"], out["port"] = ev.Result, ev.Action, ev.Port
				if ev.CommandSeq > 0 { // the console proposes the next sequence to sign
					out["command_seq"] = ev.CommandSeq
				}
				if ev.PlanHash != "" { // what the panel shows before an apply (BK-N115)
					out["plan_hash"] = ev.PlanHash
				}
				if ev.Plan != nil {
					out["would_block"], out["allowed_source_seen"] = ev.Plan.WouldBlock, ev.Plan.AllowedSourceSeen
				}
				if ev.Capability != "" {
					out["capability"] = capped(ev.Capability)
				}
				if p := ev.EgressPlan; p != nil { // BK-N215: what egress would block, and why apply would be refused
					if len(p.WouldBlock) > 256 {
						p.WouldBlock = p.WouldBlock[:256]
					}
					out["would_block"], out["established_blocked"] = p.WouldBlock, p.EstablishedBlocked
				}
			case len(ev.Content) > 0: // mode A, or B with upload enabled
				out["indicators"], out["evaluated_on"] = indicators.Evaluate(ev.Content), "collector"
			case len(ev.Indicators) > 0 || ev.NotEvaluated == "":
				out["indicators"], out["evaluated_on"] = ev.Indicators, "host"
			default:
				out["not_evaluated"] = ev.NotEvaluated
			}
			// BK-N50, BK-N204: a new or changed executable in a web root is an integrity alarm; the indicators
			// above still say how it was judged.
			if ev.Event == "web_executable_change" {
				out["alarm"] = "web_executable_change"
			}
		}
	}
	s.emit(out)
}

func (s *jsonSink) Refused(err error) {
	out := map[string]interface{}{"result": "refused", "reason": err.Error()}
	var r *collector.Refusal
	if errors.As(err, &r) && r.Claimed != "" {
		out["claimed_sensor"] = capped(r.Claimed) // o que o envelope diz ser, sem verificação
	}
	s.emit(out)
}

// maxField caps every sensor-supplied string the log repeats (BK-N82).
const maxField = 128

func capped(s string) string {
	if len(s) > maxField {
		return s[:maxField]
	}
	return s
}

// heartbeatHost is what the console shows of a server: the heartbeat as the
// sensor reports it (agent.HeartbeatPayload), strings capped.
func heartbeatHost(p json.RawMessage) map[string]interface{} {
	var hb struct {
		Version      string `json:"version"`
		Tier         string `json:"tier"`
		OS           string `json:"os"`
		Arch         string `json:"arch"`
		BinarySHA    string `json:"binary_sha256"`
		ConfigSHA    string `json:"config_sha256"`
		Dropped      int64  `json:"dropped"`
		Rejected     int64  `json:"rejected"`
		Pending      int    `json:"pending"`
		Unreadable   int    `json:"unreadable"`
		Errors       int64  `json:"errors"`
		AnalysisMode string `json:"analysis_mode"`
	}
	if json.Unmarshal(p, &hb) != nil {
		return nil
	}
	return map[string]interface{}{"version": capped(hb.Version), "tier": capped(hb.Tier), "os": capped(hb.OS), "arch": capped(hb.Arch),
		"binary_sha256": capped(hb.BinarySHA), "config_sha256": capped(hb.ConfigSHA), "dropped": hb.Dropped, "rejected": hb.Rejected,
		"pending": hb.Pending, "unreadable": hb.Unreadable, "errors": hb.Errors, "analysis_mode": capped(hb.AnalysisMode)}
}

func loadKeys(r io.Reader) (map[string]ed25519.PublicKey, error) {
	var raw map[string]string
	if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	out := map[string]ed25519.PublicKey{}
	for id, b64 := range raw {
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key of %s: not a raw Ed25519 public key", id)
		}
		out[id] = b
	}
	return out, nil
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// fenceQueue is the reference stand-in for the panel (BK-N124): signed
// commands dropped as files in DIR/<host>/ are served to that host, only
// those after the sequence it already executed, in order. The sequence is
// read without verification just to filter; the fence verifies everything.
// within devolve p, limpo, se ele fica dentro de root. O host vem da query: além do hostRe, o caminho
// lido fica preso a -fence-dir (confinamento léxico; o diretório é do operador).
func within(root, p string) (string, error) {
	root = filepath.Clean(root)
	r, err := filepath.Rel(root, filepath.Clean(p))
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s fora de %s", p, root)
	}
	return filepath.Join(root, r), nil
}

// readCapped lê no máximo max bytes; arquivo maior é recusado sem ser lido inteiro.
func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: maior que %d bytes", path, max)
	}
	return b, nil
}

func fenceQueue(dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		host := r.URL.Query().Get("host")
		after, err := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		if !hostRe.MatchString(host) || strings.Contains(host, "..") || err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		files, _ := filepath.Glob(filepath.Join(dir, host, "*.json"))
		type item struct {
			seq  uint64
			wire json.RawMessage
		}
		var items []item
		for i, f := range files {
			if i >= 1000 {
				break
			}
			p, err := within(dir, f)
			if err != nil {
				continue
			}
			b, err := readCapped(filepath.Clean(p), 64<<10)
			if err != nil {
				continue
			}
			var wire struct {
				Body string `json:"body"`
			}
			if json.Unmarshal(b, &wire) != nil {
				continue
			}
			body, err := base64.StdEncoding.DecodeString(wire.Body)
			var c struct {
				Seq uint64 `json:"seq"`
			}
			if err != nil || json.Unmarshal(body, &c) != nil || c.Seq <= after {
				continue
			}
			items = append(items, item{c.Seq, json.RawMessage(bytes.TrimSpace(b))})
		}
		if len(items) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		sort.Slice(items, func(i, j int) bool { return items[i].seq < items[j].seq })
		if len(items) > 20 {
			items = items[:20]
		}
		out := make([]json.RawMessage, len(items))
		for i, it := range items {
			out[i] = it.wire
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out) // cliente que caiu no meio da resposta busca de novo
	})
}

func main() {
	listen := flag.String("listen", ":8443", "address")
	cert := flag.String("cert", "", "server certificate")
	key := flag.String("key", "", "server key")
	ca := flag.String("client-ca", "", "infrastructure CA that issues sensor client certificates")
	keys := flag.String("keys", "", "JSON map sensor id -> base64 Ed25519 public key")
	hb := flag.Duration("heartbeat", 60*time.Second, "sensor heartbeat interval")
	fenceDir := flag.String("fence-dir", "", "directory of signed fence commands, one subdirectory per host (optional)")
	healDir := flag.String("heal-dir", "", "directory of signed heal commands (one subdirectory per host) and of good lists in lists/<sha256>.json (optional)")
	outPath := flag.String("out", "", "append the JSON lines to this file (0600, synced per line) instead of stdout; the console reads it")
	chainState := flag.String("chain-state", "", "keep the head of each sensor chain in this file (0600) so a restart continues the chains; without it a restarted collector refuses the next envelopes as a gap until each sensor restarts its chain")
	enrollDir := flag.String("enroll-dir", "", "directory shared with the console for agent enrollment (S-0042); turns client certificates from required to verified-if-given, /v1/enroll being the only path without one")
	enrollCACert := flag.String("enroll-ca-cert", "", "minimal CA certificate that signs enrolled sensors' client certificates (optional, short-lived; keep its key off -enroll-dir)")
	enrollCAKey := flag.String("enroll-ca-key", "", "PKCS#8 key of -enroll-ca-cert")
	outMax := flag.Int64("out-max-bytes", 64<<20, "rotate -out to FILE.1 past this size (0: never; SIGHUP reopens for logrotate)")
	flag.Parse()
	if *cert == "" || *key == "" || *ca == "" || *keys == "" {
		flag.Usage()
		os.Exit(2)
	}
	f, err := os.Open(*keys)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ks, err := loadKeys(f)
	_ = f.Close() // só leitura
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	v := collector.NewVerifier()
	for id, k := range ks {
		v.Register(id, k)
	}
	pool := x509.NewCertPool()
	pemCA, err := os.ReadFile(*ca)
	if err != nil || !pool.AppendCertsFromPEM(pemCA) {
		fmt.Fprintln(os.Stderr, "client CA unreadable")
		os.Exit(1)
	}
	var w io.Writer = os.Stdout
	if *outPath != "" {
		of, err := openOut(*outPath, *outMax)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		go func() {
			for range hup {
				if err := of.Reopen(); err != nil {
					fmt.Fprintln(os.Stderr, "reopen -out:", err)
				}
			}
		}()
		w = of
	}
	var sink collector.Sink = &jsonSink{w: w}
	js := sink.(*jsonSink)
	if *chainState != "" {
		heads, err := loadHeads(*chainState)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		v.Restore(heads, time.Now())
		sink = &persistSink{Sink: sink, v: v, path: *chainState, errw: os.Stderr}
	}
	go func() {
		for range time.Tick(*hb) {
			for _, id := range v.Silent(time.Now(), *hb) {
				js.emit(map[string]interface{}{"result": "alarm", "alarm": "silence", "sensor": id})
			}
		}
	}()
	clientAuth := tls.RequireAndVerifyClientCert
	var enrollH, renewH http.Handler
	if *enrollDir != "" {
		clientAuth = tls.VerifyClientCertIfGiven
		d := enroll.Dir{Root: *enrollDir}
		if err := d.Init(); err != nil {
			fmt.Fprintln(os.Stderr, "enroll-dir:", err)
			os.Exit(1)
		}
		ec := &enroll.Collector{Dir: d, Now: time.Now, Register: (&keyStore{path: *keys, v: v}).register, Log: js.emit}
		if *enrollCACert != "" {
			c, err := loadCA(*enrollCACert, *enrollCAKey)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			ec.CA = c
			// The minimal CA is its own root (the infrastructure CA may forbid intermediates): sensors it issued
			// are verified against it, beside -client-ca; renewal only for its own certificates (BK-AE05, BK-AE09).
			pool.AddCert(c.Cert)
			renewH = ec.RenewHandler()
		}
		enrollH = ec.Handler()
		go func() {
			for range time.Tick(2 * time.Second) {
				ec.Apply()
			}
		}()
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           serverHandler(v, sink, *fenceDir, *healDir, enrollH, renewH),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: clientAuth, ClientCAs: pool},
	}
	if err := srv.ListenAndServeTLS(*cert, *key); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// healLists serves the good lists by their SHA-256 (BK-N222): heal checks
// the hash against the signed release notice, so this is only storage.
func healLists(dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sha := strings.TrimPrefix(r.URL.Path, "/v1/heal/lists/")
		if r.Method != http.MethodGet || !shaRe.MatchString(sha) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		p, err := within(dir, filepath.Join(dir, sha+".json"))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, err := readCapped(p, 32<<20)
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b) // cliente que caiu busca de novo
	})
}
