// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-csp is the browser-side protection of the edge (S-0054, spec/suite/csp.md): an Envoy ext_proc server
// that appends the approved Content Security Policy to the pages of legacy web applications, answers the browsers'
// violation reports, inventories what the pages load and checks the scripts the legacy server serves against the
// approved list. The other subcommands are the operator's: propose, check, approve and roll back a version.
//
//	possessio-csp serve     -dir /etc/possessio/csp -events /var/log/possessio/csp.jsonl [-listen a] [-health a] [-tls-…]
//	possessio-csp candidate -events f[,f2] [-app id] [-as-policy -dir d]
//	possessio-csp check     -file policy.json
//	possessio-csp approve   -dir d -file policy.json -by "name" -reason "why"
//	possessio-csp rollback  -dir d -by "name" -reason "why"
//	possessio-csp status    -dir d
//	possessio-csp seed      -dir d -app id=host[,host] [-app …]
//	possessio-csp edge      -dir d
//	possessio-csp auto      -dir d -events f -state s [-propose] [-posture-root r] [-license-file l -central-url u -central-… -feed f]
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/csp"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/internal/handover"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		dir := fs.String("dir", "/etc/possessio/csp", "policy store (versions/, current, history.jsonl), read-only for serve")
		events := fs.String("events", "", "event log (JSONL)")
		maxBytes := fs.Int64("events-max-bytes", 256<<20, "rotate the event log to <file>.1 past this size")
		listen := fs.String("listen", "127.0.0.1:9193", "ext_proc gRPC address")
		health := fs.String("health", "127.0.0.1:9005", "readiness HTTP address (/readyz)")
		learn := fs.Int64("learn-max-bytes", csp.DefaultLearnBytes, "pages and scripts held at once to learn from; past it they pass unread")
		tf := tlsFlags{}
		fs.StringVar(&tf.cert, "tls-cert", "", "server certificate (SPIFFE SVID)")
		fs.StringVar(&tf.key, "tls-key", "", "server key")
		fs.StringVar(&tf.clientCA, "tls-client-ca", "", "CA of the callers")
		fs.StringVar(&tf.callers, "tls-callers", "", "comma-separated SPIFFE IDs allowed to call (Envoy)")
		_ = fs.Parse(args)
		if *events == "" {
			fail(errors.New("-events is required"))
		}
		if err := planListen(*listen, tf); err != nil {
			fail(err)
		}
		serve(*dir, *events, *maxBytes, *learn, *listen, *health, tf)
	case "candidate":
		fs := flag.NewFlagSet("candidate", flag.ExitOnError)
		events := fs.String("events", "", "comma-separated event logs (oldest first)")
		app := fs.String("app", "", "only this application")
		asPolicy := fs.Bool("as-policy", false, "print the version in force with each candidate as its report-only policy, ready to review and approve")
		dir := fs.String("dir", "/etc/possessio/csp", "policy store (with -as-policy)")
		_ = fs.Parse(args)
		cs, err := candidates(*events, *app)
		if err != nil {
			fail(err)
		}
		if !*asPolicy {
			printJSON(cs)
			return
		}
		p, err := csp.Store{Dir: *dir}.Current()
		if err != nil {
			fail(err)
		}
		printJSON(draft(p, cs))
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		file := fs.String("file", "", "policy file")
		_ = fs.Parse(args)
		raw, err := os.ReadFile(filepath.Clean(*file)) // arquivo do operador (flag)
		if err != nil {
			fail(err)
		}
		if _, err := csp.ParsePolicy(raw); err != nil {
			fail(err)
		}
		fmt.Println("ok")
	case "approve":
		fs := flag.NewFlagSet("approve", flag.ExitOnError)
		dir := fs.String("dir", "/etc/possessio/csp", "policy store")
		file := fs.String("file", "", "policy file to approve")
		by := fs.String("by", "", "who approves")
		reason := fs.String("reason", "", "why")
		_ = fs.Parse(args)
		raw, err := os.ReadFile(filepath.Clean(*file)) // arquivo do operador (flag)
		if err != nil {
			fail(err)
		}
		v, err := csp.Store{Dir: *dir}.Approve(raw, *by, *reason, time.Now())
		if err != nil {
			fail(err)
		}
		fmt.Printf("version %d in force (possessio-csp picks it up within 5 s)\n", v)
	case "rollback":
		fs := flag.NewFlagSet("rollback", flag.ExitOnError)
		dir := fs.String("dir", "/etc/possessio/csp", "policy store")
		by := fs.String("by", "", "who rolls back")
		reason := fs.String("reason", "", "why")
		_ = fs.Parse(args)
		v, err := csp.Store{Dir: *dir}.Rollback(*by, *reason, time.Now())
		if err != nil {
			fail(err)
		}
		fmt.Printf("back to version %d (possessio-csp picks it up within 5 s)\n", v)
	case "auto":
		fs := flag.NewFlagSet("auto", flag.ExitOnError)
		c := autoConfig{}
		fs.StringVar(&c.dir, "dir", "/etc/possessio/csp", "policy store (written: automatic versions are approved here)")
		fs.StringVar(&c.events, "events", "", "event log of serve (JSONL; <file>.1 is read too)")
		fs.StringVar(&c.state, "state", "/var/lib/possessio/csp", "state directory (auto-status.json, pending indicators)")
		fs.StringVar(&c.postureRoot, "posture-root", "", "runtime layer of possessio-l7 (paranoia = under attack); empty: no promotion under attack")
		fs.BoolVar(&c.propose, "propose", false, "never promote: only report which routes are ready")
		fs.DurationVar(&c.every, "every", 10*time.Second, "interval between rounds")
		fs.StringVar(&c.licenseFile, "license-file", "", "license token (subscription): turns on indicators and the central's list")
		fs.StringVar(&c.centralURL, "central-url", "", "https URL of the subscribers' central that receives indicators")
		fs.StringVar(&c.central.CA, "central-ca", "", "CA of the central's server certificate")
		fs.StringVar(&c.central.Cert, "central-cert", "", "client certificate for the central (the sync certificate)")
		fs.StringVar(&c.central.Key, "central-key", "", "client key for the central")
		fs.StringVar(&c.feed, "feed", "", "the central's list of compromised scripts, delivered by the signed channel")
		_ = fs.Parse(args)
		if c.events == "" {
			fail(errors.New("-events is required"))
		}
		if c.every < time.Second {
			fail(errors.New("-every must be 1s or more"))
		}
		runAuto(c)
	case "seed":
		fs := flag.NewFlagSet("seed", flag.ExitOnError)
		dir := fs.String("dir", "/etc/possessio/csp", "policy store")
		var apps []csp.App
		fs.Func("app", "id=host[,host]: application of the edge to observe (repeat)", func(v string) error {
			id, hosts, ok := strings.Cut(v, "=")
			if !ok || id == "" || hosts == "" {
				return errors.New("want id=host[,host]")
			}
			apps = append(apps, csp.App{ID: id, Hosts: strings.Split(hosts, ",")})
			return nil
		})
		_ = fs.Parse(args)
		if len(apps) == 0 {
			fail(errors.New("-app is required"))
		}
		v, added, err := csp.Store{Dir: *dir}.Seed(apps, time.Now())
		if err != nil {
			fail(err)
		}
		if added {
			fmt.Printf("version %d in force: new applications under observation\n", v)
		}
	case "edge":
		// What the edge must do without the service under the version in force (BK-CP73), as apps.sh csp-edge takes it.
		fs := flag.NewFlagSet("edge", flag.ExitOnError)
		dir := fs.String("dir", "/etc/possessio/csp", "policy store")
		_ = fs.Parse(args)
		p, err := csp.Store{Dir: *dir}.Current()
		if err != nil {
			fail(err)
		}
		fmt.Println(p.EdgeLine())
	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		dir := fs.String("dir", "/etc/possessio/csp", "policy store")
		_ = fs.Parse(args)
		s := csp.Store{Dir: *dir}
		h, herr := s.History()
		p, perr := s.Current()
		out := map[string]any{"history": h}
		if p != nil {
			out["version"] = p.Version
		}
		if herr != nil {
			out["historyError"] = herr.Error()
		}
		if perr != nil {
			out["currentError"] = perr.Error()
		}
		printJSON(out)
		if herr != nil || perr != nil {
			os.Exit(1)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: possessio-csp serve -dir d -events f | candidate -events f [-app id] [-as-policy -dir d] | check -file f | approve -dir d -file f -by who -reason why | rollback -dir d -by who -reason why | status -dir d | seed -dir d -app id=host | edge -dir d | auto -dir d -events f -state s [-propose] [-posture-root r] [-license-file l] [-central-url u] [-feed f]")
	os.Exit(2)
}

// end closes the process after its server: nil is a drain that finished (BK-OP61).
func end(err error) {
	if err != nil {
		fail(err)
	}
}

// readyMux is the health listener: /readyz answers while new requests may still come here, and 503 from the moment
// the process says it is leaving (BK-OP61), so the edge stops choosing it.
func readyMux(leave *handover.Drainer, body func() []any, logger *log.Logger) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !leave.Ready() {
			http.Error(w, "leaving", http.StatusServiceUnavailable)
			return
		}
		if _, err := fmt.Fprintln(w, body()...); err != nil {
			logger.Printf("possessio-csp: readyz: %v", err) // o cliente já foi embora; não há a quem responder
		}
	})
	return mux
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "possessio-csp:", err)
	os.Exit(1)
}

func printJSON(v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fail(err)
	}
	fmt.Println(string(b))
}

// candidates reads the event logs and returns the candidates (BK-CP42..CP45).
func candidates(files, app string) ([]csp.Candidate, error) {
	l := csp.NewLearner()
	for _, f := range strings.Split(files, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		fh, err := os.Open(filepath.Clean(f)) // log nomeado pelo operador (flag)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			if e, err := csp.DecodeEvent(sc.Bytes()); err == nil && (app == "" || e.App == app) {
				l.Add(e)
			}
		}
		err = sc.Err()
		_ = fh.Close()
		if err != nil {
			return nil, err
		}
	}
	return l.Candidates(), nil
}

// draft is the version in force with each candidate as the report-only policy of its route and the scripts seen
// with a single digest added to the approved list of routes that check scripts. It is printed, never stored: the
// operator reviews it and runs approve (BK-CP43).
func draft(p *csp.Policy, cs []csp.Candidate) *csp.Policy {
	out := *p
	out.Apps = append([]csp.App(nil), p.Apps...)
	for i := range out.Apps {
		a := &out.Apps[i]
		a.Routes = append([]csp.Route(nil), a.Routes...)
		for j := range a.Routes {
			r := &a.Routes[j]
			for _, c := range cs {
				if c.App != a.ID || c.Route != r.Prefix {
					continue
				}
				r.ReportOnly = c.Policy
				approved := map[string][]string{}
				for k, v := range r.Scripts.Approved {
					approved[k] = v
				}
				for path, ds := range c.Scripts {
					if _, ok := approved[path]; !ok {
						approved[path] = ds
					}
				}
				if len(approved) > 0 {
					r.Scripts.Approved = approved
				}
			}
		}
	}
	return &out
}

func serve(dir, events string, maxBytes, learn int64, listen, health string, tf tlsFlags) {
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	leave := handover.OnTerm()
	store := csp.Store{Dir: dir}
	p, err := store.Current()
	if err != nil {
		fail(fmt.Errorf("policy store %s: %w", dir, err)) // nada aprovado ou adulterado: não sobe (BK-CP53)
	}
	sink, err := csp.OpenSink(events, maxBytes)
	if err != nil {
		fail(err)
	}
	s := csp.NewExtProc(p, sink)
	s.LearnBytes = learn
	logger.Printf("possessio-csp: version %d, %d apps", p.Version, len(p.Apps))
	go func() {
		tick := time.NewTicker(5 * time.Second)
		flush := time.NewTicker(time.Minute)
		for {
			select {
			case <-tick.C:
				next, err := store.Current()
				if err != nil {
					// Versão inválida ou adulterada: mantém a que está em vigor e avisa (BK-CP53).
					logger.Printf("possessio-csp: ALARM policy store unusable, keeping version %d: %v", s.Policy().Version, err)
					sink.Write(csp.Event{Event: "csp.policy.alarm", Version: s.Policy().Version, Reason: err.Error()})
					continue
				}
				if next.Version != s.Policy().Version {
					logger.Printf("possessio-csp: version %d -> %d", s.Policy().Version, next.Version)
					sink.Write(csp.Event{Event: "csp.policy.version", Version: next.Version, Reason: fmt.Sprintf("from %d", s.Policy().Version)})
					s.Swap(next)
				}
			case <-flush.C:
				s.FlushRepeats()
			}
		}
	}()
	lis, err := net.Listen("tcp", listen)
	if err != nil {
		fail(err)
	}
	var cfg *tls.Config
	if tf.cert != "" {
		if cfg, err = gate.ServerTLS(gate.TLSFiles{CA: tf.clientCA, Cert: tf.cert, Key: tf.key}); err != nil {
			fail(err)
		}
	}
	// /readyz só depois da porta do ext_proc aberta e do certificado lido: antes disso a borda escolheria uma instância
	// que não responde, ou que morre no passo seguinte (BK-OP64, ST-1222).
	go func() {
		mux := readyMux(leave, func() []any { return []any{"ok version", s.Policy().Version} }, logger)
		srv := &http.Server{Addr: health, Handler: mux, ReadHeaderTimeout: 2 * time.Second}
		logger.Printf("possessio-csp: health %v", srv.ListenAndServe())
	}()
	if cfg == nil {
		end(csp.Serve(leave, lis, s)) // só no loopback (planListen)
		return
	}
	logger.Printf("possessio-csp: ext_proc mTLS %s, callers %s", lis.Addr(), tf.callers)
	end(csp.ServeTLS(leave, lis, s, cfg, tf.callerSet()))
}

// tlsFlags: mTLS do ext_proc (BK-H50), no mesmo padrão do possessio-waf.
type tlsFlags struct{ cert, key, clientCA, callers string }

func (f tlsFlags) any() bool {
	return f.cert != "" || f.key != "" || f.clientCA != "" || f.callers != ""
}

func (f tlsFlags) callerSet() map[string]bool {
	out := map[string]bool{}
	for _, c := range strings.Split(f.callers, ",") {
		if c = strings.TrimSpace(c); c != "" {
			out[c] = true
		}
	}
	return out
}

// planListen: texto claro só no loopback; fora dele, certificado, chave, CA de clientes e SPIFFE IDs.
func planListen(listen string, f tlsFlags) error {
	if !f.any() {
		host, _, err := net.SplitHostPort(listen)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("ext_proc in clear text only on loopback; %s needs -tls-cert, -tls-key, -tls-client-ca and -tls-callers (mTLS, BK-H50)", listen)
		}
		return nil
	}
	if f.cert == "" || f.key == "" || f.clientCA == "" {
		return errors.New("ext_proc mTLS needs -tls-cert, -tls-key and -tls-client-ca")
	}
	callers := f.callerSet()
	if len(callers) == 0 {
		return errors.New("ext_proc mTLS needs -tls-callers")
	}
	for c := range callers {
		if !strings.HasPrefix(c, "spiffe://") {
			return fmt.Errorf("caller %q is not a SPIFFE ID", c)
		}
	}
	return nil
}

func jsonOf(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
