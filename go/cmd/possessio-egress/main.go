// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-egress is the per-account output guard (S-0038): an Envoy ext_proc server after ext_authz that checks
// covered responses against the identity the gate verified, and the canary generator.
//
//	possessio-egress serve  -config egress.json -owners owners.json [-mode-file egress-mode.json]
//	                        [-context-jwks gate-jwks.json] [-listen 127.0.0.1:9193] [-health 127.0.0.1:9005]
//	                        [-tls-cert … -tls-key … -tls-client-ca … -tls-callers spiffe://…]
//	possessio-egress serve  -dir /etc/possessio/egress -log-dir /var/log/possessio-egress [-context-jwks …] …
//	                        one directory per application (egress.json, owners.json, mode.json), picked by host
//	possessio-egress prepare -app <name> -origin https://<host>  <egress.json   checks and fills in the context
//	possessio-egress owners  <owners.json                                       checks the canaries
//	possessio-egress status  -log-dir DIR [-app <name>]                         what a running serve saw
//	possessio-egress canary -owner <subject>
//	possessio-egress check  -config egress.json -owners owners.json [-mode-file egress-mode.json] | -dir DIR
package main

import (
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

	"possessiosec.com/possessio/go/egress"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/pcontext"
	"possessiosec.com/possessio/go/server"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:9193", "ext_proc gRPC address")
		health := fs.String("health", "127.0.0.1:9005", "readiness HTTP address (/readyz)")
		cfgPath := fs.String("config", "", "configuration JSON (routes, session, context, limits)")
		ownersPath := fs.String("owners", "", "owners file: canaries, aliases, privileged; re-read every 10 s")
		modePath := fs.String("mode-file", "", `JSON {"canary":"monitor","owner_field":"monitor"}, the default; re-read every 10 s`)
		jwks := fs.String("context-jwks", "", "the gate's JWKS file, to verify possessio-context (BK-QC11)")
		dir := fs.String("dir", "", "one directory per application, picked by the host of the request; replaces -config and -owners")
		logDir := fs.String("log-dir", "", "with -dir: directory of egress.jsonl (findings, without values) and status.json")
		stateDir := fs.String("state-dir", "", "with -dir: where the logins of the application are kept, sealed, between restarts")
		stateKey := fs.String("state-key", "", "with -state-dir: file with the key, 32 bytes or more in hexadecimal")
		hold := fs.Int("hold-limit", 64<<10, "with -dir: how much of a response the edge can hold; larger ones are recorded as refused by enforce")
		tf := tlsFlags{}
		fs.StringVar(&tf.cert, "tls-cert", "", "server certificate (SPIFFE SVID)")
		fs.StringVar(&tf.key, "tls-key", "", "server key")
		fs.StringVar(&tf.clientCA, "tls-client-ca", "", "CA of the callers")
		fs.StringVar(&tf.callers, "tls-callers", "", "comma-separated SPIFFE IDs allowed to call (Envoy)")
		_ = fs.Parse(os.Args[2:])
		if (*dir == "") == (*cfgPath == "" || *ownersPath == "") || (*dir != "" && *logDir == "") || (*stateDir == "") != (*stateKey == "") || (*stateDir != "" && *dir == "") {
			usage()
		}
		if err := planListen(*listen, tf); err != nil {
			fail(err)
		}
		if *dir != "" {
			serveSet(*listen, *health, *dir, *logDir, *jwks, *stateDir, *stateKey, *hold, tf)
		}
		serve(*listen, *health, *cfgPath, *ownersPath, *modePath, *jwks, tf)
	case "prepare":
		fs := flag.NewFlagSet("prepare", flag.ExitOnError)
		app := fs.String("app", "", "application name")
		origin := fs.String("origin", "", "public origin the gate signs, https://host")
		issuer := fs.String("issuer", "https://gate.internal", "issuer the gate signs")
		_ = fs.Parse(os.Args[2:])
		b, err := readStdin()
		if err != nil {
			fail(err)
		}
		out, err := egress.Prepare(b, *app, *issuer, *origin)
		if err != nil {
			fail(err)
		}
		if _, err := os.Stdout.Write(out); err != nil {
			fail(err)
		}
	case "owners":
		b, err := readStdin()
		if err != nil {
			fail(err)
		}
		o, err := egress.ParseOwners(b)
		if err != nil {
			fail(err)
		}
		fmt.Printf("ok canaries=%d\n", o.Len())
	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		logDir := fs.String("log-dir", "", "directory where serve writes status.json")
		app := fs.String("app", "", "only this application")
		_ = fs.Parse(os.Args[2:])
		if *logDir == "" {
			usage()
		}
		if err := printStatus(os.Stdout, *logDir, *app, time.Now()); err != nil {
			fail(err)
		}
	case "canary":
		fs := flag.NewFlagSet("canary", flag.ExitOnError)
		owner := fs.String("owner", "", "subject that owns the record where the canary is planted")
		_ = fs.Parse(os.Args[2:])
		if strings.TrimSpace(*owner) == "" {
			usage()
		}
		v, err := egress.NewCanary()
		if err != nil {
			fail(err)
		}
		line, _ := json.Marshal(map[string]any{"value": v, "owners": []string{*owner}})
		fmt.Println(v)
		fmt.Println(string(line))
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		cfgPath := fs.String("config", "", "configuration JSON")
		ownersPath := fs.String("owners", "", "owners file")
		modePath := fs.String("mode-file", "", "mode file")
		dir := fs.String("dir", "", "one directory per application")
		_ = fs.Parse(os.Args[2:])
		if *dir != "" {
			checkSet(*dir)
			return
		}
		cfg, owners, modes, err := load(*cfgPath, *ownersPath, *modePath)
		if err != nil {
			fail(err)
		}
		fmt.Printf("ok routes=%d canaries=%d canary=%s owner_field=%s\n", len(cfg.Routes), owners.Len(), modes.Canary, modes.OwnerField)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: possessio-egress serve -config FILE -owners FILE [-mode-file FILE] [-context-jwks FILE] | serve -dir DIR -log-dir DIR [-state-dir DIR -state-key FILE] | prepare -app NAME -origin ORIGIN | owners | canary -owner SUBJECT | check -config FILE -owners FILE | check -dir DIR")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "possessio-egress:", err)
	os.Exit(1)
}

func readOwners(path string) (*egress.Owners, error) {
	b, err := os.ReadFile(filepath.Clean(path)) // operator file named on the command line
	if err != nil {
		return nil, err
	}
	return egress.ParseOwners(b)
}

func readModes(path string) (egress.Modes, error) {
	if path == "" {
		return egress.DefaultModes(), nil
	}
	b, err := os.ReadFile(filepath.Clean(path)) // operator file named on the command line
	if errors.Is(err, os.ErrNotExist) {
		return egress.DefaultModes(), nil
	}
	if err != nil {
		return egress.Modes{}, err
	}
	return egress.ParseModes(b)
}

func load(cfgPath, ownersPath, modePath string) (*egress.Config, *egress.Owners, egress.Modes, error) {
	if cfgPath == "" || ownersPath == "" {
		usage()
	}
	b, err := os.ReadFile(filepath.Clean(cfgPath)) // operator file named on the command line
	if err != nil {
		return nil, nil, egress.Modes{}, err
	}
	cfg, err := egress.ParseConfig(b)
	if err != nil {
		return nil, nil, egress.Modes{}, err
	}
	owners, err := readOwners(ownersPath)
	if err != nil {
		return nil, nil, egress.Modes{}, err
	}
	modes, err := readModes(modePath)
	if err != nil {
		return nil, nil, egress.Modes{}, err
	}
	return cfg, owners, modes, nil
}

func serve(listen, health, cfgPath, ownersPath, modePath, jwks string, tf tlsFlags) {
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	cfg, owners, modes, err := load(cfgPath, ownersPath, modePath)
	if err != nil {
		fail(err)
	}
	opts := egress.Options{Log: func(s string) { logger.Print(s) }}
	if cfg.Context != nil {
		if jwks == "" {
			fail(errors.New("config names a context: -context-jwks is required"))
		}
		opts.Context = verifier(*cfg.Context, jwks)
	}
	g := egress.New(cfg, owners, modes, opts)
	logger.Printf("possessio-egress: routes=%d canaries=%d canary=%s owner_field=%s", len(cfg.Routes), owners.Len(), modes.Canary, modes.OwnerField)
	go func() {
		for range time.Tick(10 * time.Second) {
			if o, err := readOwners(ownersPath); err != nil {
				logger.Printf("possessio-egress: ALARM owners file unreadable or invalid, keeping the set in force: %v", err)
			} else {
				g.SwapOwners(o)
			}
			m, err := readModes(modePath)
			if err != nil {
				logger.Printf("possessio-egress: ALARM mode file unreadable, keeping modes: %v", err)
				continue
			}
			if m != g.Modes() {
				logger.Printf("possessio-egress: mode change canary=%s owner_field=%s", m.Canary, m.OwnerField)
				g.SwapModes(m)
			}
		}
	}()
	go serveHealth(logger, health, func() string {
		m := g.Modes()
		return fmt.Sprintln("ok", m.Canary, m.OwnerField, g.Quarantined())
	})
	listenAndServe(logger, listen, egress.NewExtProc(g), tf)
}

func verifier(c egress.Context, jwks string) egress.ContextVerifier {
	return &pcontext.Verifier{
		Keys: server.NewJwksResolver(func() (string, error) {
			b, err := os.ReadFile(filepath.Clean(jwks)) // operator file named on the command line
			return string(b), err
		}, 30*time.Second, time.Now),
		Issuer: c.Issuer, Audience: c.Audience, Clock: time.Now,
		Replay: server.NewMemoryReplayCache(time.Now),
		// The guard tells an identity the gate did not prove from no identity at all (BK-QC16), and uses neither.
		AcceptFailedChecks: true,
	}
}

func serveHealth(logger *log.Logger, addr string, state func() string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := fmt.Fprint(w, state()); err != nil {
			logger.Printf("possessio-egress: readyz: %v", err)
		}
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	logger.Printf("possessio-egress: health %v", srv.ListenAndServe())
}

func listenAndServe(logger *log.Logger, listen string, s *egress.ExtProc, tf tlsFlags) {
	lis, err := net.Listen("tcp", listen)
	if err != nil {
		fail(err)
	}
	if tf.cert == "" {
		fail(egress.Serve(lis, s)) // loopback only (planListen)
	}
	tcfg, err := gate.ServerTLS(gate.TLSFiles{CA: tf.clientCA, Cert: tf.cert, Key: tf.key})
	if err != nil {
		fail(err)
	}
	logger.Printf("possessio-egress: ext_proc mTLS %s, callers %s", lis.Addr(), tf.callers)
	fail(egress.ServeTLS(lis, s, tcfg, tf.callerSet()))
}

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

// planListen: clear text only on loopback; elsewhere certificate, key, client CA and SPIFFE IDs (BK-H50).
func planListen(listen string, f tlsFlags) error {
	if !f.any() {
		host, _, err := net.SplitHostPort(listen)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("ext_proc in clear text only on loopback; %s needs -tls-cert, -tls-key, -tls-client-ca and -tls-callers", listen)
		}
		return nil
	}
	if f.cert == "" || f.key == "" || f.clientCA == "" || len(f.callerSet()) == 0 {
		return errors.New("ext_proc mTLS needs -tls-cert, -tls-key, -tls-client-ca and -tls-callers")
	}
	for c := range f.callerSet() {
		if !strings.HasPrefix(c, "spiffe://") {
			return fmt.Errorf("caller %q is not a SPIFFE ID", c)
		}
	}
	return nil
}
