// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-decoy inserts hidden decoys into the HTML pages of the legacy backend and diverts whoever touches one
// to the deception zone (S-0035, page-insertion.md BK-Y10..Y28). It is an Envoy ext_proc server placed after the
// deceive lookup and before possessio-waf, so it sees a request before the WAF and a response after the output
// guard.
//
//	possessio-decoy serve  -config decoy.json -keys decoy.keys [-mode-file decoy-mode.json]
//	                       [-listen 127.0.0.1:9194] [-health 127.0.0.1:9006]
//	                       [-tls-cert … -tls-key … -tls-client-ca … -tls-callers spiffe://…]
//	possessio-decoy keygen
//	possessio-decoy check  -config decoy.json -keys decoy.keys
package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/decoy"
	"possessiosec.com/possessio/go/gate"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:9194", "ext_proc gRPC address")
		health := fs.String("health", "127.0.0.1:9006", "readiness HTTP address (/readyz)")
		cfgPath := fs.String("config", "", "configuration JSON")
		keysPath := fs.String("keys", "", "key file: one base64 key of 32+ bytes per line, current first")
		modePath := fs.String("mode-file", "", `JSON {"mode":"enforce"}, "observe" or "off"; re-read every 10 s`)
		tf := tlsFlags{}
		fs.StringVar(&tf.cert, "tls-cert", "", "server certificate (SPIFFE SVID)")
		fs.StringVar(&tf.key, "tls-key", "", "server key")
		fs.StringVar(&tf.clientCA, "tls-client-ca", "", "CA of the callers")
		fs.StringVar(&tf.callers, "tls-callers", "", "comma-separated SPIFFE IDs allowed to call (Envoy)")
		_ = fs.Parse(os.Args[2:])
		if err := planListen(*listen, tf); err != nil {
			fail(err)
		}
		serve(*listen, *health, *cfgPath, *keysPath, *modePath, tf)
	case "keygen":
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			fail(err)
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k))
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		cfgPath := fs.String("config", "", "configuration JSON")
		keysPath := fs.String("keys", "", "key file")
		_ = fs.Parse(os.Args[2:])
		cfg, keys, err := load(*cfgPath, *keysPath)
		if err != nil {
			fail(err)
		}
		fmt.Printf("ok mode=%s routes=%d keys=%d exceptions=%d\n", cfg.Mode, len(cfg.Routes), keys.Len(), len(cfg.Exceptions))
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: possessio-decoy serve -config FILE -keys FILE [-mode-file FILE] | keygen | check -config FILE -keys FILE")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "possessio-decoy:", err)
	os.Exit(1)
}

// readKeys reads the key file; it must not be readable by group or others.
func readKeys(path string) (*decoy.Keyring, error) {
	st, err := os.Stat(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	if !keyFileClosed(st.Mode()) {
		return nil, fmt.Errorf("key file %s is open to group or others (chmod 600)", path)
	}
	b, err := os.ReadFile(filepath.Clean(path)) // operator file named on the command line
	if err != nil {
		return nil, err
	}
	var keys [][]byte
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			return nil, errors.New("key file: a line is not base64")
		}
		keys = append(keys, k)
	}
	return decoy.NewKeyring(keys...)
}

// keyFileClosed: the key file grants nothing to group or others.
func keyFileClosed(m fs.FileMode) bool { return m.Perm()&0o077 == 0 }

func load(cfgPath, keysPath string) (*decoy.Config, *decoy.Keyring, error) {
	if cfgPath == "" || keysPath == "" {
		usage()
	}
	b, err := os.ReadFile(filepath.Clean(cfgPath)) // operator file named on the command line
	if err != nil {
		return nil, nil, err
	}
	cfg, err := decoy.ParseConfig(b)
	if err != nil {
		return nil, nil, err
	}
	keys, err := readKeys(keysPath)
	if err != nil {
		return nil, nil, err
	}
	return cfg, keys, nil
}

func readMode(path string) (decoy.Mode, bool, error) {
	if path == "" {
		return "", false, nil
	}
	b, err := os.ReadFile(filepath.Clean(path)) // operator file named on the command line
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	m, err := decoy.ParseMode(b)
	if err != nil {
		return "", false, err
	}
	return m, true, nil
}

func serve(listen, health, cfgPath, keysPath, modePath string, tf tlsFlags) {
	logger := log.New(os.Stdout, "", 0)
	cfg, keys, err := load(cfgPath, keysPath)
	if err != nil {
		fail(err)
	}
	e := decoy.New(cfg, keys, decoy.Options{Log: func(s string) { logger.Print(s) }})
	if m, ok, err := readMode(modePath); err != nil {
		fail(err)
	} else if ok {
		e.SetMode(m)
	}
	logger.Printf(`{"event":"decoy.start","mode":%q,"routes":%d,"keys":%d}`, e.Mode(), len(cfg.Routes), keys.Len())
	go func() {
		for range time.Tick(10 * time.Second) {
			m, ok, err := readMode(modePath)
			if err != nil {
				logger.Printf(`{"event":"decoy.alarm","reason":"mode file unreadable, keeping %s"}`, e.Mode())
				continue
			}
			if ok && m != e.Mode() {
				logger.Printf(`{"event":"decoy.mode_change","from":%q,"to":%q}`, e.Mode(), m)
				e.SetMode(m)
			}
		}
	}()
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
			s := e.Stats()
			if _, err := fmt.Fprintf(w, "ok %s inserted=%d passthrough=%d trips=%d diverted=%d\n", e.Mode(), s.Inserted, s.Passthrough, s.Trips, s.Diverted); err != nil {
				logger.Printf(`{"event":"decoy.alarm","reason":"readyz write failed"}`)
			}
		})
		srv := &http.Server{Addr: health, Handler: mux, ReadHeaderTimeout: 2 * time.Second}
		logger.Printf(`{"event":"decoy.health","error":%q}`, fmt.Sprint(srv.ListenAndServe()))
	}()
	lis, err := net.Listen("tcp", listen)
	if err != nil {
		fail(err)
	}
	s := decoy.NewExtProc(e)
	if tf.cert == "" {
		fail(decoy.Serve(lis, s)) // loopback only (planListen)
	}
	tcfg, err := gate.ServerTLS(gate.TLSFiles{CA: tf.clientCA, Cert: tf.cert, Key: tf.key})
	if err != nil {
		fail(err)
	}
	fail(decoy.ServeTLS(lis, s, tcfg, tf.callerSet()))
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
