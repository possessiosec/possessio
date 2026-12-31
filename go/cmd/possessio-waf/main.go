// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-waf is the Coraza ext_proc server that Envoy calls before the gate, and the evaluator of the automatic
// promotion from monitor to enforce (S-0021).
//
//	possessio-waf serve    -listen 127.0.0.1:9192 -health 127.0.0.1:9004 -mode-file /etc/possessio/possessio-waf.json \
//	                       [-vpatch-dir /etc/possessio/vpatch -vpatch-keys vpatch-keys.json -vpatch-mode-file vpatch-modes.json]
//	                       [-positive-key k -positive-model model.json -positive-state state.json [-positive-shapes]]
//	possessio-waf evaluate -state state.json -waf-log envoy.log -access-log access.log [-now RFC3339] [-positive-model model.json]
//	                       (-access-log /dev/stdin streams the edge's journal; the WAF log is read first)
//	possessio-waf positive-learn -waf-log envoy.log -access-log access.log -model model.json -positive-key k
//	possessio-waf positive-evaluate -state state.json -model model.json -waf-log envoy.log -access-log access.log \
//	                       -positive-key k [-now RFC3339]
//
// evaluate and positive-evaluate print the decision as JSON and exit 0 (stay), 10 (promote) or 11 (restart the
// clock). The positive model (spec/suite/positive-model.md) only observes until its own readiness promotes it.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/internal/handover"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/waf"
	"possessiosec.com/possessio/go/waf/vpatch"

	"possessiosec.com/possessio/go/bodylimit"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:9192", "ext_proc gRPC address")
		health := fs.String("health", "127.0.0.1:9004", "readiness HTTP address (/readyz)")
		modeFile := fs.String("mode-file", "", "JSON {\"mode\":\"monitor\"|\"enforce\"}, re-read every 10 s")
		methods := fs.String("allowed-methods", "", "comma-separated HTTP methods the backend uses (e.g. GET,HEAD,POST,OPTIONS,PUT,PATCH,DELETE); empty keeps the CRS default GET,HEAD,POST,OPTIONS")
		tf := tlsFlags{}
		fs.StringVar(&tf.cert, "tls-cert", "", "server certificate (SPIFFE SVID), re-read when renewed")
		fs.StringVar(&tf.key, "tls-key", "", "server key")
		fs.StringVar(&tf.clientCA, "tls-client-ca", "", "CA of the callers (infrastructure CA or SPIRE bundle)")
		fs.StringVar(&tf.callers, "tls-callers", "", "comma-separated SPIFFE IDs allowed to call (Envoy)")
		vp := patchFlags{}
		fs.StringVar(&vp.dir, "vpatch-dir", "", "directory of signed virtual patch packages (*.vpatch.json), re-read every 10 s")
		fs.StringVar(&vp.keys, "vpatch-keys", "", "pinned virtual patch keys: {\"keys\":{\"<keyId>\":\"<Ed25519 public key, base64url>\"}}")
		fs.StringVar(&vp.modes, "vpatch-mode-file", "", "JSON {\"<patch id>\":\"monitor\"|\"enforce\"}, written by the updater; missing id = monitor")
		logFile := fs.String("log-file", "", "also append the log to this existing file (never created here: the installer creates it), for the console's -waf-log")
		pf := positiveFlags{}
		pf.register(fs)
		_ = fs.Parse(os.Args[2:])
		if err := planListen(*listen, tf); err != nil {
			fail(err)
		}
		base := waf.Default(waf.ModeMonitor)
		// BK-UL05: os motores seguram até o teto duro; cada aplicação é inspecionada até o próprio limite, que a borda
		// declara no metadado do stream (sem ele, 64 KiB).
		base.BodyLimitMax = bodylimit.Max
		if *methods != "" {
			base.AllowedMethods = strings.Split(*methods, ",")
		}
		if err := base.Validate(); err != nil {
			fail(err)
		}
		out, closeLog, err := logOutput(*logFile)
		if err != nil {
			fail(err)
		}
		defer closeLog()
		serve(out, *listen, *health, *modeFile, vp, tf, base, pf)
	case "positive-learn":
		positiveLearn(os.Args[2:])
	case "positive-app-version":
		positiveAppVersion(os.Args[2:])
	case "positive-evaluate":
		positiveEvaluate(os.Args[2:])
	case "evaluate":
		fs := flag.NewFlagSet("evaluate", flag.ExitOnError)
		statePath := fs.String("state", "", "state JSON: {\"mode\",\"monitor_since\",\"rule_set\",\"hold_until\"}")
		envoyLog := fs.String("waf-log", "", "possessio-waf log")
		accessLog := fs.String("access-log", "", "Envoy access log in the reference JSON format")
		modelPath := fs.String("positive-model", "", "positive model in place: a match of rule 933180 alone on a file it knows by its exact path is not a false refusal (BK-WAF75)")
		nowFlag := fs.String("now", "", "evaluation time, RFC 3339 (default: now)")
		_ = fs.Parse(os.Args[2:])
		if *statePath == "" || *envoyLog == "" || *accessLog == "" {
			usage()
		}
		now := time.Now().UTC()
		if *nowFlag != "" {
			t, err := time.Parse(time.RFC3339, *nowFlag)
			if err != nil {
				fail(err)
			}
			now = t
		}
		st, err := readState(*statePath)
		if err != nil {
			fail(err)
		}
		w := waf.NewWindow()
		if err := addMatches(w, *envoyLog, exactModel(*modelPath)); err != nil {
			fail(err)
		}
		// O access log de até 30 dias passa em fluxo: cada linha vira contagem e é esquecida.
		w.SealMatches()
		if err := eachLine(*accessLog, func(l string) {
			if a, ok := waf.ParseAccessLine(l); ok {
				w.AddAccess(a)
			}
		}); err != nil {
			fail(err)
		}
		d := waf.Evaluate(waf.DefaultPolicy(), st, w, now)
		out, _ := json.Marshal(d)
		fmt.Println(string(out))
		switch d.Action {
		case waf.ActionPromote:
			os.Exit(10)
		case waf.ActionRestart:
			os.Exit(11)
		}
	default:
		usage()
	}
}

func readState(path string) (waf.State, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) // arquivo de estado nomeado pelo operador (flag)
	if err != nil {
		return waf.State{}, err
	}
	obj, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return waf.State{}, err
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	st := waf.State{Mode: waf.Mode(str("mode")), RuleSet: str("rule_set")}
	if st.MonitorSince, err = time.Parse(time.RFC3339, str("monitor_since")); err != nil {
		return waf.State{}, fmt.Errorf("monitor_since: %w", err)
	}
	if h := str("hold_until"); h != "" {
		if st.HoldUntil, err = time.Parse(time.RFC3339, h); err != nil {
			return waf.State{}, fmt.Errorf("hold_until: %w", err)
		}
	}
	if st.Mode != waf.ModeMonitor && st.Mode != waf.ModeEnforce {
		return waf.State{}, fmt.Errorf("mode %q", st.Mode)
	}
	return st, nil
}

func eachLine(path string, f func(string)) error {
	fh, err := os.Open(filepath.Clean(path)) // log nomeado pelo operador (flag)
	if err != nil {
		return err
	}
	defer func() { _ = fh.Close() }() // só leitura
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f(sc.Text())
	}
	return sc.Err()
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: possessio-waf serve -mode-file f [-listen a] [-health a] [-vpatch-dir d -vpatch-keys f [-vpatch-mode-file f]] | evaluate -state f -waf-log f -access-log f [-now t] | positive-learn -waf-log f -access-log f -model f -positive-key k | positive-evaluate -state f -model f -waf-log f -access-log f -positive-key k [-now t]")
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
			logger.Printf("possessio-waf: readyz: %v", err) // o cliente já foi embora; não há a quem responder
		}
	})
	return mux
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "possessio-waf:", err)
	os.Exit(1)
}

// serve runs the ext_proc server. The mode comes only from the server's own file (never from a request, BK-X1);
// a missing or invalid file at start is fatal, and an invalid file later keeps the mode in force with an alarm line.
// config is the WAF configuration for mode m: the reference one plus what the flags set (allowed methods).
func config(base waf.Config, m waf.Mode) waf.Config {
	c := base
	c.Mode = m
	return c
}

func serve(out io.Writer, listen, health, modeFile string, vp patchFlags, tf tlsFlags, base waf.Config, pf positiveFlags) {
	logger := log.New(out, "", log.LstdFlags|log.LUTC)
	leave := handover.OnTerm()
	mode, err := readMode(modeFile)
	if err != nil {
		fail(err)
	}
	// Patch virtual (BK-EX51..EX59): chaves fixadas na configuração, lidas uma vez; sem -vpatch-keys não há patch.
	var loader *waf.PatchLoader
	if vp.dir != "" {
		raw, err := os.ReadFile(vp.keys)
		if err != nil {
			fail(fmt.Errorf("-vpatch-dir needs -vpatch-keys: %w", err))
		}
		keys, err := vpatch.ParseKeys(raw)
		if err != nil {
			fail(err)
		}
		loader = waf.NewPatchLoader(keys, logger)
	}
	patches := func() []waf.ActivePatch {
		if loader == nil {
			return nil
		}
		files, err := readPatchDir(vp.dir)
		if err != nil {
			logger.Printf("possessio-waf: ALARM virtual patch dir unreadable: %v", err)
		}
		modes, err := readPatchModes(vp.modes)
		if err != nil {
			// Arquivo de modos ilegível: todo patch volta a monitor até o arquivo ser corrigido.
			logger.Printf("possessio-waf: ALARM virtual patch mode file unreadable, patches run in monitor: %v", err)
		}
		return loader.Load(files, modes, time.Now().UTC())
	}
	active := patches()
	in, err := waf.NewInspectorWithPatches(config(base, mode), logger, active)
	if err != nil {
		fail(err)
	}
	// Modelo positivo (BK-PM1..PM12): só com -positive-key; sem modelo aprende, com modelo observa, e só recusa
	// quando o estado registra a observação deste mesmo modelo (BK-PM8). Erro na partida é fatal.
	var posKey []byte
	positiveNow := func() (*waf.Positive, string, string, error) { return nil, "", "", nil }
	if pf.key != "" {
		if posKey, err = readPositiveKey(pf.key); err != nil {
			fail(err)
		}
		positiveNow = func() (*waf.Positive, string, string, error) {
			return loadPositive(pf, posKey, bodylimit.Max, time.Now().UTC())
		}
	}
	pos, posCurrent, warn, err := positiveNow()
	if err != nil {
		fail(err)
	}
	if warn != "" {
		logger.Printf("possessio-waf: ALARM %s", warn)
	}
	if pos != nil {
		in = in.WithPositive(pos)
		logger.Printf("possessio-waf: positive model=%q", posCurrent)
	}
	s := waf.NewExtProc(in)
	logger.Printf("possessio-waf: mode=%s rule_set=%s vpatches=%q allowed_methods=%q", mode, waf.DefaultPolicy().RuleSet, waf.Fingerprint(active), strings.Join(base.AllowedMethods, ","))
	go func() {
		current := waf.Fingerprint(active)
		for range time.Tick(10 * time.Second) {
			m, err := readMode(modeFile)
			if err != nil {
				logger.Printf("possessio-waf: ALARM mode file unreadable, keeping mode=%s: %v", s.Mode(), err)
				m = s.Mode()
			}
			// O patch vencido sai neste tick: o Load já não o devolve e loga a descarga (BK-EX58).
			nextPatches := patches()
			fp := waf.Fingerprint(nextPatches)
			pos, psig, warn, err := positiveNow()
			if err != nil {
				// Modelo ilegível: mantém o modelo em vigor, com alarme.
				logger.Printf("possessio-waf: ALARM positive model unreadable, keeping %q: %v", posCurrent, err)
				pos, psig = s.Inspector().Positive(), posCurrent
			}
			if warn != "" {
				logger.Printf("possessio-waf: ALARM %s", warn)
			}
			if m == s.Mode() && fp == current && psig == posCurrent {
				continue
			}
			next, err := waf.NewInspectorWithPatches(config(base, m), logger, nextPatches)
			if err != nil && fp != "" {
				// Nunca manter um conjunto antigo (que pode ter patch vencido): cai para o CRS sem patch.
				logger.Printf("possessio-waf: ALARM cannot compile vpatches=%q, running without virtual patches: %v", fp, err)
				nextPatches, fp = nil, ""
				next, err = waf.NewInspectorWithPatches(config(base, m), logger, nil)
			}
			if err != nil {
				logger.Printf("possessio-waf: ALARM cannot compile mode=%s, keeping mode=%s: %v", m, s.Mode(), err)
				continue
			}
			if pos != nil {
				next = next.WithPositive(pos)
			}
			if psig != posCurrent {
				logger.Printf("possessio-waf: positive %q -> %q", posCurrent, psig)
				posCurrent = psig
			}
			if m != s.Mode() {
				logger.Printf("possessio-waf: mode change %s -> %s", s.Mode(), m)
			}
			if fp != current {
				logger.Printf("possessio-waf: vpatches %q -> %q", current, fp)
			}
			current = fp
			s.Swap(next)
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
		mux := readyMux(leave, func() []any { return []any{"ok", s.Mode()} }, logger)
		srv := &http.Server{Addr: health, Handler: mux, ReadHeaderTimeout: 2 * time.Second}
		logger.Printf("possessio-waf: health %v", srv.ListenAndServe())
	}()
	if cfg == nil {
		end(waf.Serve(leave, lis, s)) // só no loopback (planListen)
		return
	}
	logger.Printf("possessio-waf: ext_proc mTLS %s, callers %s", lis.Addr(), tf.callers)
	end(waf.ServeTLS(leave, lis, s, cfg, tf.callerSet()))
}

// tlsFlags: mTLS do ext_proc (BK-H50, S-0028), no mesmo padrão do ext_authz do gate.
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
			return fmt.Errorf("ext_proc em texto claro só no loopback; %s exige -tls-cert, -tls-key, -tls-client-ca e -tls-callers (mTLS, BK-H50)", listen)
		}
		return nil
	}
	if f.cert == "" || f.key == "" || f.clientCA == "" {
		return errors.New("mTLS do ext_proc exige -tls-cert, -tls-key e -tls-client-ca")
	}
	callers := f.callerSet()
	if len(callers) == 0 {
		return errors.New("mTLS do ext_proc exige -tls-callers")
	}
	for c := range callers {
		if !strings.HasPrefix(c, "spiffe://") {
			return fmt.Errorf("chamador %q não é SPIFFE ID", c)
		}
	}
	return nil
}

type patchFlags struct{ dir, keys, modes string }

// readPatchDir lê os *.vpatch.json do diretório. Cada arquivo é lido só até um byte acima do limite do pacote, para
// que o Verify recuse com TOO_LARGE sem carregar o arquivo inteiro (BK-EX57). Sem diretório, nenhum patch.
func readPatchDir(dir string) (map[string][]byte, error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".vpatch.json") || !e.Type().IsRegular() {
			continue
		}
		fh, err := os.Open(filepath.Clean(filepath.Join(dir, e.Name()))) // diretório do operador, nome já filtrado acima
		if err != nil {
			return files, err
		}
		b, err := io.ReadAll(io.LimitReader(fh, vpatch.MaxPackageBytes+1))
		_ = fh.Close()
		if err != nil {
			return files, err
		}
		files[e.Name()] = b
	}
	return files, nil
}

// readPatchModes lê o arquivo de modos dos patches, escrito pelo updater: {"<id>":"monitor"|"enforce"}.
func readPatchModes(path string) (map[string]waf.Mode, error) {
	modes := map[string]waf.Mode{}
	if path == "" {
		return modes, nil
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // caminho do operador (flag), não do cliente
	if err != nil {
		return modes, err
	}
	obj, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return map[string]waf.Mode{}, err
	}
	for id, v := range obj {
		m, _ := v.(string)
		if waf.Mode(m) != waf.ModeMonitor && waf.Mode(m) != waf.ModeEnforce {
			return map[string]waf.Mode{}, fmt.Errorf("virtual patch mode for %q must be monitor or enforce", id)
		}
		modes[id] = waf.Mode(m)
	}
	return modes, nil
}

func readMode(path string) (waf.Mode, error) {
	if path == "" {
		return "", fmt.Errorf("-mode-file is required")
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // arquivo de modo nomeado pelo operador (flag)
	if err != nil {
		return "", err
	}
	obj, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return "", err
	}
	m, _ := obj["mode"].(string)
	if waf.Mode(m) != waf.ModeMonitor && waf.Mode(m) != waf.ModeEnforce || len(obj) != 1 {
		return "", fmt.Errorf("mode file must be exactly {\"mode\":\"monitor\"|\"enforce\"}")
	}
	return waf.Mode(m), nil
}
