// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-console is the Possessio management console (S-0041):
// operators sign in with a passkey and see the suite. It reads the
// possessio-collector JSON lines read-only and holds no operator signing key.
//
//	possessio-console -listen 127.0.0.1:9440 -origin http://localhost:9440 \
//	  -collector-log /var/log/possessio/collector.jsonl -state /var/lib/possessio-console
//
// Plain HTTP is accepted only for an http://localhost origin (passkeys need a
// secure context and a domain name, never an IP). Anything else needs -cert
// and -key and an https origin.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/console"
	"possessiosec.com/possessio/go/console/collectorlog"
	"possessiosec.com/possessio/go/console/traffic"
	"possessiosec.com/possessio/go/internal/pqc"
)

type options struct {
	listen, origin, collectorLog, state, cert, key, auditDirs      string
	telURL, telCert, telKey, telCA, postureRoot                    string
	edgeConfig                                                     string
	gateConfig, gateSources, guardDir, egressDir                   string
	enrollDir, collectorURL, collectorPin, packagesDir, installURL string
	gateLog, wafLog, syncBundle, appsFile, banFile, providersDir   string
	syncTrust                                                      string
	historyDir, historyPub, historyRequests                        string
	cspDir, cspEvents, cspState                                    string
	keysRisk, keysDir, internalCA                                  string
	opsStatus                                                      string
	oidcIssuer, oidcClient, oidcSecretFile, oidcACR, oidcLabel     string
	heartbeat, poll                                                time.Duration
	learnWindow, learnQuiet                                        int
	tracerConfig                                                   string
	advisorDir, advisorState                                       string
	suiteVersion, edgeLog, supportSpool, supportLogs, backupDir    string
	rsSocket, rsDir, rsState, rsPkgDir                             string
}

func parse(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("possessio-console", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.listen, "listen", "127.0.0.1:9440", "address to listen on")
	fs.StringVar(&o.origin, "origin", "http://localhost:9440", "exact origin operators open in the browser")
	fs.StringVar(&o.collectorLog, "collector-log", "/var/log/possessio/collector.jsonl", "possessio-collector -out file (read-only)")
	fs.StringVar(&o.state, "state", "/var/lib/possessio-console", "state directory (operators and their passkeys)")
	fs.StringVar(&o.cert, "cert", "", "TLS certificate (required unless the origin is http://localhost)")
	fs.StringVar(&o.key, "key", "", "TLS key")
	fs.StringVar(&o.telURL, "telemetry-url", "", "possessio-telemetry panel API (https), for the SIEM screen; empty = not configured")
	fs.StringVar(&o.telCert, "telemetry-cert", "", "client certificate the console presents to the telemetry panel (its CN goes in panel.delegating_clients)")
	fs.StringVar(&o.telKey, "telemetry-key", "", "key of -telemetry-cert")
	fs.StringVar(&o.telCA, "telemetry-ca", "", "CA that issued the telemetry panel's server certificate")
	fs.StringVar(&o.gateLog, "gate-log", "", "possessio-gate decision log file (POSSESSIO_DECISION_LOG_FILE), read-only: dashboard and routes")
	fs.StringVar(&o.appsFile, "apps-file", "", "the installer's apps.env (read-only): protected applications screen")
	fs.StringVar(&o.providersDir, "providers-dir", "", "the server's provider lists and status (read-only): protection in front screen")
	fs.StringVar(&o.advisorDir, "advisor-dir", "", "the server's advisor directory with advisor.json and advisor.status (read-only): AI advisor screen")
	fs.StringVar(&o.advisorState, "advisor-state", "", "the AI advisor's state directory: budget, events, drafts (read-only)")
	fs.StringVar(&o.banFile, "ban-file", "", "the server's ban.env (read-only): attacker blocking screen (fail2ban and Cloudflare)")
	fs.StringVar(&o.syncBundle, "sync-bundle", "", "bundle the gate applied (possessio sync -out), read-only: Protections screen")
	fs.StringVar(&o.syncTrust, "sync-trust", "", "public trust file of the bundle (possessio-gate sync-trust -out), read-only: the console verifies -sync-bundle's signatures with it")
	fs.StringVar(&o.wafLog, "waf-log", "", "possessio-waf log file, read-only: WAF screen")
	fs.StringVar(&o.enrollDir, "enroll-dir", "", "directory shared with possessio-collector -enroll-dir for agent enrollment (S-0042)")
	fs.StringVar(&o.collectorURL, "collector-url", "", "collector URL the servers reach, shown in the enroll command (https://host:port)")
	fs.StringVar(&o.collectorPin, "collector-pin", "", "SHA-256 of the collector's public key, hex, shown in the enroll command")
	fs.StringVar(&o.installURL, "sensor-install-url", defaultInstallURL, "one-command sensor installer (signed release asset) shown with the enroll code; https")
	fs.StringVar(&o.packagesDir, "packages-dir", "", "folder of sensor and fence packages offered for download (read-only)")
	fs.StringVar(&o.guardDir, "guard-dir", "", "folder of the signed contracts file (contracts.json, contracts.json.sig, operator.pub), read-only; empty: contracts off")
	fs.StringVar(&o.egressDir, "egress-dir", "", "folder with status.json and egress.jsonl of possessio-egress, read-only; empty: egress guard off")
	fs.StringVar(&o.gateConfig, "gate-config", "", "possessio-gate.json (read-only): protected applications on the map")
	fs.StringVar(&o.gateSources, "gate-sources", "", "the gate's addresses as CIDRs, comma separated: peers in them are drawn as the gate on the map")
	fs.StringVar(&o.postureRoot, "posture-root", "", "possessio-l7 runtime root the gate writes the signed posture to (read-only), for the posture badge")
	fs.StringVar(&o.edgeConfig, "edge-config", "", "the edge's Envoy configuration (read-only): L7 traffic limits screen")
	fs.StringVar(&o.oidcIssuer, "oidc-issuer", "", "company sign-in (OIDC) issuer, https; empty = passkeys only")
	fs.StringVar(&o.oidcClient, "oidc-client-id", "", "the console's client id at the identity provider")
	fs.StringVar(&o.oidcSecretFile, "oidc-client-secret-file", "", "file holding the client secret (0600, never on the command line)")
	fs.StringVar(&o.oidcACR, "oidc-acr", "", "accepted acr values, comma separated; empty = not checked")
	fs.StringVar(&o.oidcLabel, "oidc-label", "", "text of the sign-in button, e.g. the provider's name")
	fs.StringVar(&o.cspDir, "csp-dir", "", "possessio-csp policy store, read-only: CSP screen (S-0054)")
	fs.StringVar(&o.cspEvents, "csp-events", "", "possessio-csp event log, read-only: CSP screen (S-0054)")
	fs.StringVar(&o.cspState, "csp-state", "", "possessio-csp auto state directory, read-only: automatic promotion on the CSP screen")
	fs.StringVar(&o.historyDir, "history-dir", "", "possessio-history directory (read-only trail; freeze requests go to its requests/): device history screen (S-0043)")
	fs.StringVar(&o.historyPub, "history-pub", "", "possessio-history signing public key (PEM): the trail's checkpoints are verified with it")
	fs.StringVar(&o.historyRequests, "history-requests", "", "where freeze requests are written (default <history-dir>/requests)")
	fs.StringVar(&o.internalCA, "internal-ca", "", "the stack's internal CA certificate, read-only: warns from 90 days before it expires")
	fs.StringVar(&o.keysRisk, "keys-risk", "", "software-key risk acceptance (possessio-keys accept-risk), read-only: banner and Keys screen (S-0045)")
	fs.StringVar(&o.keysDir, "keys-dir", "", "folder of .softkms key files, read-only headers only (optional)")
	fs.StringVar(&o.opsStatus, "ops-status", "", "possessio-ops ops-status.json (read-only): start page, storage and updates (S-0047)")
	fs.StringVar(&o.suiteVersion, "suite-version", os.Getenv("POSSESSIO_VERSION"), "the suite's version (release.env POSSESSIO_VERSION), used in the support package name")
	fs.StringVar(&o.edgeLog, "edge-log", "", "the edge's refusal log (Envoy 403/413, refused.log), read-only: support package")
	fs.StringVar(&o.supportSpool, "support-spool", "", "folder where the server's support-spool copies each container's output, read-only: support package")
	fs.StringVar(&o.backupDir, "backup-dir", "", "folder where the server's backup.sh keeps the encrypted copies of the configuration and their status, read-only: backup screen (S-0072)")
	fs.StringVar(&o.rsSocket, "remote-support-socket", "", "possessio-support-bridge's Unix socket: remote support screen (S-0069); empty = not configured")
	fs.StringVar(&o.rsState, "remote-support-state", "", "the console's remote support state (0700): download links, installations, access-code signing key")
	fs.StringVar(&o.rsPkgDir, "remote-support-pkg-dir", "", "folder with the release's signed bridge package (possessio-remote-support-*.tar.gz, installer, .sigstore.json)")
	fs.StringVar(&o.rsDir, "remote-support-dir", "", "the bridge's recordings folder, read-only: remote support history in the support package")
	fs.StringVar(&o.supportLogs, "support-log", "", "protected application logs for the support package, name=path comma separated (file or folder, read-only)")
	fs.StringVar(&o.auditDirs, "audit-dir", "", "other audit trail directories to show read-only, comma separated (e.g. the telemetry trail)")
	fs.DurationVar(&o.heartbeat, "heartbeat", 60*time.Second, "sensor heartbeat interval (silence is 5 missed heartbeats)")
	fs.DurationVar(&o.poll, "poll", time.Second, "how often the collector log is read")
	fs.IntVar(&o.learnWindow, "learn-window-days", 35, "learned profile: days in complain before the enforce command is offered (sensor-learn.md BK-AP15)")
	fs.IntVar(&o.learnQuiet, "learn-quiet-days", 14, "learned profile: days without a new item or an interruption (BK-AP15)")
	fs.StringVar(&o.tracerConfig, "tracer-config", "/etc/possessio-tracer/tracer.json", "the tracer's configuration path printed in the enforce command")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	u, err := url.Parse(o.origin)
	if err != nil {
		return o, err
	}
	if u.Scheme == "https" && (o.cert == "" || o.key == "") {
		return o, errors.New("an https origin needs -cert and -key")
	}
	if u.Scheme == "http" && (o.cert != "" || o.key != "") {
		return o, errors.New("-cert and -key need an https origin")
	}
	if o.telURL != "" {
		tu, err := url.Parse(o.telURL)
		if err != nil || tu.Scheme != "https" || tu.Host == "" || o.telCert == "" || o.telKey == "" || o.telCA == "" {
			return o, errors.New("-telemetry-url must be https and needs -telemetry-cert, -telemetry-key and -telemetry-ca (mTLS, BK-T64)")
		}
	}
	for _, c := range splitList(o.gateSources) {
		if _, err := netip.ParsePrefix(c); err != nil {
			return o, errors.New("-gate-sources: " + c + " is not a CIDR")
		}
	}
	if o.collectorPin != "" && !pinRe.MatchString(o.collectorPin) {
		return o, errors.New("-collector-pin must be 64 hex characters")
	}
	if o.collectorURL != "" {
		if cu, err := url.Parse(o.collectorURL); err != nil || cu.Scheme != "https" || cu.Host == "" || cu.Path != "" {
			return o, errors.New("-collector-url must be https://host:port")
		}
	}
	if iu, err := url.Parse(o.installURL); o.installURL != "" && (err != nil || iu.Scheme != "https" || iu.Host == "" || strings.ContainsAny(o.installURL, " '\"\\$`;|&<>")) {
		return o, errors.New("-sensor-install-url must be an https URL without shell characters")
	}
	if (o.oidcIssuer == "") != (o.oidcClient == "") || (o.oidcIssuer == "") != (o.oidcSecretFile == "") {
		return o, errors.New("-oidc-issuer, -oidc-client-id and -oidc-client-secret-file go together")
	}
	if _, err := supportLogs(o.supportLogs); err != nil {
		return o, err
	}
	if o.heartbeat < time.Second || o.poll < 100*time.Millisecond {
		return o, errors.New("-heartbeat or -poll too small")
	}
	return o, nil
}

func main() {
	o, err := parse(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-console:", err)
		os.Exit(2)
	}
	tel, err := telemetryClient(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-console:", err)
		os.Exit(1)
	}
	oidc, err := oidcConfig(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-console:", err)
		os.Exit(1)
	}
	hpub, err := historyPub(o.historyDir, o.historyPub)
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-console:", err)
		os.Exit(1)
	}
	slogs, _ := supportLogs(o.supportLogs) // checked by parse
	var tr *traffic.Stats
	if o.gateLog != "" || o.wafLog != "" {
		tr = traffic.New(o.gateLog != "", o.wafLog != "")
	}
	store := collectorlog.NewStore()
	tail := collectorlog.NewTailer(o.collectorLog, store)
	srv, err := console.New(console.Config{Origin: o.origin, StateDir: o.state, Store: store, Source: tail, Heartbeat: o.heartbeat, Log: os.Stderr,
		AuditDirs: splitList(o.auditDirs), Telemetry: tel, PostureRoot: o.postureRoot, EdgeConfig: o.edgeConfig,
		SyncBundle: o.syncBundle, SyncTrust: o.syncTrust, AppsFile: o.appsFile, BanFile: o.banFile, ProvidersDir: o.providersDir, AdvisorConfigDir: o.advisorDir, AdvisorStateDir: o.advisorState, GateConfig: o.gateConfig, GuardDir: o.guardDir, EgressDir: o.egressDir, GateSources: prefixes(o.gateSources),
		Traffic: tr, EnrollDir: o.enrollDir, CollectorURL: o.collectorURL, CollectorPin: strings.ToLower(o.collectorPin), InstallURL: o.installURL, PackagesDir: o.packagesDir, OIDC: oidc,
		HistoryDir: o.historyDir, HistoryRequests: o.historyRequests, HistoryPub: hpub, InternalCA: o.internalCA, KeysRisk: o.keysRisk, KeysDir: o.keysDir, OpsStatus: o.opsStatus,
		LearnWindowDays: o.learnWindow, LearnQuietDays: o.learnQuiet, TracerConfig: o.tracerConfig,
		CSPDir: o.cspDir, CSPEvents: o.cspEvents, CSPState: o.cspState,
		SuiteVersion: o.suiteVersion, GateLog: o.gateLog, WAFLog: o.wafLog, EdgeLog: o.edgeLog, SupportSpool: o.supportSpool, SupportLogs: slogs, BackupDir: o.backupDir,
		RemoteSupportSocket: o.rsSocket, RemoteSupportDir: o.rsDir, RemoteSupportState: o.rsState, RemoteSupportPkgDir: o.rsPkgDir,
		RemoteSupportIdentity: os.Getenv("POSSESSIO_SIGNER_IDENTITY"), RemoteSupportIssuer: os.Getenv("POSSESSIO_SIGNER_ISSUER")})
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-console:", err)
		os.Exit(1)
	}
	stop := make(chan struct{})
	go tail.Run(o.poll, stop)
	go func() { // the learning window outlives the collector's log (sensor-learn.md BK-AP29)
		tk := time.NewTicker(time.Minute)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				if err := srv.SaveLearn(); err != nil {
					fmt.Fprintln(os.Stderr, "possessio-console: learned profile state:", err)
				}
			}
		}
	}()
	if tr != nil {
		go tr.Follow(o.gateLog, o.wafLog, 2*time.Second, stop)
	}
	if link, until, ok := srv.EnrollmentLink(); ok {
		fmt.Fprintf(os.Stderr, "possessio-console: no operator yet. Open this single-use link before %s UTC to enroll the first operator's passkey:\n  %s\n",
			until.UTC().Format("15:04"), link)
		fmt.Fprintln(os.Stderr, "possessio-console: ainda não há operador. Abra o link de uso único acima antes do horário indicado (UTC) para cadastrar a passkey do primeiro operador; depois disso, reinicie para ganhar outro link.")
	}
	hs := &http.Server{
		Addr:              o.listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
		<-sig
		close(stop)
		if err := srv.SaveLearn(); err != nil {
			fmt.Fprintln(os.Stderr, "possessio-console: learned profile state:", err)
		}
		if err := srv.Close(); err != nil { // checkpoint pendente da trilha da console
			fmt.Fprintln(os.Stderr, "possessio-console: audit trail:", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx) // saída: o que não fechou em 5 s cai junto com o processo
	}()
	fmt.Fprintf(os.Stderr, "possessio-console: listening on %s for %s, reading %s\n", o.listen, o.origin, o.collectorLog)
	if o.cert != "" {
		err = hs.ListenAndServeTLS(o.cert, o.key)
	} else {
		err = hs.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "possessio-console:", err)
		os.Exit(1)
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// supportLogs reads -support-log: name=path pairs, names unique and plain
// (they become file names inside the package), paths absolute.
func supportLogs(s string) ([]console.SupportLog, error) {
	var out []console.SupportLog
	seen := map[string]bool{}
	for _, p := range splitList(s) {
		n, path, ok := strings.Cut(p, "=")
		n, path = strings.TrimSpace(n), strings.TrimSpace(path)
		if !ok || !console.ValidSupportName(n) || seen[n] || !filepath.IsAbs(path) {
			return nil, errors.New("-support-log: " + p + " must be name=/absolute/path (name: lower case letters, digits, . _ -, unique)")
		}
		seen[n] = true
		out = append(out, console.SupportLog{Name: n, Path: filepath.Clean(path)})
	}
	return out, nil
}

// telemetryClient is the mTLS client of the SIEM screen, or nil.
func telemetryClient(o options) (*console.Telemetry, error) {
	if o.telURL == "" {
		return nil, nil
	}
	if o.telCert == "" || o.telKey == "" || o.telCA == "" {
		return nil, errors.New("-telemetry-url needs -telemetry-cert, -telemetry-key and -telemetry-ca")
	}
	tr := &telemetryTransport{cert: o.telCert, key: o.telKey, ca: o.telCA}
	if _, err := tr.current(); err != nil {
		// A console sobe sem a telemetria e lê os arquivos de novo a cada pedido (BK-T84: falha degrada, não derruba).
		fmt.Fprintln(os.Stderr, "possessio-console: telemetry certificate not usable yet, telemetry pages unavailable:", err)
	}
	return &console.Telemetry{BaseURL: o.telURL, Client: &http.Client{Transport: tr, Timeout: 15 * time.Second}}, nil
}

// telemetryTransport reads the client certificate again when its files change (BK-T87), so a renewal needs no restart.
// Files that do not load, as in the middle of a renewal, keep the pair in use.
type telemetryTransport struct {
	cert, key, ca string
	mu            sync.Mutex
	sum           [sha256.Size]byte
	tr            *http.Transport
}

func (t *telemetryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr, err := t.current()
	if err != nil {
		return nil, err
	}
	return tr.RoundTrip(r)
}

func (t *telemetryTransport) current() (*http.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tr, sum, err := t.load()
	if err != nil {
		if t.tr != nil {
			return t.tr, nil
		}
		return nil, err
	}
	if tr != nil {
		if t.tr != nil {
			t.tr.CloseIdleConnections()
		}
		t.tr, t.sum = tr, sum
	}
	return t.tr, nil
}

// load returns a nil transport when the files are the ones in use.
func (t *telemetryTransport) load() (*http.Transport, [sha256.Size]byte, error) {
	var none, sum [sha256.Size]byte
	var bs [3][]byte
	for i, p := range []string{t.cert, t.key, t.ca} {
		b, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			return nil, none, err
		}
		bs[i] = b
	}
	sum = sha256.Sum256(bytes.Join(bs[:], []byte{0}))
	if t.tr != nil && sum == t.sum {
		return nil, sum, nil
	}
	pair, err := tls.X509KeyPair(bs[0], bs[1])
	if err != nil {
		return nil, none, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bs[2]) {
		return nil, none, errors.New("-telemetry-ca holds no certificate")
	}
	return &http.Transport{TLSClientConfig: pqc.Strict(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}),
		Proxy: nil, ResponseHeaderTimeout: 10 * time.Second}, sum, nil
}

func prefixes(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range splitList(s) {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

var pinRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// defaultInstallURL is the signed one-command installer of the latest release (go/sensor/install.sh, INSTALL.md).
const defaultInstallURL = "https://github.com/possessiosec/possessio/releases/latest/download/possessio-sensor-install.sh"

// oidcConfig reads the client secret from its file, which must not be readable by group or others.
func oidcConfig(o options) (*console.OIDC, error) {
	if o.oidcIssuer == "" {
		return nil, nil
	}
	p := filepath.Clean(o.oidcSecretFile)
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("-oidc-client-secret-file must be 0600 or stricter")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	sec := strings.TrimSpace(string(b))
	if sec == "" {
		return nil, errors.New("-oidc-client-secret-file is empty")
	}
	return &console.OIDC{Issuer: o.oidcIssuer, ClientID: o.oidcClient, ClientSecret: sec, ACR: splitList(o.oidcACR), Label: o.oidcLabel}, nil
}

// historyPub lê a chave pública da história (PEM); sem -history-dir não há tela de história.
func historyPub(dir, path string) (pqc.Key, error) {
	if dir == "" {
		return nil, nil
	}
	if path == "" {
		return nil, errors.New("-history-dir needs -history-pub")
	}
	b, err := os.ReadFile(filepath.Clean(path)) // -history-pub, do operador
	if err != nil {
		return nil, err
	}
	// composta (S-0057) ou Ed25519 da história antiga; o tipo decide o algoritmo (BK-PQ03)
	pub, err := pqc.ParsePublicPEM(b)
	if err != nil {
		return nil, errors.New("-history-pub: not a composite or Ed25519 public key")
	}
	return pub, nil
}
