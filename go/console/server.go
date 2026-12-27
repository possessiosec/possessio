// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package console is the Possessio management console (S-0041): the local,
// administrative web server where operators sign in with a passkey and see
// and steer the suite. It reads what the components publish; it holds no
// operator signing key, so a compromised console cannot forge a fence order
// or a policy bundle, only show or queue what operators sign elsewhere.
package console

import (
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/console/collectorlog"
	"possessiosec.com/possessio/go/console/traffic"
	"possessiosec.com/possessio/go/console/webauthn"
	"possessiosec.com/possessio/go/internal/pqc"
)

// Limits of the sign-in.
const (
	SessionCookie   = "possessio_console"
	SessionIdle     = 30 * time.Minute
	SessionMax      = 8 * time.Hour
	EnrollmentTTL   = 15 * time.Minute
	ceremonyTTL     = 2 * time.Minute
	maxCeremonies   = 1000
	maxSessions     = 1000
	maxTokenFailure = 5
	loginPerMinute  = 30
	maxBody         = 16 << 10
	// maxAppsBody is the body of the application lists (apps and setup previews): 128 applications with long names
	// and every field take about 80 KiB.
	maxAppsBody = 128 << 10
)

//go:embed static
var static embed.FS

// Source is the collector log as the console reads it.
type Source interface{ Status() collectorlog.Status }

// Config of a console.
type Config struct {
	Origin    string // exact origin the browser opens, e.g. http://localhost:9440
	StateDir  string // operators.json lives here
	Store     *collectorlog.Store
	Source    Source
	Heartbeat time.Duration // the sensors' heartbeat interval
	Now       func() time.Time
	Log       io.Writer // audit lines, JSON
	AuditDirs []string  // other trails to show read-only (e.g. the telemetry trail)
	// PostureRoot is the possessio-l7 runtime root the gate writes the signed posture to; read-only here.
	PostureRoot string
	GateConfig  string         // possessio-gate.json, read-only: protected applications on the map
	GateSources []netip.Prefix // the gate's addresses: peers in them are drawn as the gate
	GuardDir    string         // folder of the signed contracts file (go/guard), read-only; empty = contracts off
	EgressDir   string         // status.json and egress.jsonl of possessio-egress, read-only; empty = off
	// Agent enrollment (S-0042): directory shared with the collector, its URL and key pin for the command, packages.
	EnrollDir, CollectorURL, CollectorPin, PackagesDir string
	// InstallURL is the one-command sensor installer shown with an enroll code (empty: only the enroll command).
	InstallURL   string
	Traffic      *traffic.Stats // gate decision log and WAF log; nil = not configured
	SyncBundle   string         // the gate's applied bundle.json, read-only (policy in force)
	SyncTrust    string         // public trust file (possessio-gate sync-trust), read-only: verifies SyncBundle's signatures
	Telemetry    *Telemetry     // SIEM destinations API; nil = the SIEM screen says not configured
	OIDC         *OIDC          // company sign-in; nil = passkeys only
	AppsFile     string         // the installer's apps.env, read-only (protected applications)
	BanFile      string         // the server's ban.env, read-only (attacker blocking, S-0052)
	ProvidersDir string         // provider lists and status kept by provider.sh, read-only (protection in front)
	// Device history (S-0043): possessio-history directory read-only, its public key, the requests directory
	// (default <dir>/requests) where admins ask for freezes.
	HistoryDir, HistoryRequests string
	CSPDir, CSPEvents           string // possessio-csp store and event log, read-only: CSP screen (S-0054)
	CSPState                    string // state directory of possessio-csp auto (auto-status.json), read-only
	HistoryPub                  pqc.Key
	// Learned profile (sensor-learn.md): readiness policy and the tracer's configuration path printed in the command.
	LearnWindowDays, LearnQuietDays int
	TracerConfig                    string
	// Signing keys (S-0045): the software-key risk acceptance and, optionally, the folder of .softkms headers; read-only.
	KeysRisk, KeysDir string
	// InternalCA is the stack's internal CA certificate, read-only: a banner from 90 days before it expires (BK-CR04).
	InternalCA string
	// OpsStatus is possessio-ops' ops-status.json (S-0047), read-only: start
	// page, storage and updates. Empty = those screens say not configured.
	OpsStatus string
	// AI advisor (S-0067): the directory with advisor.json and advisor.status written by advisor.sh, and the
	// advisor's state directory (budget, events, drafts); both read-only. Empty = the screen says not configured.
	AdvisorConfigDir, AdvisorStateDir string
	// Support package (S-0068): the suite's version (release.env POSSESSIO_VERSION) for the package name, the log
	// paths the package reads (gate decisions, WAF, edge refusals), the host's container spool folder and the
	// protected application's own logs. All read-only; empty = left out of the package and said so in it.
	SuiteVersion             string
	GateLog, WAFLog, EdgeLog string
	SupportSpool             string
	SupportLogs              []SupportLog
	// Remote support (S-0069): the bridge's Unix socket and its folder of signed recordings (read-only, also
	// in the support package). Empty socket = the screen says not configured.
	RemoteSupportSocket, RemoteSupportDir string
	// EdgeConfig is the edge's Envoy configuration, read-only: the L7 traffic
	// limits screen checks its possessio-l7 blocks. Empty = not configured.
	EdgeConfig string
	// Download once, access per ticket (BK-RSUP14..RSUP18): the console's own state (download links, installations,
	// the key that signs access codes) and the folder with the release's signed files of the bridge package.
	RemoteSupportState, RemoteSupportPkgDir string
	// The release's signing identity and issuer (the ones start.sh verifies the images with), printed in the install
	// command so that the operator does not have to look them up.
	RemoteSupportIdentity, RemoteSupportIssuer string
	// BackupDir is the folder of encrypted copies of the configuration and their status, written by the server's
	// backup.sh (S-0072); read-only here, and the console has no key that opens them. Empty = not configured.
	BackupDir string
}

// Server is the console.
type Server struct {
	cfg       Config
	rp        webauthn.RP
	host      string
	secure    bool
	ops       *operators
	trail     *audit.Trail
	trailKeys map[string][]byte
	oidc      *oidcState

	mu         sync.Mutex
	invites    map[string]*invite // sha256(token) -> invite
	bootstrap  string             // the first operator's token, while nobody is enrolled
	ceremonies map[string]*ceremony
	sessions   map[string]*session // sha256(cookie) -> session; also in sessionsFile
	loginTimes []time.Time
	loginMu    sync.Mutex // one assertion check at a time: the counter check is atomic
	logMu      sync.Mutex
	sessMu     sync.Mutex // one write of sessionsFile at a time
	sessBad    bool       // the last write failed; under sessMu

	supportBusy sync.Mutex // one support package at a time
	supportMu   sync.Mutex
	supportLast *supportRecord

	rs  *remoteSupport // nil = remote support not configured
	rsi *rsInstalls    // nil = no download links / installations (tests, old setups)
}

type invite struct {
	expires  time.Time
	failures int
	by       string
	role     string
}

type ceremony struct {
	kind      string // enroll or login
	challenge []byte
	expires   time.Time
	name      string
	userID    []byte
	invite    string
	role      string
	ttl       time.Duration // 0 = ceremonyTTL
	nonce     string        // oidc
	verifier  string        // oidc PKCE
	binding   string        // oidc: sha256 of the browser cookie
	link      string        // oidc: the signed-in operator linking an identity; empty = sign-in
}

type session struct {
	operator  string
	passkeys  string // the operator's passkeys at sign-in (operators.passkeySet)
	created   time.Time
	seen      time.Time
	saved     time.Time // seen as last written to sessionsFile
	passkeyAt time.Time // passkey sign-in with user verification; zero for SSO (BK-RSUP18)
}

// New returns a console; with no operator enrolled it creates the bootstrap
// link (EnrollmentLink).
func New(cfg Config) (*Server, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Host == "" || u.Path != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("console: -origin must be scheme://host[:port]")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" {
		return nil, errors.New("console: plain http only as http://localhost (passkeys need a secure context)")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = os.Stderr
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	ops, err := loadOperators(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	tr, pub, err := openTrail(cfg.StateDir, cfg.Now)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, rp: webauthn.RP{ID: u.Hostname(), Origin: cfg.Origin}, host: u.Host, secure: u.Scheme == "https", ops: ops,
		trail: tr, trailKeys: pub, invites: map[string]*invite{}, ceremonies: map[string]*ceremony{}, sessions: map[string]*session{}}
	if cfg.OIDC != nil {
		if s.oidc, err = newOIDC(*cfg.OIDC, cfg.Now); err != nil {
			return nil, err
		}
	}
	if err := s.loadLearn(); err != nil {
		return nil, err
	}
	if err := s.loadSessions(); err != nil {
		s.audit("sessions", "", "failed", "unreadable") // everybody signs in again
	}
	if s.rsi, err = newRSInstalls(cfg.RemoteSupportState, cfg.RemoteSupportPkgDir); err != nil {
		return nil, err
	}
	if s.rs = newRemoteSupport(cfg.RemoteSupportSocket); s.rs != nil {
		go s.heartbeatLoop()
	}
	if ops.count() == 0 {
		s.newInvite("bootstrap", RoleAdmin) // the first operator is admin
	}
	return s, nil
}

var b64 = base64.RawURLEncoding

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // sem aleatoriedade não há console segura
	}
	return b
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return string(h[:])
}

func (s *Server) newInvite(by, role string) (string, time.Time) {
	tok := b64.EncodeToString(random(32))
	until := s.cfg.Now().Add(EnrollmentTTL)
	s.mu.Lock()
	if by == "bootstrap" {
		for k, v := range s.invites {
			if v.by == "bootstrap" {
				delete(s.invites, k)
			}
		}
	}
	s.invites[digest(tok)] = &invite{expires: until, by: by, role: role}
	if by == "bootstrap" {
		s.bootstrap = tok
	}
	s.mu.Unlock()
	return tok, until
}

// EnrollmentLink is the bootstrap link while no operator is enrolled. The
// token is in the fragment, so it never reaches a proxy log or a Referer.
func (s *Server) EnrollmentLink() (string, time.Time, bool) {
	if s.ops.count() > 0 {
		return "", time.Time{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	iv := s.invites[digest(s.bootstrap)]
	if s.bootstrap == "" || iv == nil {
		return "", time.Time{}, false
	}
	return s.cfg.Origin + "/#enroll=" + s.bootstrap, iv.expires, true
}

func (s *Server) audit(event, operator, result, reason string) {
	line := map[string]string{"at": s.cfg.Now().UTC().Format(time.RFC3339), "component": "possessio-console", "event": event, "result": result}
	if operator != "" {
		line["operator"] = operator
	}
	if reason != "" {
		line["reason"] = reason
	}
	fields := []audit.Field{{K: "result", V: result}}
	if operator != "" {
		fields = append(fields, audit.Field{K: "operator", V: operator})
	}
	if reason != "" {
		fields = append(fields, audit.Field{K: "reason", V: reason})
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if _, err := s.trail.Append("console."+event, fields); err != nil {
		line["trail_error"] = err.Error() // a linha continua na saída de erro; a falha da trilha fica visível
	}
	_ = json.NewEncoder(s.cfg.Log).Encode(line) // cópia na saída de erro (docker logs)
}

// Close writes the sessions and the pending checkpoint of the console's trail.
func (s *Server) Close() error {
	s.saveSessions()
	return s.trail.Close()
}

// Handler serves the console.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(static, "static")
	files := http.FileServer(http.FS(sub))
	mux.Handle("/", files)
	mux.HandleFunc("/api/session", s.withSession(s.getSession))
	mux.HandleFunc("/api/logout", s.withSession(s.logout))
	mux.HandleFunc("/api/sensors", s.withSession(s.sensors))
	mux.HandleFunc("/api/screens", s.withSession(s.screens))
	mux.HandleFunc("/api/enroll/invite", s.withSession(s.invite))
	mux.HandleFunc("/api/audit", s.withSession(s.auditTrails))
	mux.HandleFunc("/api/siem", s.withSession(s.siemList))
	mux.HandleFunc("/api/siem/preview", s.withSession(s.siemPreview))
	mux.HandleFunc("/api/posture", s.withSession(s.posture))
	mux.HandleFunc("/api/l7", s.withSession(s.l7View))
	mux.HandleFunc("/api/install", s.withSession(s.installView))
	mux.HandleFunc("/api/pki", s.withSession(s.pkiView))
	mux.HandleFunc("/api/devices", s.withSession(s.enrolledView))
	mux.HandleFunc("/api/challenge", s.withSession(s.challengeView))
	mux.HandleFunc("/api/guard", s.withSession(s.guardView))
	mux.HandleFunc("/api/egress", s.withSession(s.egressView))
	mux.HandleFunc(guardPreviewPath, s.withSession(s.guardPreview))
	mux.HandleFunc("/api/parameters", s.withSession(s.parametersView))
	mux.HandleFunc("/api/map", s.withSession(s.mapView))
	mux.HandleFunc("/api/traffic", s.withSession(s.traffic))
	mux.HandleFunc("/api/history", s.withSession(s.historyView))
	mux.HandleFunc("/api/csp", s.withSession(s.cspView))
	mux.HandleFunc("/api/history/verify", s.withSession(s.historyVerify))
	mux.HandleFunc("/api/history/freeze", s.withSession(s.historyFreeze))
	mux.HandleFunc("/api/profile", s.withSession(s.profileList))
	mux.HandleFunc("/api/profile/subject", s.withSession(s.profileSubject))
	mux.HandleFunc("/api/profile/decide", s.withSession(s.profileDecide))
	mux.HandleFunc("/api/profile/command", s.withSession(s.profileCommand))
	mux.HandleFunc("/api/profile/file", s.withSession(s.profileFile))
	mux.HandleFunc("/api/policy", s.withSession(s.policyView))
	mux.HandleFunc("/api/policy/status", s.withSession(s.policyStatus))
	mux.HandleFunc("/api/reonboard/devices", s.withSession(s.devicesView))
	mux.HandleFunc("/api/setup", s.withSession(s.setupView))
	mux.HandleFunc("/api/setup/preview", s.withSession(s.setupPreview))
	mux.HandleFunc("/api/setup/done", s.withSession(s.setupDone))
	mux.HandleFunc("/api/apps", s.withSession(s.appsView))
	mux.HandleFunc("/api/apps/preview", s.withSession(s.appsPreview))
	mux.HandleFunc("/api/promote/preview", s.withSession(s.promotePreview))
	mux.HandleFunc("/api/ban", s.withSession(s.banView))
	mux.HandleFunc("/api/ban/preview", s.withSession(s.banPreview))
	mux.HandleFunc("/api/deception", s.withSession(s.deceptionView))
	mux.HandleFunc("/api/deception/preview", s.withSession(s.deceptionPreview))
	mux.HandleFunc("/api/front", s.withSession(s.frontView))
	mux.HandleFunc("/api/front/preview", s.withSession(s.frontPreview))
	mux.HandleFunc("/api/advisor", s.withSession(s.advisorView))
	mux.HandleFunc("/api/advisor/preview", s.withSession(s.advisorPreview))
	mux.HandleFunc("/api/policy/preview", s.withSession(s.policyPreview))
	mux.HandleFunc("/api/agents", s.withSession(s.agents))
	mux.HandleFunc("/api/agents/code", s.withSession(s.agentCode))
	mux.HandleFunc("/api/agents/decide", s.withSession(s.agentDecide))
	mux.HandleFunc("/api/packages", s.withSession(s.packages))
	mux.HandleFunc("/pkg/", s.withSession(s.pkgFile))
	mux.HandleFunc("/api/siem/change", s.withSession(s.siemChange))
	mux.HandleFunc("/api/keys", s.withSession(s.keysView))
	mux.HandleFunc("/api/keys/accept", s.withSession(s.keysAccept))
	mux.HandleFunc("/api/keys/plan", s.withSession(s.keysPlan))
	mux.HandleFunc("/api/operators", s.withSession(s.operatorsView))
	mux.HandleFunc("/api/operators/revoke", s.withSession(s.revoke))
	mux.HandleFunc("/api/enroll/begin", s.post(s.enrollBegin))
	mux.HandleFunc("/api/enroll/finish", s.post(s.enrollFinish))
	mux.HandleFunc("/api/signin-options", s.signinOptions)
	mux.HandleFunc("/api/oidc/begin", s.post(s.oidcBegin))
	mux.HandleFunc("/api/oidc/link", s.withSession(s.oidcLink))
	mux.HandleFunc("/api/operators/unlink-sso", s.withSession(s.unlinkSSO))
	mux.HandleFunc("/oidc/callback", s.oidcCallback)
	mux.HandleFunc("/api/login/begin", s.post(s.loginBegin))
	mux.HandleFunc("/api/login/finish", s.post(s.loginFinish))
	mux.HandleFunc("/api/ops", s.withSession(s.opsView))
	mux.HandleFunc("/api/support", s.withSession(s.supportView))
	mux.HandleFunc("/api/support/bundle", s.withSession(s.supportBundle))
	mux.HandleFunc("/api/backup", s.withSession(s.backupView))
	mux.HandleFunc("/api/backup/file", s.withSession(s.backupFile))
	mux.HandleFunc("/api/remote-support", s.withSession(s.remoteSupportView))
	mux.HandleFunc("/api/remote-support/package-link", s.withSession(s.remoteSupportPackageLink))
	mux.HandleFunc("/api/remote-support/install/revoke", s.withSession(s.remoteSupportInstallRevoke))
	mux.HandleFunc(rsPkgPrefix, s.remoteSupportDownload)
	mux.HandleFunc("/api/remote-support/start", s.withSession(s.remoteSupportStart))
	mux.HandleFunc("/api/remote-support/stop", s.withSession(s.remoteSupportStop))
	mux.HandleFunc("/api/remote-support/level", s.withSession(s.remoteSupportLevel))
	mux.HandleFunc("/api/remote-support/extend", s.withSession(s.remoteSupportExtend))
	mux.HandleFunc("/api/remote-support/decide", s.withSession(s.remoteSupportDecide))
	mux.HandleFunc("/api/remote-support/revoke", s.withSession(s.remoteSupportRevoke))
	mux.HandleFunc("/api/remote-support/events", s.withSession(s.remoteSupportEvents))
	return s.guard(mux)
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// guard: exact Host (DNS rebinding), security headers, POST only from the
// console's own origin with JSON (CSRF), bodies capped.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self), publickey-credentials-create=(self)")
		if s.secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !strings.EqualFold(r.Host, s.host) {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			if r.Header.Get("Origin") != s.cfg.Origin || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			limit := int64(maxBody)
			if r.URL.Path == guardPreviewPath { // a contract to check; read only after the session is known
				limit = maxContractBody
			}
			if r.URL.Path == "/api/apps/preview" || r.URL.Path == "/api/setup/preview" { // up to maxApps applications
				limit = maxAppsBody
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v) // cliente que caiu pede de novo
}

func fail(w http.ResponseWriter, code int, reason string) {
	writeJSON(w, code, map[string]string{"error": reason})
}

func (s *Server) post(f func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, http.StatusMethodNotAllowed, "method")
			return
		}
		f(w, r)
	}
}

func (s *Server) withSession(f func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookie)
		if err != nil {
			fail(w, http.StatusUnauthorized, "signin")
			return
		}
		now := s.cfg.Now()
		key := digest(c.Value)
		s.mu.Lock()
		se := s.sessions[key]
		if se != nil && (se.expired(now) || se.passkeys == "" || se.passkeys != s.ops.passkeySet(se.operator)) {
			delete(s.sessions, key)
			se = nil
		}
		var op string
		touch := false
		if se != nil {
			se.seen = now
			op = se.operator
			touch = now.Sub(se.saved) >= sessionTouch
		}
		s.mu.Unlock()
		if touch {
			s.saveSessions()
		}
		if se == nil {
			fail(w, http.StatusUnauthorized, "signin")
			return
		}
		f(w, r, op)
	}
}

func (s *Server) startSession(w http.ResponseWriter, operator string, passkey bool) {
	tok := b64.EncodeToString(random(32))
	now := s.cfg.Now()
	s.mu.Lock()
	for k, se := range s.sessions { // drop expired, then keep the table bounded
		if se.expired(now) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= maxSessions {
		var oldest string
		for k, se := range s.sessions {
			if oldest == "" || se.seen.Before(s.sessions[oldest].seen) {
				oldest = k
			}
		}
		delete(s.sessions, oldest)
	}
	se := &session{operator: operator, passkeys: s.ops.passkeySet(operator), created: now, seen: now}
	if passkey {
		se.passkeyAt = now
	}
	s.sessions[digest(tok)] = se
	s.mu.Unlock()
	s.saveSessions()
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(SessionMax / time.Second)})
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request, op string) {
	// software_keys drives the fixed banner (S-0045, BK-KM31): on every screen while a key lives in software.
	ks := s.softwareKeys()
	bh, _ := s.backupHealth() // aviso em todas as telas quando não há cópia recente (S-0072)
	out := map[string]interface{}{"operator": op, "role": s.ops.roleOf(op), "idle_minutes": int(SessionIdle / time.Minute),
		"software_keys": ks.Software, "software_keys_valid": ks.Valid, "setup_pending": s.setupPending(op), "backup": bh}
	if days, ok := caDays(s.cfg.InternalCA, s.cfg.Now()); ok && days <= caWarnDays {
		out["internal_ca_days"] = days
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	c, _ := r.Cookie(SessionCookie)
	s.mu.Lock()
	delete(s.sessions, digest(c.Value))
	s.mu.Unlock()
	s.saveSessions()
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	s.audit("logout", op, "ok", "")
	writeJSON(w, http.StatusOK, map[string]string{"result": "ok"})
}

func (s *Server) invite(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		s.audit("invite", op, "refused", "not_admin")
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if !decode(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if in.Role == "" {
		in.Role = RoleApprover
	}
	if in.Role != RoleAdmin && in.Role != RoleApprover {
		fail(w, http.StatusBadRequest, "role")
		return
	}
	tok, until := s.newInvite(op, in.Role)
	s.audit("invite", op, "ok", in.Role)
	writeJSON(w, http.StatusOK, map[string]string{"link": s.cfg.Origin + "/#enroll=" + tok, "role": in.Role, "expires": until.UTC().Format(time.RFC3339)})
}

func (s *Server) sensors(w http.ResponseWriter, r *http.Request, _ string) {
	snap := s.cfg.Store.Snapshot(s.cfg.Now().UTC(), s.cfg.Heartbeat)
	writeJSON(w, http.StatusOK, struct {
		collectorlog.Snapshot
		Source collectorlog.Status `json:"source"`
	}{snap, s.cfg.Source.Status()})
}

func (s *Server) screens(w http.ResponseWriter, r *http.Request, _ string) {
	writeJSON(w, http.StatusOK, Screens())
}

func decode(r *http.Request, v interface{}) bool {
	d := json.NewDecoder(r.Body)
	return d.Decode(v) == nil
}

func (s *Server) newCeremony(c *ceremony) string {
	id := b64.EncodeToString(random(16))
	now := s.cfg.Now()
	ttl := ceremonyTTL
	if c.ttl > 0 {
		ttl = c.ttl
	}
	c.expires = now.Add(ttl)
	s.mu.Lock()
	for k, v := range s.ceremonies {
		if now.After(v.expires) {
			delete(s.ceremonies, k)
		}
	}
	if len(s.ceremonies) >= maxCeremonies {
		s.mu.Unlock()
		return ""
	}
	s.ceremonies[id] = c
	s.mu.Unlock()
	return id
}

// takeCeremony removes and returns the ceremony: each is single use.
func (s *Server) takeCeremony(id, kind string) *ceremony {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.ceremonies[id]
	delete(s.ceremonies, id)
	if c == nil || c.kind != kind || s.cfg.Now().After(c.expires) {
		return nil
	}
	return c
}

// checkInvite validates a token without spending it; wrong tokens count
// against every live invite (an attacker does not know which is which).
func (s *Server) checkInvite(tok string) bool {
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if iv := s.invites[digest(tok)]; iv != nil && tok != "" {
		if now.After(iv.expires) || iv.failures >= maxTokenFailure {
			delete(s.invites, digest(tok))
			return false
		}
		return true
	}
	for k, iv := range s.invites {
		iv.failures++
		if iv.failures >= maxTokenFailure {
			delete(s.invites, k)
		}
	}
	return false
}

func (s *Server) spendInvite(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := digest(tok)
	iv := s.invites[k]
	delete(s.invites, k)
	if k == digest(s.bootstrap) {
		s.bootstrap = ""
	}
	return iv != nil && !s.cfg.Now().After(iv.expires) && iv.failures < maxTokenFailure
}

func (s *Server) enrollBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
		Name  string `json:"name"`
	}
	if !decode(r, &in) || !nameRe.MatchString(in.Name) {
		fail(w, http.StatusBadRequest, "name")
		return
	}
	if !s.checkInvite(in.Token) {
		s.audit("enroll", in.Name, "refused", "token")
		fail(w, http.StatusForbidden, "token")
		return
	}
	if s.ops.exists(in.Name) {
		fail(w, http.StatusConflict, "name_taken")
		return
	}
	c := &ceremony{kind: "enroll", challenge: random(32), name: in.Name, userID: random(16), invite: in.Token, role: s.inviteRole(in.Token)}
	id := s.newCeremony(c)
	if id == "" {
		fail(w, http.StatusServiceUnavailable, "busy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ceremony": id, "publicKey": map[string]interface{}{
		"challenge": b64.EncodeToString(c.challenge),
		"rp":        map[string]string{"id": s.rp.ID, "name": "Possessio Console"},
		"user":      map[string]string{"id": b64.EncodeToString(c.userID), "name": in.Name, "displayName": in.Name},
		"pubKeyCredParams": []map[string]interface{}{
			{"type": "public-key", "alg": webauthn.AlgES256}, {"type": "public-key", "alg": webauthn.AlgEdDSA}},
		"authenticatorSelection": map[string]string{"residentKey": "preferred", "userVerification": "required"},
		"attestation":            "none",
		"timeout":                int(ceremonyTTL / time.Millisecond),
		"excludeCredentials":     credList(s.ops.credentialIDs()),
	}})
}

func credList(ids [][]byte) []map[string]string {
	out := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, map[string]string{"type": "public-key", "id": b64.EncodeToString(id)})
	}
	return out
}

func unb64(fields ...string) ([][]byte, bool) {
	out := make([][]byte, len(fields))
	for i, f := range fields {
		b, err := b64.DecodeString(f)
		if err != nil || len(b) == 0 {
			return nil, false
		}
		out[i] = b
	}
	return out, true
}

func reasonOf(err error) string {
	var e *webauthn.Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return "invalid"
}

func (s *Server) enrollFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ceremony          string `json:"ceremony"`
		ID                string `json:"id"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
	}
	if !decode(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	c := s.takeCeremony(in.Ceremony, "enroll")
	b, ok := unb64(in.ID, in.ClientDataJSON, in.AttestationObject)
	if c == nil || !ok {
		s.audit("enroll", "", "refused", "ceremony")
		fail(w, http.StatusUnauthorized, "ceremony")
		return
	}
	cred, err := s.rp.VerifyRegistration(c.challenge, b[1], b[2], b[0])
	if err != nil {
		s.audit("enroll", c.name, "refused", reasonOf(err))
		fail(w, http.StatusUnauthorized, "passkey")
		return
	}
	if _, _, dup := s.ops.find(cred.ID); dup {
		fail(w, http.StatusConflict, "passkey_known")
		return
	}
	if !s.spendInvite(c.invite) {
		s.audit("enroll", c.name, "refused", "token")
		fail(w, http.StatusForbidden, "token")
		return
	}
	now := s.cfg.Now().UTC()
	op := Operator{Name: c.name, Role: c.role, UserID: c.userID, Created: now, Credentials: []StoredPasskey{{Credential: cred, Created: now}}}
	if err := s.ops.add(op); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errNameTaken) {
			code = http.StatusConflict
		}
		s.audit("enroll", c.name, "failed", "store")
		fail(w, code, "store")
		return
	}
	s.audit("enroll", c.name, "ok", "")
	s.startSession(w, c.name, true)
	writeJSON(w, http.StatusOK, map[string]string{"operator": c.name})
}

func (s *Server) loginAllowed() bool {
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.loginTimes[:0]
	for _, t := range s.loginTimes {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	s.loginTimes = keep
	if len(keep) >= loginPerMinute {
		return false
	}
	s.loginTimes = append(s.loginTimes, now)
	return true
}

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.loginAllowed() {
		fail(w, http.StatusTooManyRequests, "slow_down")
		return
	}
	ids := s.ops.credentialIDs()
	if len(ids) == 0 {
		fail(w, http.StatusConflict, "no_operator")
		return
	}
	c := &ceremony{kind: "login", challenge: random(32)}
	id := s.newCeremony(c)
	if id == "" {
		fail(w, http.StatusServiceUnavailable, "busy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ceremony": id, "publicKey": map[string]interface{}{
		"challenge": b64.EncodeToString(c.challenge), "rpId": s.rp.ID, "allowCredentials": credList(ids),
		"userVerification": "required", "timeout": int(ceremonyTTL / time.Millisecond)}})
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ceremony          string `json:"ceremony"`
		ID                string `json:"id"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
	}
	if !decode(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	c := s.takeCeremony(in.Ceremony, "login")
	b, ok := unb64(in.ID, in.ClientDataJSON, in.AuthenticatorData, in.Signature)
	if c == nil || !ok {
		s.audit("login", "", "refused", "ceremony")
		fail(w, http.StatusUnauthorized, "signin")
		return
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	name, cred, found := s.ops.find(b[0])
	if !found {
		s.audit("login", "", "refused", "unknown_credential")
		fail(w, http.StatusUnauthorized, "signin")
		return
	}
	n, err := s.rp.VerifyAssertion(c.challenge, cred, b[1], b[2], b[3])
	if err != nil {
		s.audit("login", name, "refused", reasonOf(err))
		fail(w, http.StatusUnauthorized, "signin")
		return
	}
	if err := s.ops.used(cred.ID, n, s.cfg.Now().UTC()); err != nil {
		s.audit("login", name, "failed", "store")
		fail(w, http.StatusInternalServerError, "store")
		return
	}
	s.audit("login", name, "ok", "")
	s.startSession(w, name, true)
	writeJSON(w, http.StatusOK, map[string]string{"operator": name})
}

// String keeps tokens out of fmt output.
func (s *Server) String() string { return fmt.Sprintf("console(%s)", s.cfg.Origin) }

func (s *Server) auditTrails(w http.ResponseWriter, r *http.Request, _ string) {
	srcs := []TrailSource{{Dir: filepath.Join(s.cfg.StateDir, "audit"), Keys: s.trailKeys}}
	for _, d := range s.cfg.AuditDirs {
		srcs = append(srcs, TrailSource{Dir: d})
	}
	if err := s.trail.Checkpoint(); err != nil { // the screen shows the newest lines covered by a signature
		s.audit("checkpoint", "", "failed", "trail")
	}
	trails, err := ReadTrails(srcs, 300)
	if err != nil {
		fail(w, http.StatusInternalServerError, "trail")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"trails": trails})
}

func (s *Server) operatorsView(w http.ResponseWriter, r *http.Request, op string) {
	type fenceKeys struct {
		Sensor string                    `json:"sensor"`
		Policy *collectorlog.FencePolicy `json:"policy"`
	}
	fence := []fenceKeys{}
	for _, h := range s.cfg.Store.Snapshot(s.cfg.Now().UTC(), s.cfg.Heartbeat).Hosts {
		if h.FencePolicy != nil {
			fence = append(fence, fenceKeys{h.Sensor, h.FencePolicy})
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"self": op, "accounts": s.ops.accounts(), "fence": fence})
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	var in struct {
		Name    string `json:"name"`
		Passkey string `json:"passkey"`
	}
	if !decode(r, &in) || !nameRe.MatchString(in.Name) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		s.audit("revoke", op, "refused", "not_admin")
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	gone, err := s.ops.revoke(in.Name, in.Passkey)
	switch {
	case errors.Is(err, errNotFound):
		fail(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, errLastPasskey):
		s.audit("revoke", op, "refused", "last_passkey")
		fail(w, http.StatusConflict, "last_passkey")
		return
	case err != nil:
		fail(w, http.StatusInternalServerError, "store")
		return
	}
	s.endSessions(func(se *session) bool { return se.operator == in.Name })
	s.audit("revoke", op, "ok", in.Name+"/"+in.Passkey)
	writeJSON(w, http.StatusOK, map[string]bool{"operator_removed": gone})
}

func (s *Server) inviteRole(tok string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if iv := s.invites[digest(tok)]; iv != nil && iv.role != "" {
		return iv.role
	}
	return RoleApprover
}

// posture reads the l7 runtime layer (BK-O10): "100" paranoia, "0" normal, anything else unknown.
func (s *Server) posture(w http.ResponseWriter, r *http.Request, _ string) {
	out := map[string]interface{}{"posture": "unknown", "configured": s.cfg.PostureRoot != ""}
	if s.cfg.PostureRoot != "" {
		root, err := os.OpenRoot(filepath.Clean(s.cfg.PostureRoot))
		if err == nil {
			b, rerr := root.ReadFile(filepath.Join("current", "envoy", "possessio", "l7", "paranoia"))
			_ = root.Close() // só leitura
			switch v := strings.TrimSpace(string(b)); {
			case rerr != nil:
			case v == "100":
				out["posture"] = "paranoia"
			case v == "0":
				out["posture"] = "normal"
			}
		}
	}
	out["read_at"] = s.cfg.Now().UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, out)
}
