// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"archive/tar"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/rsupport"
)

// Download once, access per ticket (S-0069, BK-RSUP14..RSUP18). An admin
// with a recent passkey sign-in makes a single-use, short-lived link to the
// bridge's package; the package carries the release's signed files and the
// installation token of this instance. Each support case then gets an access
// code bound to its ticket, signed by the console for that installation.
// Revoking the installation leaves the bridge unable to open any session.

const (
	// MFAFresh is how recent the passkey sign-in must be to make a download
	// link or an access code (BK-RSUP18).
	MFAFresh        = 10 * time.Minute
	rsStateFile     = "remote-support-installs.json"
	rsMaxLinks      = 200
	rsPkgPrefix     = "/rs-pkg/"
	rsDefaultLinkTT = 15
)

// RSLinkMinutes are the lifetimes a download link may have.
var RSLinkMinutes = []int{5, 15, 60}

var rsPkgRe = regexp.MustCompile(`^possessio-remote-support-[A-Za-z0-9._-]+\.tar\.gz$`)

type rsLink struct {
	ID        string     `json:"id"`
	Hash      string     `json:"hash"` // sha256 of the link's secret
	IID       string     `json:"iid"`
	Created   time.Time  `json:"created"`
	By        string     `json:"by"`
	Expires   time.Time  `json:"expires"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	UsedIP    string     `json:"used_ip,omitempty"`
	UsedFwd   string     `json:"used_forwarded_for,omitempty"` // as the request said it; not trusted
	UsedAgent string     `json:"used_agent,omitempty"`
	Package   string     `json:"package,omitempty"`
	Cancelled bool       `json:"cancelled,omitempty"`
}

type rsInstall struct {
	IID       string     `json:"iid"`
	TokenHash string     `json:"token_hash,omitempty"` // set when the package is downloaded
	Created   time.Time  `json:"created"`
	By        string     `json:"by"`
	Link      string     `json:"link"`
	Machine   string     `json:"machine,omitempty"` // pinned at the first access code
	Codes     int        `json:"codes"`
	Revoked   *time.Time `json:"revoked,omitempty"`
	RevokedBy string     `json:"revoked_by,omitempty"`
}

type rsInstalls struct {
	dir    string
	pkgDir string
	key    ed25519.PrivateKey
	mu     sync.Mutex
	Links  []rsLink    `json:"links"`
	Insts  []rsInstall `json:"installs"`
}

func newRSInstalls(dir, pkgDir string) (*rsInstalls, error) {
	if dir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k, err := rsupport.LoadOrCreateKey(filepath.Join(dir, "grant-signing.key"))
	if err != nil {
		return nil, err
	}
	st := &rsInstalls{dir: dir, pkgDir: pkgDir, key: k}
	if b, err := readUnder(dir, rsStateFile); err == nil {
		if err := json.Unmarshal(b, st); err != nil {
			return nil, fmt.Errorf("remote support state: %w", err)
		}
	}
	return st, nil
}

// save runs with mu held; a failure refuses the action (fail closed).
func (st *rsInstalls) save() error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := filepath.Join(st.dir, rsStateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(st.dir, rsStateFile))
}

func (st *rsInstalls) inst(iid string) *rsInstall {
	for i := range st.Insts {
		if st.Insts[i].IID == iid {
			return &st.Insts[i]
		}
	}
	return nil
}

func secretHash(s string) string {
	h := sha256.Sum256([]byte("possessio-support/1/link\n" + s))
	return hex.EncodeToString(h[:])
}

// mfaFresh says whether this request's session signed in with a passkey
// (user verification required) within MFAFresh.
func (s *Server) mfaFresh(r *http.Request) bool {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	se := s.sessions[digest(c.Value)]
	return se != nil && !se.passkeyAt.IsZero() && s.cfg.Now().Sub(se.passkeyAt) <= MFAFresh
}

// rsMFA writes the refusal when the passkey sign-in is not recent.
func (s *Server) rsMFA(w http.ResponseWriter, r *http.Request, op, event string) bool {
	if s.mfaFresh(r) {
		return true
	}
	s.audit(event, op, "refused", "mfa_stale")
	fail(w, http.StatusForbidden, "mfa_stale")
	return false
}

// rsPackage finds the release files in the package folder.
func (st *rsInstalls) rsPackage() (pkg string, files []string, err error) {
	if st.pkgDir == "" {
		return "", nil, fs.ErrNotExist
	}
	ents, err := os.ReadDir(st.pkgDir)
	if err != nil {
		return "", nil, err
	}
	var pkgs []string
	for _, e := range ents {
		if e.Type().IsRegular() && rsPkgRe.MatchString(e.Name()) {
			pkgs = append(pkgs, e.Name())
		}
	}
	if len(pkgs) == 0 {
		return "", nil, fs.ErrNotExist
	}
	sort.Strings(pkgs)
	pkg = pkgs[len(pkgs)-1]
	files = []string{pkg, pkg + ".sigstore.json", "possessio-remote-support-install.sh", "possessio-remote-support-install.sh.sigstore.json"}
	for _, f := range files {
		if fi, err := os.Stat(filepath.Join(st.pkgDir, f)); err != nil || !fi.Mode().IsRegular() {
			return "", nil, fmt.Errorf("missing %s", f)
		}
	}
	return pkg, files, nil
}

// remoteSupportPackageLink makes the single-use download link (BK-RSUP14).
func (s *Server) remoteSupportPackageLink(w http.ResponseWriter, r *http.Request, op string) {
	const ev = "remote_support.package_link"
	if !s.rsInstAdmin(w, r, op, ev) || !s.rsMFA(w, r, op, ev) {
		return
	}
	var in struct {
		Minutes int `json:"minutes"`
	}
	if !decodeStrict(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if in.Minutes == 0 {
		in.Minutes = rsDefaultLinkTT
	}
	ok := false
	for _, m := range RSLinkMinutes {
		ok = ok || m == in.Minutes
	}
	if !ok {
		fail(w, http.StatusBadRequest, "minutes")
		return
	}
	st := s.rsi
	if _, _, err := st.rsPackage(); err != nil {
		s.audit(ev, op, "refused", "no_package")
		fail(w, http.StatusServiceUnavailable, "no_package")
		return
	}
	secret := b64.EncodeToString(random(16))
	now := s.cfg.Now().UTC()
	inst := rsupport.NewInstall(s.cfg.Origin, st.key.Public().(ed25519.PublicKey), now)
	l := rsLink{ID: "l-" + hex.EncodeToString(random(5)), Hash: secretHash(secret), IID: inst.IID, Created: now, By: op,
		Expires: now.Add(time.Duration(in.Minutes) * time.Minute)}
	st.mu.Lock()
	st.Links = append(st.Links, l)
	if len(st.Links) > rsMaxLinks {
		st.Links = st.Links[len(st.Links)-rsMaxLinks:]
	}
	st.Insts = append(st.Insts, rsInstall{IID: inst.IID, Created: now, By: op, Link: l.ID})
	err := st.save()
	st.mu.Unlock()
	if err != nil {
		s.audit(ev, op, "error", "state")
		fail(w, http.StatusInternalServerError, "state")
		return
	}
	url := s.cfg.Origin + rsPkgPrefix + secret
	s.audit(ev, op, "ok", fmt.Sprintf("link=%s iid=%s minutes=%d", l.ID, l.IID, in.Minutes))
	// O instalador que roda como root é a cópia do pacote assinado da pilha, já no host; do download só vem o token.
	// A identidade repetida aqui só é aceita se for a do host.env (o instalador confere). Sem ela no host (assinatura por
	// chave fixada), o comando não leva identidade nenhuma e o instalador usa a chave do servidor (BK-RSUP21).
	writeJSON(w, http.StatusOK, map[string]any{"id": l.ID, "iid": l.IID, "url": url, "expires": l.Expires,
		"command": "curl -fsSLo possessio-remote-support.tar '" + url + "' && tar -xf possessio-remote-support.tar && " +
			"sudo sh /opt/possessio/current/remote-support/possessio-remote-support-install.sh --token possessio-remote-support/install.json" +
			shellFlag("--identity", s.cfg.RemoteSupportIdentity) + shellFlag("--issuer", s.cfg.RemoteSupportIssuer)})
}

// shellFlag quotes a configured value for the command the operator copies; one that is empty or would leave the quotes
// is left out with its flag, and the installer uses what the host has.
func shellFlag(flag, v string) string {
	if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r == '\'' || r < 0x20 || r > 0x7e }) {
		return ""
	}
	return " " + flag + " '" + v + "'"
}

// remoteSupportDownload serves the package once (no console session: the
// server fetches it with curl). The link is spent and the download written
// in the trail before any byte leaves (BK-RSUP14, BK-RSUP17).
func (s *Server) remoteSupportDownload(w http.ResponseWriter, r *http.Request) {
	const ev = "remote_support.download"
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet || s.rsi == nil {
		http.NotFound(w, r)
		return
	}
	secret := strings.TrimPrefix(r.URL.Path, rsPkgPrefix)
	ip := r.RemoteAddr
	if len(secret) != 22 {
		s.audit(ev, "", "refused", "unknown_link ip="+ip)
		http.NotFound(w, r)
		return
	}
	st := s.rsi
	h := secretHash(secret)
	now := s.cfg.Now().UTC()
	st.mu.Lock()
	var l *rsLink
	for i := range st.Links {
		if st.Links[i].Hash == h {
			l = &st.Links[i]
		}
	}
	reason := ""
	switch {
	case l == nil:
		reason = "unknown_link"
	case l.UsedAt != nil:
		reason = "used"
	case l.Cancelled:
		reason = "revoked"
	case !now.Before(l.Expires):
		reason = "expired"
	}
	if reason != "" {
		id := ""
		if l != nil {
			id = " link=" + l.ID
		}
		st.mu.Unlock()
		s.audit(ev, "", "refused", reason+id+" ip="+ip)
		if l == nil {
			http.NotFound(w, r)
		} else {
			http.Error(w, "link "+reason, http.StatusGone)
		}
		return
	}
	pkg, files, err := st.rsPackage()
	if err != nil {
		st.mu.Unlock()
		s.audit(ev, "", "error", "no_package link="+l.ID)
		http.Error(w, "package unavailable", http.StatusServiceUnavailable)
		return
	}
	inst := rsupport.Install{V: 1, IID: l.IID, Console: s.cfg.Origin, Issuer: base64.StdEncoding.EncodeToString(st.key.Public().(ed25519.PublicKey)),
		Token: b64.EncodeToString(random(32)), Created: now}
	t := now
	l.UsedAt, l.UsedIP, l.UsedFwd, l.UsedAgent, l.Package = &t, ip, clip(r.Header.Get("X-Forwarded-For"), 200), clip(r.UserAgent(), 200), pkg
	if in := st.inst(l.IID); in != nil {
		in.TokenHash = rsupport.TokenHash(inst.Token)
	}
	by, id := l.By, l.ID
	if err := st.save(); err != nil { // not recorded, not served
		st.mu.Unlock()
		s.audit(ev, "", "error", "state link="+id)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	st.mu.Unlock()
	s.audit(ev, by, "ok", fmt.Sprintf("link=%s iid=%s ip=%s forwarded_for=%q agent=%q package=%s", id, inst.IID, ip, r.Header.Get("X-Forwarded-For"), clip(r.UserAgent(), 200), pkg))
	ij, _ := json.Marshal(inst)
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", `attachment; filename="possessio-remote-support.tar"`)
	tw := tar.NewWriter(w)
	dir := "possessio-remote-support/"
	_ = tw.WriteHeader(&tar.Header{Name: dir, Mode: 0o755, Typeflag: tar.TypeDir, ModTime: now})
	for _, f := range files {
		if err := tarFile(tw, filepath.Join(st.pkgDir, f), dir+f, now); err != nil {
			return
		}
	}
	_ = tw.WriteHeader(&tar.Header{Name: dir + "install.json", Mode: 0o600, Size: int64(len(ij)), ModTime: now})
	_, _ = tw.Write(ij)
	_ = tw.Close()
}

// readUnder reads name inside dir through an os.Root: a link cannot take the read out of the directory.
func readUnder(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(name)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func tarFile(tw *tar.Writer, path, name string, now time.Time) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	mode := int64(0o644)
	if strings.HasSuffix(name, ".sh") {
		mode = 0o755
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: fi.Size(), ModTime: now}); err != nil {
		return err
	}
	_, err = io.CopyN(tw, f, fi.Size())
	return err
}

// rsInstAdmin is rsAdmin for the installation routes (no bridge needed to make a link).
func (s *Server) rsInstAdmin(w http.ResponseWriter, r *http.Request, op, event string) bool {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return false
	}
	if s.rsi == nil {
		fail(w, http.StatusServiceUnavailable, "not_configured")
		return false
	}
	if s.ops.roleOf(op) != RoleAdmin {
		s.audit(event, op, "refused", "not_admin")
		fail(w, http.StatusForbidden, "not_admin")
		return false
	}
	return true
}

// remoteSupportInstallRevoke revokes an installation and its unused link
// (BK-RSUP16); if the bridge holds it, the bridge stops opening sessions.
func (s *Server) remoteSupportInstallRevoke(w http.ResponseWriter, r *http.Request, op string) {
	const ev = "remote_support.install_revoke"
	if !s.rsInstAdmin(w, r, op, ev) {
		return
	}
	var in struct {
		IID string `json:"iid"`
	}
	if !decodeStrict(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	st := s.rsi
	now := s.cfg.Now().UTC()
	st.mu.Lock()
	inst := st.inst(in.IID)
	if inst == nil || inst.Revoked != nil {
		st.mu.Unlock()
		fail(w, http.StatusNotFound, "install")
		return
	}
	inst.Revoked, inst.RevokedBy = &now, op
	for i := range st.Links {
		if st.Links[i].IID == in.IID && st.Links[i].UsedAt == nil {
			st.Links[i].Cancelled = true
		}
	}
	err := st.save()
	st.mu.Unlock()
	if err != nil {
		s.audit(ev, op, "error", "state")
		fail(w, http.StatusInternalServerError, "state")
		return
	}
	bridge := "absent"
	if s.rs != nil {
		var bst rsupport.Status
		if _, err := s.rs.call(http.MethodGet, "/v1/status", nil, nil, &bst); err != nil {
			bridge = "down"
		} else if bst.Install != nil && bst.Install.IID == in.IID {
			if code, err := s.rs.call(http.MethodPost, "/v1/install/revoke", nil, map[string]string{"operator": op}, nil); err != nil || code != http.StatusOK {
				bridge = "refused"
			} else {
				bridge = "revoked"
			}
		}
	}
	s.audit(ev, op, "ok", "iid="+in.IID+" bridge="+bridge)
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "bridge": bridge})
}

// rsGrant checks the installation the bridge reports and signs the access
// code for this case (BK-RSUP15, BK-RSUP16). It returns the refusal reason.
func (s *Server) rsGrant(req *rsupport.StartRequest, bst rsupport.Status) (string, string) {
	st := s.rsi
	if st == nil {
		return "", "" // no installation management: the bridge decides (tests)
	}
	bi := bst.Install
	if bi == nil {
		return "no_install", ""
	}
	if bi.Revoked {
		return "install_revoked", ""
	}
	now := s.cfg.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	inst := st.inst(bi.IID)
	switch {
	case inst == nil:
		return "install_unknown", ""
	case inst.Revoked != nil:
		return "install_revoked", ""
	case inst.TokenHash == "" || inst.TokenHash != bi.TokenHash:
		return "install_token", ""
	case inst.Machine != "" && inst.Machine != bi.Machine:
		return "install_moved", ""
	}
	if inst.Machine == "" {
		inst.Machine = bi.Machine
	}
	inst.Codes++
	if err := st.save(); err != nil {
		return "state", ""
	}
	g := rsupport.Grant{IID: bi.IID, Ticket: req.Ticket, SID: req.SID, Level: req.Level, Minutes: req.Minutes, CodeMinutes: req.CodeMinutes,
		Operator: req.Operator, Nonce: rsupport.NewNonce(), IssuedAt: now.UTC(), NotAfter: now.Add(rsupport.GrantTTL).UTC()}
	if pk, _, err := rsupport.ParseKey(req.PublicKey); err == nil {
		g.ClientFingerprint = rsupport.Fingerprint(pk)
	}
	req.Grant = rsupport.SignGrant(st.key, g)
	return "", bi.IID
}

// rsInstallsView is the part of the screen about links and installations.
func (s *Server) rsInstallsView(out map[string]any, r *http.Request) {
	out["mfa_fresh"] = s.mfaFresh(r)
	out["link_minutes"] = RSLinkMinutes
	out["code_minutes"] = rsupport.CodeMinutes
	out["default_code_minutes"] = rsupport.DefaultCodeMinutes
	st := s.rsi
	if st == nil {
		return
	}
	_, _, perr := st.rsPackage()
	out["package"] = perr == nil
	st.mu.Lock()
	defer st.mu.Unlock()
	links := make([]rsLink, 0, len(st.Links))
	for i := len(st.Links) - 1; i >= 0 && len(links) < 50; i-- {
		l := st.Links[i]
		l.Hash = ""
		links = append(links, l)
	}
	insts := make([]rsInstall, 0, len(st.Insts))
	for i := len(st.Insts) - 1; i >= 0 && len(insts) < 50; i-- {
		in := st.Insts[i]
		in.TokenHash = ""
		insts = append(insts, in)
	}
	out["links"], out["installs"] = links, insts
}
