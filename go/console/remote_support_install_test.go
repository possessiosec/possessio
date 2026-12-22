// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/rsupport"
)

func rsPkgDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	for name, body := range map[string]string{
		"possessio-remote-support-0.4.0.tar.gz":               "signed package",
		"possessio-remote-support-0.4.0.tar.gz.sigstore.json": "{}",
		"possessio-remote-support-install.sh":                 "#!/bin/sh\n",
		"possessio-remote-support-install.sh.sigstore.json":   "{}",
	} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// untar returns the files of the downloaded package.
func untar(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		out[h.Name] = data
		if h.Name == "possessio-remote-support/install.json" && h.Mode != 0o600 {
			t.Fatalf("install.json mode %o", h.Mode)
		}
	}
}

// Download once, access per ticket (BK-RSUP14..RSUP18, ST-1078, ST-1084,
// ST-1085, ST-1087, ST-1088, ST-1089): only an admin with a recent passkey
// sign-in makes the link; the link works once and only before it expires;
// the package carries the release's signed files and this installation's
// token; each ticket gets an access code signed for that installation; a new
// code needs no new download; revoking the installation stops the bridge;
// every step is in the trail and in the support package.
func TestRemoteSupportDownloadOnce(t *testing.T) {
	r := newRig(t, "")
	aa := softauthn.New("localhost", origin)
	admin := r.enroll(aa, "operadora")
	stateDir := t.TempDir()
	rsi, err := newRSInstalls(stateDir, rsPkgDir(t))
	if err != nil {
		t.Fatal(err)
	}
	r.srv.rsi = rsi

	inv := r.do("POST", "/api/enroll/invite", map[string]string{"role": "approver"}, admin, nil)
	invLink := field(t, inv.body, "link")
	ab := softauthn.New("localhost", origin)
	beg := r.do("POST", "/api/enroll/begin", map[string]string{"token": invLink[strings.Index(invLink, "=")+1:], "name": "ana"}, nil, nil)
	cred := ab.Create(field(t, beg.body, "publicKey", "challenge"))
	cred["ceremony"] = field(t, beg.body, "ceremony")
	approver := r.do("POST", "/api/enroll/finish", cred, nil, nil).cookie

	if res := r.do("POST", "/api/remote-support/package-link", map[string]any{}, approver, nil); res.code != http.StatusForbidden {
		t.Fatalf("approver made a link: %d", res.code)
	}
	if res := r.do("POST", "/api/remote-support/package-link", map[string]any{"minutes": 600}, admin, nil); res.code != 400 {
		t.Fatalf("10 h link: %d", res.code)
	}
	// MFA no longer recent: no link (BK-RSUP18, ST-1087).
	r.clk.add(MFAFresh + time.Minute)
	if res := r.do("POST", "/api/remote-support/package-link", map[string]any{}, admin, nil); res.code != http.StatusForbidden || field(t, res.body, "error") != "mfa_stale" {
		t.Fatalf("stale MFA: %d %s", res.code, res.body)
	}
	if v := r.do("GET", "/api/remote-support", nil, admin, nil); !strings.Contains(string(v.body), `"mfa_fresh":false`) {
		t.Fatalf("view: %s", v.body)
	}
	admin = r.login(aa).cookie

	res := r.do("POST", "/api/remote-support/package-link", map[string]any{}, admin, nil)
	if res.code != 200 {
		t.Fatalf("link: %d %s", res.code, res.body)
	}
	url, iid := field(t, res.body, "url"), field(t, res.body, "iid")
	if !strings.HasPrefix(url, origin+rsPkgPrefix) || !strings.Contains(field(t, res.body, "command"), "possessio-remote-support-install.sh") {
		t.Fatalf("link: %s", res.body)
	}
	// ST-1155: o que roda como root é a cópia do host, do pacote assinado da pilha; do download só o token.
	if c := field(t, res.body, "command"); !strings.Contains(c, "sudo sh /opt/possessio/current/remote-support/possessio-remote-support-install.sh --token possessio-remote-support/install.json") ||
		strings.Contains(c, "sudo sh possessio-remote-support/") {
		t.Fatalf("command runs the downloaded installer: %s", c)
	}
	// ST-1190: sem identidade no host (chave fixada), nada de texto de exemplo no comando.
	if c := field(t, res.body, "command"); strings.ContainsAny(c, "<>") || strings.Contains(c, "--identity") || strings.Contains(c, "--issuer") {
		t.Fatalf("command: %s", c)
	}
	if shellFlag("--identity", `^https://github\.com/example/x@refs/tags/v`) != ` --identity '^https://github\.com/example/x@refs/tags/v'` || shellFlag("--issuer", "a'; id #") != "" {
		t.Fatal("shellFlag") // the release's identity goes in the command; a value that would leave the quotes does not
	}
	path := strings.TrimPrefix(url, origin)
	dl := r.do("GET", path, nil, nil, map[string]string{"User-Agent": "curl/8"})
	if dl.code != 200 {
		t.Fatalf("download: %d %s", dl.code, dl.body)
	}
	files := untar(t, dl.body)
	for _, f := range []string{"possessio-remote-support-0.4.0.tar.gz", "possessio-remote-support-0.4.0.tar.gz.sigstore.json",
		"possessio-remote-support-install.sh", "possessio-remote-support-install.sh.sigstore.json", "install.json"} {
		if _, ok := files["possessio-remote-support/"+f]; !ok {
			t.Fatalf("package lacks %s: %v", f, files)
		}
	}
	var inst rsupport.Install
	if err := json.Unmarshal(files["possessio-remote-support/install.json"], &inst); err != nil || inst.IID != iid || len(inst.Token) < 40 || inst.Console != origin {
		t.Fatalf("install.json: %v %+v", err, inst)
	}
	if again := r.do("GET", path, nil, nil, nil); again.code != http.StatusGone { // single use (ST-1078)
		t.Fatalf("second download: %d", again.code)
	}
	if unk := r.do("GET", rsPkgPrefix+"AAAAAAAAAAAAAAAAAAAAAA", nil, nil, nil); unk.code != 404 {
		t.Fatalf("unknown link: %d", unk.code)
	}
	res = r.do("POST", "/api/remote-support/package-link", map[string]any{"minutes": 5}, admin, nil)
	short := strings.TrimPrefix(field(t, res.body, "url"), origin)
	r.clk.add(6 * time.Minute)
	if exp := r.do("GET", short, nil, nil, nil); exp.code != http.StatusGone { // expired (ST-1078)
		t.Fatalf("expired link: %d", exp.code)
	}

	// The bridge installed from that package, on a short socket path.
	sockDir, err := os.MkdirTemp("/tmp", "rsi")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	serve := func(name, machine string, in *rsupport.Install) (*rsupport.Bridge, string) {
		b, err := rsupport.New(rsupport.Config{StateDir: filepath.Join(sockDir, name), System: &rsupport.CurrentSystem{}, HeartbeatTimeout: time.Hour,
			Install: in, Machine: machine, Now: r.clk.now})
		if err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(sockDir, name+".sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		hs := &http.Server{Handler: b.ControlHandler(), ReadHeaderTimeout: time.Second}
		go func() { _ = hs.Serve(ln) }()
		t.Cleanup(func() { _ = b.Stop("cleanup"); _ = hs.Close() })
		return b, sock
	}
	_, sock := serve("a", "m1", &inst)
	r.srv.rs = newRemoteSupport(sock)
	admin = r.login(aa).cookie

	_, priv, _ := ed25519.GenerateKey(nil)
	signer, _ := ssh.NewSignerFromKey(priv)
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " possessio-acme-88bb01"
	start := map[string]any{"public_key": key, "reason": "checkout refused", "minutes": 60, "level": "read", "ai_ack": true, "ticket": "CH-4521", "code_minutes": 15}
	noTicket := map[string]any{"public_key": key, "reason": "x", "minutes": 60, "level": "read", "ai_ack": true}
	if res := r.do("POST", "/api/remote-support/start", noTicket, admin, nil); res.code != 400 || field(t, res.body, "error") != "ticket" {
		t.Fatalf("without ticket: %d %s", res.code, res.body)
	}
	for i := 0; i < 2; i++ { // the second code needs no new download (BK-RSUP15)
		res := r.do("POST", "/api/remote-support/start", start, admin, nil)
		if res.code != 200 {
			t.Fatalf("start %d: %d %s", i, res.code, res.body)
		}
		var info rsupport.SessionInfo
		_ = json.Unmarshal(res.body, &info)
		if info.Ticket != "CH-4521" || info.ConnectBy.IsZero() {
			t.Fatalf("info: %+v", info)
		}
		if c := r.do("POST", "/api/remote-support/stop", map[string]any{}, admin, nil).code; c != 200 {
			t.Fatalf("stop: %d", c)
		}
	}
	// The same installation on another machine: refused (ST-1084).
	_, sock2 := serve("b", "m2", &inst)
	r.srv.rs = newRemoteSupport(sock2)
	if res := r.do("POST", "/api/remote-support/start", start, admin, nil); res.code != http.StatusForbidden || field(t, res.body, "error") != "install_moved" {
		t.Fatalf("moved installation: %d %s", res.code, res.body)
	}
	// A forged install.json (right id, other token): refused.
	forged := inst
	forged.Token = strings.Repeat("A", 43)
	_, sock3 := serve("c", "m1", &forged)
	r.srv.rs = newRemoteSupport(sock3)
	if res := r.do("POST", "/api/remote-support/start", start, admin, nil); res.code != http.StatusForbidden || field(t, res.body, "error") != "install_token" {
		t.Fatalf("forged token: %d %s", res.code, res.body)
	}
	// Revoke from the console: the bridge stops opening sessions (BK-RSUP16, ST-1088).
	r.srv.rs = newRemoteSupport(sock)
	if c := r.do("POST", "/api/remote-support/install/revoke", map[string]string{"iid": iid}, approver, nil).code; c != http.StatusForbidden {
		t.Fatalf("approver revoked: %d", c)
	}
	rv := r.do("POST", "/api/remote-support/install/revoke", map[string]string{"iid": iid}, admin, nil)
	if rv.code != 200 || field(t, rv.body, "bridge") != "revoked" {
		t.Fatalf("revoke: %d %s", rv.code, rv.body)
	}
	if res := r.do("POST", "/api/remote-support/start", start, admin, nil); res.code != http.StatusForbidden || field(t, res.body, "error") != "install_revoked" {
		t.Fatalf("after revoke: %d %s", res.code, res.body)
	}
	trail := r.log.String()
	for _, want := range []string{`"event":"remote_support.package_link","operator":"operadora","reason":"mfa_stale","result":"refused"`,
		`"event":"remote_support.package_link","operator":"operadora","reason":"link=`, `"event":"remote_support.download","operator":"operadora","reason":"link=`,
		"ip=", `agent=\"curl/8\"`, `"reason":"used link=`, `"reason":"expired link=`, `"reason":"unknown_link ip=`,
		"ticket=CH-4521 iid=" + iid, `"reason":"install_moved ticket=CH-4521"`, `"reason":"install_token ticket=CH-4521"`,
		`"event":"remote_support.install_revoke","operator":"operadora","reason":"iid=` + iid + ` bridge=revoked"`, `"reason":"install_revoked ticket=CH-4521"`} {
		if !strings.Contains(trail, want) {
			t.Errorf("trail lacks %s", want)
		}
	}
	// Who made the link, who downloaded it and from where, codes and revocations go into the support package (BK-RSUP17).
	var saved rsInstalls
	data, _ := readUnder(stateDir, rsStateFile)
	_ = json.Unmarshal(data, &saved)
	var used *rsLink
	for i := range saved.Links {
		if saved.Links[i].IID == iid {
			used = &saved.Links[i]
		}
	}
	si := saved.inst(iid)
	if used == nil || used.UsedAt == nil || used.UsedIP == "" || used.UsedAgent != "curl/8" || used.By != "operadora" ||
		si == nil || si.Codes != 2 || si.Machine != "m1" || si.RevokedBy != "operadora" || si.TokenHash != rsupport.TokenHash(inst.Token) {
		t.Fatalf("state: %+v %+v", used, si)
	}
	if strings.Contains(string(data), inst.Token) {
		t.Fatal("the installation token is kept by the console")
	}
	r.srv.cfg.RemoteSupportState = stateDir
	found := false
	for _, s := range r.srv.supportSources() {
		found = found || s.Name == "auditoria/suporte-remoto-instalacoes.json"
	}
	if !found {
		t.Fatal("installations not in the support package")
	}

	// An installation is revoked once; a second revocation finds nothing to revoke.
	admin = r.login(aa).cookie
	if c := r.do("POST", "/api/remote-support/install/revoke", map[string]string{"iid": iid}, admin, nil).code; c != http.StatusNotFound {
		t.Fatalf("second revocation: %d", c)
	}
	// Revoking an installation cancels its link that was not downloaded yet (ST-1078, ST-1088).
	res = r.do("POST", "/api/remote-support/package-link", map[string]any{}, admin, nil)
	pending, iid2 := strings.TrimPrefix(field(t, res.body, "url"), origin), field(t, res.body, "iid")
	if c := r.do("POST", "/api/remote-support/install/revoke", map[string]string{"iid": iid2}, admin, nil).code; c != 200 {
		t.Fatalf("revoke before download: %d", c)
	}
	if dl := r.do("GET", pending, nil, nil, nil); dl.code != http.StatusGone {
		t.Fatalf("download of a revoked installation: %d", dl.code)
	}
	if !strings.Contains(r.log.String(), `"reason":"revoked link=`) {
		t.Errorf("trail lacks the cancelled link")
	}
	// A bridge that revoked its installation on its own refuses, even when the console still lists it.
	res = r.do("POST", "/api/remote-support/package-link", map[string]any{}, admin, nil)
	files3 := untar(t, r.do("GET", strings.TrimPrefix(field(t, res.body, "url"), origin), nil, nil, nil).body)
	var inst3 rsupport.Install
	if err := json.Unmarshal(files3["possessio-remote-support/install.json"], &inst3); err != nil {
		t.Fatal(err)
	}
	_, sock3b := serve("d", "m3", &inst3)
	r.srv.rs = newRemoteSupport(sock3b)
	if code, err := r.srv.rs.call(http.MethodPost, "/v1/install/revoke", nil, map[string]string{"operator": "local"}, nil); err != nil || code != 200 {
		t.Fatalf("local revocation on the bridge: %d %v", code, err)
	}
	if res := r.do("POST", "/api/remote-support/start", start, admin, nil); res.code != http.StatusForbidden || field(t, res.body, "error") != "install_revoked" {
		t.Fatalf("bridge revoked on its own: %d %s", res.code, res.body)
	}
}
