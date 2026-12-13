// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Agent enrollment (S-0042, BK-CO21): the console side of the directory it
// shares with possessio-collector (format in spec/suite/agent-enrollment.md):
// it writes single-use codes (hashed) and the admin's decisions, and reads the
// pending and enrolled requests. It never registers a key itself: the
// collector does, after an approval whose fingerprint matches the request.

const (
	CodeTTL     = 30 * time.Minute
	maxAgentRec = 16 << 10
)

var agentIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// AgentRequest is a pending or enrolled sensor as the collector wrote it.
type AgentRequest struct {
	ID      string `json:"id"`
	Finger  string `json:"fingerprint"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	Fence   bool   `json:"fence"`
	At      int64  `json:"at"`
	Status  string `json:"status"`
	By      string `json:"by,omitempty"`
	HasCert bool   `json:"has_cert"`
}

func newAgentCode() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := strings.TrimRight(base32.StdEncoding.EncodeToString(b), "=") // 26 caracteres
	return s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:], nil
}

func hashAgentCode(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

func (s *Server) enrollRoot() (*os.Root, error) {
	if s.cfg.EnrollDir == "" {
		return nil, errors.New("not configured")
	}
	return os.OpenRoot(filepath.Clean(s.cfg.EnrollDir))
}

func writeRootJSON(root *os.Root, name string, v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := name + ".tmp"
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(tmp) // o anterior continua valendo
		return err
	}
	return root.Rename(tmp, name)
}

func listAgents(root *os.Root, sub string) []AgentRequest {
	names, err := fs.Glob(root.FS(), sub+"/*.json")
	if err != nil {
		return nil
	}
	out := []AgentRequest{}
	for i, n := range names {
		if i >= 1000 {
			break
		}
		f, err := root.Open(n)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(f, maxAgentRec+1))
		_ = f.Close() // só leitura
		var r struct {
			AgentRequest
			Cert string `json:"cert"`
		}
		if len(b) > maxAgentRec || json.Unmarshal(b, &r) != nil || !agentIDRe.MatchString(r.ID) || filepath.Base(n) != r.ID+".json" {
			continue
		}
		r.AgentRequest.HasCert = r.Cert != ""
		out = append(out, r.AgentRequest)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out
}

func (s *Server) agents(w http.ResponseWriter, r *http.Request, _ string) {
	out := map[string]interface{}{"configured": s.cfg.EnrollDir != "", "collector_url": s.cfg.CollectorURL, "collector_pin": s.cfg.CollectorPin, "install_url": s.cfg.InstallURL}
	if root, err := s.enrollRoot(); err == nil {
		out["pending"], out["enrolled"] = listAgents(root, "pending"), listAgents(root, "enrolled")
		_ = root.Close() // só leitura
	} else if s.cfg.EnrollDir != "" {
		out["error"] = "unreadable"
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) agentCode(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	var in struct {
		Fence bool `json:"fence"`
	}
	if !decode(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	root, err := s.enrollRoot()
	if err != nil {
		fail(w, http.StatusConflict, "not_configured")
		return
	}
	defer func() { _ = root.Close() }()
	code, err := newAgentCode()
	if err != nil {
		fail(w, http.StatusInternalServerError, "random")
		return
	}
	exp := s.cfg.Now().Add(CodeTTL)
	if err := writeRootJSON(root, "codes/"+hashAgentCode(code)+".json", map[string]interface{}{"expires": exp.Unix(), "fence": in.Fence, "by": op}); err != nil {
		fail(w, http.StatusInternalServerError, "store")
		return
	}
	s.audit("agent_code", op, "ok", "")
	writeJSON(w, http.StatusOK, map[string]interface{}{"code": code, "expires": exp.UTC().Format(time.RFC3339), "fence": in.Fence})
}

func (s *Server) agentDecide(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	var in struct {
		ID      string `json:"id"`
		Approve bool   `json:"approve"`
	}
	if !decode(r, &in) || !agentIDRe.MatchString(in.ID) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	root, err := s.enrollRoot()
	if err != nil {
		fail(w, http.StatusConflict, "not_configured")
		return
	}
	defer func() { _ = root.Close() }()
	var finger string
	for _, a := range listAgents(root, "pending") {
		if a.ID == in.ID {
			finger = a.Finger
		}
	}
	if finger == "" {
		fail(w, http.StatusNotFound, "not_pending")
		return
	}
	sub, event := "refused", "agent_refuse"
	if in.Approve {
		sub, event = "approved", "agent_approve"
	}
	if err := writeRootJSON(root, sub+"/"+in.ID+".json", map[string]interface{}{"by": op, "at": s.cfg.Now().Unix(), "fingerprint": finger}); err != nil {
		fail(w, http.StatusInternalServerError, "store")
		return
	}
	s.audit(event, op, "ok", in.ID+" "+finger)
	writeJSON(w, http.StatusOK, map[string]string{"result": "recorded"})
}

// Packages: the sensor and fence packages the console offers for download,
// with their SHA-256, from -packages-dir (read-only).
type pkgInfo struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

var pkgRe = regexp.MustCompile(`^possessio-[A-Za-z0-9._+-]{1,120}\.(deb|rpm|apk|tar\.gz|zip|msi)$`)

func (s *Server) packages(w http.ResponseWriter, r *http.Request, _ string) {
	out := map[string]interface{}{"configured": s.cfg.PackagesDir != ""}
	if s.cfg.PackagesDir != "" {
		list := []pkgInfo{}
		if root, err := os.OpenRoot(filepath.Clean(s.cfg.PackagesDir)); err == nil {
			ents, _ := fs.ReadDir(root.FS(), ".")
			for _, e := range ents {
				if !e.Type().IsRegular() || !pkgRe.MatchString(e.Name()) || len(list) >= 500 {
					continue
				}
				f, err := root.Open(e.Name())
				if err != nil {
					continue
				}
				h := sha256.New()
				n, err := io.Copy(h, io.LimitReader(f, 512<<20))
				_ = f.Close() // só leitura
				if err == nil {
					list = append(list, pkgInfo{Name: e.Name(), Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
				}
			}
			_ = root.Close() // só leitura
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
		out["packages"] = list
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) pkgFile(w http.ResponseWriter, r *http.Request, _ string) {
	name := strings.TrimPrefix(r.URL.Path, "/pkg/")
	if s.cfg.PackagesDir == "" || !pkgRe.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	root, err := os.OpenRoot(filepath.Clean(s.cfg.PackagesDir))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, st.ModTime(), f)
}
