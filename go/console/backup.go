// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"possessiosec.com/possessio/go/backup"
)

// backupHealth is what the banner and the screen show first; "" when the
// console was not given the folder of copies. An unreadable status is a
// failure, never silence (BK-BKP20).
func (s *Server) backupHealth() (string, backup.Status) {
	if s.cfg.BackupDir == "" {
		return "", backup.Status{}
	}
	st, err := backup.ReadStatus(s.cfg.BackupDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return backup.HealthNever, st
	case err != nil:
		return backup.HealthFailed, backup.Status{Error: "status"}
	}
	return st.Health(s.cfg.Now()), st
}

// backupView serves the backup screen: situation, schedule and the list of
// encrypted copies. The console has no key that opens them and changes
// nothing on the server.
func (s *Server) backupView(w http.ResponseWriter, _ *http.Request, op string) {
	h, st := s.backupHealth()
	if st.Items == nil {
		st.Items = []backup.Item{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": s.cfg.BackupDir != "", "admin": s.ops.roleOf(op) == RoleAdmin, "health": h, "status": st})
}

// backupFile sends one encrypted copy to an administrator, so that it can be
// kept off the server. Only a name the backup itself gives is accepted, and
// the trail line comes before the bytes (BK-BKP21, ST-1139).
func (s *Server) backupFile(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		s.audit("backup.download", op, "refused", "role")
		fail(w, http.StatusForbidden, "role")
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if !decodeStrict(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if _, ok := backup.ValidName(in.Name); !ok || s.cfg.BackupDir == "" {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	root, err := os.OpenRoot(filepath.Clean(s.cfg.BackupDir))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	defer func() { _ = root.Close() }() // só leitura
	if fi, err := root.Lstat(in.Name); err != nil || !fi.Mode().IsRegular() {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	f, err := root.Open(in.Name)
	if err != nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	defer func() { _ = f.Close() }() // só leitura
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		s.audit("backup.download", op, "error", "read")
		fail(w, http.StatusInternalServerError, "read")
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))
	s.audit("backup.download", op, "ok", fmt.Sprintf("name=%s bytes=%d sha256=%s", in.Name, n, sum))
	hd := w.Header()
	hd.Set("Content-Type", "application/octet-stream")
	hd.Set("Content-Disposition", `attachment; filename="`+in.Name+`"`)
	hd.Set("Content-Length", strconv.FormatInt(n, 10))
	hd.Set("X-Possessio-Backup-SHA256", sum)
	w.WriteHeader(http.StatusOK)
	_, _ = io.CopyN(w, f, n) // cliente que caiu pede de novo; a linha da trilha já existe
}
