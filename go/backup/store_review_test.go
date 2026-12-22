// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Each setting at its edges: the first and the last accepted value pass, one step outside is refused.
func TestSettingsRange(t *testing.T) {
	for _, c := range []struct {
		name   string
		field  func(*Settings) *int
		lo, hi int
	}{
		{"every", func(s *Settings) *int { return &s.EveryHours }, 1, 168},
		{"recent", func(s *Settings) *int { return &s.Recent }, 3, 200},
		{"daily", func(s *Settings) *int { return &s.Daily }, 0, 400},
		{"monthly", func(s *Settings) *int { return &s.Monthly }, 0, 120},
	} {
		for v, ok := range map[int]bool{c.lo: true, c.hi: true, c.lo - 1: false, c.hi + 1: false} {
			s := Defaults()
			*c.field(&s) = v
			if err := s.Validate(); (err == nil) != ok {
				t.Errorf("%s = %d: %v", c.name, v, err)
			}
		}
	}
}

// BK-BKP05: a copy dated in the future (the clock went back) does not stop the scheduled run from making one.
func TestClockBehindStillCopies(t *testing.T) {
	e := newEnv(t)
	e.init()
	e.run(ReasonManual)
	e.now = e.now.Add(-2 * time.Hour)
	if r := e.run(""); r.Made == nil || r.Made.Reason != ReasonDaily {
		t.Errorf("clock behind: %+v", r.Made)
	}
}

// BK-BKP06: a daily copy exactly Daily days old is out of the window.
func TestKeepDailyWindowIsOpen(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	ts := []time.Time{now, now.Add(-time.Hour), now.Add(-2 * time.Hour), now.Add(-24 * time.Hour)}
	k := Keep(ts, now, Settings{EveryHours: 24, Recent: 3, Daily: 1, Monthly: 0})
	if !k[0] || !k[1] || !k[2] || k[3] {
		t.Errorf("kept %v", k)
	}
}

// BK-BKP06, BK-BKP07: a folder with a copy's name is not a copy; a copy whose size changed is read again; the copies,
// the status, the key folder and the server's key file have their modes; a negative group leaves the group alone.
func TestStoreFilesAndModes(t *testing.T) {
	e := newEnv(t)
	e.o.Group = -2
	e.init()
	if fi, err := os.Stat(e.o.KeyDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("key folder: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(e.o.KeyDir, serverKeyFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("server key file: %v %v", fi, err)
	}
	made := e.run(ReasonManual).Made
	for _, name := range []string{made.Name, StatusFile} {
		if fi, err := os.Stat(filepath.Join(e.o.Dir, name)); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
	fake := FileName(e.now.Add(time.Hour))
	if err := os.Mkdir(filepath.Join(e.o.Dir, fake), 0o750); err != nil {
		t.Fatal(err)
	}
	e.with(func(s *Store) {
		n, err := names(s.root)
		if err != nil || len(n) != 1 || n[0] != made.Name {
			t.Errorf("names: %v %v", n, err)
		}
		f, err := os.OpenFile(filepath.Join(e.o.Dir, made.Name), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("more")
		_ = f.Close()
		items, err := s.items([]Item{*made})
		if err != nil || len(items) != 1 || items[0].SHA256 == made.SHA256 || items[0].Bytes != made.Bytes+4 {
			t.Errorf("size changed, item kept: %+v %v", items, err)
		}
	})
}

// BK-BKP09: a second folder that is a file is "missing"; a copy there with another size is written again; with
// settings that did not parse the second folder is not rotated.
func TestSecondFolderDetails(t *testing.T) {
	e := newEnv(t)
	e.init()
	e.write("nasfile", "x", 0o600)
	e.o.Settings.CopyDir = e.dir + "/nasfile"
	if st := e.run(ReasonManual).St; st.Copy.Error != "missing" {
		t.Errorf("file as folder: %+v", st.Copy)
	}
	e.o.Settings.CopyDir = e.dir + "/nas"
	old := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	for h := range 40 {
		e.write("nas/"+FileName(old.Add(time.Duration(h)*time.Hour)), "old", 0o600)
	}
	e.o.SettingsErr = errors.New("x")
	e.with(func(s *Store) {
		items := s.readStatus().Items
		e.write("nas/"+items[0].Name, "cut", 0o600)
		if c := s.mirrorTo(e.now, items); c != "" {
			t.Fatal(c)
		}
		if e.read("nas/"+items[0].Name) != string(e.file(items[0].Name)) {
			t.Error("copy with another size not written again")
		}
	})
	l, _ := os.ReadDir(e.dir + "/nas")
	if len(l) != 41 {
		t.Errorf("second folder rotated with settings that did not parse: %d files", len(l))
	}
}

// The header of a copy has a size limit even for a version string nobody should write.
func TestHeaderLimit(t *testing.T) {
	e := newEnv(t)
	e.init()
	k, err := LoadKeys(e.o.KeyDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seal(k, Header{Version: strings.Repeat("x", maxHeader)}, []byte("p")); err == nil {
		t.Error("oversized header sealed")
	}
}

// BK-BKP08: a recovery key matches only with both halves: the key that opens the copies and the fingerprint of the
// server's signing key.
func TestRecoveryMatchesBothHalves(t *testing.T) {
	e := newEnv(t)
	rec := e.init()
	k, err := LoadKeys(e.o.KeyDir)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Matches(rec) {
		t.Fatal("own recovery key does not match")
	}
	other := *rec
	other.signer[0] ^= 1
	if k.Matches(&other) {
		t.Error("recovery key with another signer fingerprint matches")
	}
	priv, err := kem().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if k.Matches(&Recovery{priv: priv, signer: rec.signer}) {
		t.Error("recovery key with another decryption key matches")
	}
}
