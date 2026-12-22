// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// StatusFile is what the console reads, next to the copies.
const StatusFile = "status.json"

const lockFile = ".lock"

// Modes of what the console's account (group) reads: it can list and send the
// encrypted copies, never change them.
const (
	copyMode   = 0o640
	statusMode = 0o640
)

// Settings of the schedule and the rotation (/etc/possessio/backup.env).
type Settings struct {
	EveryHours int    `json:"every_hours"` // a copy at least this often, changed or not
	Recent     int    `json:"recent"`      // the newest copies, always kept
	Daily      int    `json:"daily"`       // one per day for this many days
	Monthly    int    `json:"monthly"`     // one per month for this many months
	CopyDir    string `json:"copy_dir,omitempty"`
	Database   bool   `json:"database"`    // enrolled devices and the rest of PostgreSQL
	Vault      bool   `json:"vault"`       // the local Vault, when there is one
	Audit      bool   `json:"audit"`       // the audit trail, in segments
	AuditDays  int    `json:"audit_days"`  // how long its segments stay
	Logs       bool   `json:"logs"`        // the WAF and the sensors' logs, in segments
	LogsDays   int    `json:"logs_days"`   //
	LogsMaxMB  int    `json:"logs_max_mb"` // the oldest log segments go when they pass this; never the trail's
}

// Defaults of the settings.
func Defaults() Settings {
	return Settings{EveryHours: 24, Recent: 24, Daily: 30, Monthly: 12, Database: true, Vault: true, Audit: true, AuditDays: 400,
		Logs: true, LogsDays: 30, LogsMaxMB: 2048}
}

// Validate refuses settings that would leave no copies or fill the disk.
func (s Settings) Validate() error {
	switch {
	case s.EveryHours < 1 || s.EveryHours > 168:
		return errors.New("backup: interval must be 1 to 168 hours")
	case s.Recent < 3 || s.Recent > 200:
		return errors.New("backup: recent copies must be 3 to 200")
	case s.Daily < 0 || s.Daily > 400:
		return errors.New("backup: daily copies must be 0 to 400")
	case s.Monthly < 0 || s.Monthly > 120:
		return errors.New("backup: monthly copies must be 0 to 120")
	case s.AuditDays < 400 || s.AuditDays > 3650: // a trilha guarda 400 dias (BK-OP, opção A); a cópia não guarda menos
		return errors.New("backup: the audit trail must be kept 400 to 3650 days")
	case s.LogsDays < 1 || s.LogsDays > 3650:
		return errors.New("backup: logs must be kept 1 to 3650 days")
	case s.LogsMaxMB < 64 || s.LogsMaxMB > 1<<20:
		return errors.New("backup: the space for logs must be 64 to 1048576 MB")
	case s.CopyDir != "" && (!filepath.IsAbs(s.CopyDir) || filepath.Clean(s.CopyDir) != s.CopyDir):
		return errors.New("backup: the second folder must be an absolute path")
	}
	return nil
}

// ParseSettings reads backup.env: KEY=value lines, known keys only, nothing
// executed. Missing keys keep the default.
func ParseSettings(text string) (Settings, error) {
	s := Defaults()
	seen := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || seen[k] {
			return Defaults(), fmt.Errorf("backup: backup.env: line %q", k)
		}
		seen[k] = true
		n, nerr := strconv.Atoi(v)
		if sw := s.toggle(k); sw != nil {
			if v != "on" && v != "off" {
				return Defaults(), fmt.Errorf("backup: backup.env: %s must be on or off", k)
			}
			*sw = v == "on"
			continue
		}
		switch k {
		case "POSSESSIO_BACKUP_EVERY_HOURS":
			s.EveryHours = n
		case "POSSESSIO_BACKUP_KEEP_RECENT":
			s.Recent = n
		case "POSSESSIO_BACKUP_KEEP_DAILY":
			s.Daily = n
		case "POSSESSIO_BACKUP_KEEP_MONTHLY":
			s.Monthly = n
		case "POSSESSIO_BACKUP_AUDIT_DAYS":
			s.AuditDays = n
		case "POSSESSIO_BACKUP_LOGS_DAYS":
			s.LogsDays = n
		case "POSSESSIO_BACKUP_LOGS_MAX_MB":
			s.LogsMaxMB = n
		case "POSSESSIO_BACKUP_COPY_DIR":
			s.CopyDir, nerr = v, nil
		default:
			return Defaults(), fmt.Errorf("backup: backup.env: unknown key %q", k)
		}
		if nerr != nil {
			return Defaults(), fmt.Errorf("backup: backup.env: %s is not a number", k)
		}
	}
	if err := s.Validate(); err != nil {
		return Defaults(), err
	}
	return s, nil
}

func (s *Settings) toggle(k string) *bool {
	switch k {
	case "POSSESSIO_BACKUP_DATABASE":
		return &s.Database
	case "POSSESSIO_BACKUP_VAULT":
		return &s.Vault
	case "POSSESSIO_BACKUP_AUDIT":
		return &s.Audit
	case "POSSESSIO_BACKUP_LOGS":
		return &s.Logs
	}
	return nil
}

// Item is one copy in the list.
type Item struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Bytes   int64     `json:"bytes"`
	SHA256  string    `json:"sha256"`
	Version string    `json:"version"`
	Reason  string    `json:"reason"`
	Files   int       `json:"files"`
	KeyID   string    `json:"key_id"`
	Parts   []string  `json:"parts,omitempty"`
}

// CopyStatus is the state of the second folder.
type CopyStatus struct {
	OK    time.Time `json:"ok"`              // last time every copy was there
	Error string    `json:"error,omitempty"` // missing, same_disk, write, disk
}

// PartStatus is the state of what is copied besides the configuration.
type PartStatus struct {
	Name   string    `json:"name"` // db, vault, audit, logs
	On     bool      `json:"on"`
	Absent bool      `json:"absent,omitempty"` // on, but this server has none (no local Vault)
	OK     time.Time `json:"ok"`               // last time it was copied or found unchanged
	Error  string    `json:"error,omitempty"`  // database, limit, read, write, disk
	// Segments of audit and logs on this server.
	Count  int       `json:"count,omitempty"`
	Bytes  int64     `json:"bytes,omitempty"`
	Oldest time.Time `json:"oldest"`
}

// Status is written after every run, good or bad.
type Status struct {
	V           int          `json:"v"`
	Checked     time.Time    `json:"checked"`            // last run that finished well, with or without a new copy
	Failed      time.Time    `json:"failed"`             // last run that failed; zero after a good one
	Error       string       `json:"error,omitempty"`    // fixed code: keys, limit, read, write, settings
	KeyID       string       `json:"key_id,omitempty"`   // recovery key in use
	KeyOnServer bool         `json:"key_on_server"`      // the recovery key file has not been taken off the server
	Fingerprint string       `json:"fingerprint"`        // of the configuration in the newest copy
	DBPrint     string       `json:"db_print,omitempty"` // of the database in the newest copy that has it
	Parts       []PartStatus `json:"parts,omitempty"`
	Settings    Settings     `json:"settings"`          //
	Copy        CopyStatus   `json:"copy"`              //
	Skipped     []Skip       `json:"skipped,omitempty"` // of the newest copy
	Items       []Item       `json:"items"`             // newest first
}

// Options of a store.
type Options struct {
	Layout      Layout
	KeyDir      string // the server's half of the keys
	Dir         string // the copies
	RecoveryOut string // where init leaves the recovery key until somebody takes it off the server
	Machine     string // hash of the machine id
	Version     string // of the suite
	Settings    Settings
	SettingsErr error // backup.env was refused: Settings are the defaults, copies go on, nothing is rotated
	Now         func() time.Time
	Dump        func() ([]Dump, error)           // databases; nil = this server has no way to dump them
	NeedDB      bool                             // a copy without the database is a failure (made before one is replaced)
	Trails      []Trail                          // what goes in segments
	Wait        time.Duration                    // how long Open waits for another run to end
	Free        func(dir string) (uint64, error) // bytes free on the disk of a folder; nil = ask the system
	// Group given to the copies and the status so the console's account can read them; negative = leave as is.
	Group int
}

// Store makes, lists and rotates copies.
type Store struct {
	o    Options
	root *os.Root
	lock *os.File
}

// ErrBusy means another run holds the folder.
var ErrBusy = errors.New("backup: another run is in progress")

// Open opens the folder of copies and takes its lock.
func Open(o Options) (*Store, error) {
	if err := o.Settings.Validate(); err != nil {
		return nil, err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.Dir = filepath.Clean(o.Dir)
	if err := os.MkdirAll(o.Dir, 0o750); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(o.Dir)
	if err != nil {
		return nil, err
	}
	if err := shareDir(root, o.Group); err != nil {
		_ = root.Close() // nada foi escrito
		return nil, err
	}
	l, err := root.OpenFile(lockFile, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		_ = root.Close() // nada foi escrito
		return nil, err
	}
	for end := time.Now().Add(o.Wait); flock(l) != nil; time.Sleep(100 * time.Millisecond) {
		if !time.Now().Before(end) {
			_, _ = l.Close(), root.Close() // nada foi escrito
			return nil, ErrBusy
		}
	}
	return &Store{o: o, root: root, lock: l}, nil
}

// shareDir keeps the folder readable by the console's group: whoever moved or
// deleted it would leave the console blind to copies that are being made.
func shareDir(root *os.Root, group int) error {
	fi, err := root.Stat(".")
	if err != nil || group < 0 {
		return err
	}
	if _, gid := owner(fi); gid != group {
		if err := root.Chown(".", -1, group); err != nil {
			return err
		}
	}
	if fi.Mode().Perm() == 0o750 {
		return nil
	}
	return root.Chmod(".", 0o750)
}

// Close releases the lock.
func (s *Store) Close() error {
	err := s.lock.Close()
	if rerr := s.root.Close(); err == nil {
		err = rerr
	}
	return err
}

// Init creates the keys if there are none and leaves the recovery key in
// RecoveryOut (0400). It reports whether it created them.
func (s *Store) Init(replace bool) (bool, error) {
	if _, err := LoadKeys(s.o.KeyDir); err == nil && !replace {
		return false, nil
	} else if err != nil && !errors.Is(err, ErrNoKeys) {
		return false, err
	}
	if _, err := os.Lstat(s.o.RecoveryOut); err == nil {
		return false, errors.New("backup: " + s.o.RecoveryOut + " already exists: take it off this server first")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	f, err := os.OpenFile(filepath.Clean(s.o.RecoveryOut), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return false, err
	}
	err = CreateKeys(s.o.KeyDir, replace, func(r *Recovery) error {
		_, err := io.WriteString(f, "# Possessio: recovery key "+r.ID()+" / chave de recuperacao\n"+
			"# Opens the configuration backups of this server. Keep it OUTSIDE the server and delete this file.\n"+
			"# Abre os backups de configuracao deste servidor. Guarde FORA do servidor e apague este arquivo.\n"+r.String()+"\n")
		if err == nil {
			err = f.Sync()
		}
		return err
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(s.o.RecoveryOut) // sem a chave completa, o arquivo só enganaria
		return false, err
	}
	return true, nil
}

// KeySaved deletes the recovery key left on the server once the operator
// proves to hold it by giving it back.
func (s *Store) KeySaved(text string) error {
	r, err := ParseRecovery(text)
	if err != nil {
		return err
	}
	k, err := LoadKeys(s.o.KeyDir)
	if err != nil {
		return err
	}
	if !k.Matches(r) {
		return ErrWrongKey
	}
	if err := os.Remove(s.o.RecoveryOut); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Result of a run.
type Result struct {
	Made *Item
	St   Status
}

// Run makes a copy. reason "" is the scheduled run: it makes one only when
// the configuration changed or the interval passed. The status file is
// written either way.
func (s *Store) Run(reason string) (Result, error) {
	now := s.o.Now().UTC()
	prev := s.readStatus()
	st := Status{V: 1, Checked: prev.Checked, Fingerprint: prev.Fingerprint, DBPrint: prev.DBPrint, Parts: s.parts(prev), Skipped: prev.Skipped, Copy: prev.Copy, Settings: s.o.Settings}
	made, code, err := s.make(reason, now, prev, &st)
	if err != nil {
		st.Failed, st.Error = now, code
	} else {
		st.Checked = now
	}
	if err == nil && s.o.SettingsErr != nil {
		err, st.Failed, st.Error = s.o.SettingsErr, now, "settings"
	}
	if err == nil {
		s.segments(now, &st)
		// Rotation only after a good copy: a server that cannot copy keeps every old one.
		if perr := s.prune(s.root, now); perr != nil {
			err, st.Failed, st.Error = perr, now, "write"
		}
	}
	items, lerr := s.items(prev.Items)
	if lerr != nil && err == nil {
		err, st.Failed, st.Error = lerr, now, "read"
	}
	st.Items = items
	if s.o.Settings.CopyDir == "" {
		st.Copy = CopyStatus{}
	} else if c := s.mirror(now, items); c == "" {
		st.Copy = CopyStatus{OK: now}
	} else {
		st.Copy.Error = c
	}
	if _, lerr := os.Lstat(s.o.RecoveryOut); lerr == nil {
		st.KeyOnServer = true
	}
	if k, kerr := LoadKeys(s.o.KeyDir); kerr == nil {
		st.KeyID = k.ID()
	}
	if werr := s.writeStatus(st); werr != nil && err == nil {
		err = werr
	}
	return Result{Made: made, St: st}, err
}

func (s *Store) make(reason string, now time.Time, prev Status, st *Status) (*Item, string, error) {
	k, err := LoadKeys(s.o.KeyDir)
	if err != nil {
		return nil, "keys", err
	}
	snap, err := collect(s.o.Layout, s.o.Machine, map[string]bool{PartVault: !s.o.Settings.Vault})
	if errors.Is(err, errLimit) {
		return nil, "limit", err
	}
	if err != nil {
		return nil, "read", err
	}
	fp := snap.fingerprint()
	dbfp, err := s.database(snap, now, st)
	if err != nil && s.o.NeedDB && !errors.Is(err, ErrNoDatabase) { // sem banco nenhum não há o que perder
		return nil, "database", err
	}
	if v := part1(st, PartVault); v.On {
		v.Absent = !slices.Contains(snap.has(), PartVault)
		v.OK = now
	}
	if reason == "" {
		newest, ok := s.newest()
		switch {
		case !ok || fp != prev.Fingerprint || k.ID() != prev.KeyID || dbfp != "" && dbfp != prev.DBPrint:
			reason = ReasonChange
		case now.Sub(newest) >= time.Duration(s.o.Settings.EveryHours)*time.Hour || newest.After(now.Add(time.Minute)): // no futuro: o relógio andou para trás
			reason = ReasonDaily
		default:
			return nil, "", nil
		}
	}
	pack := func() ([]byte, error) {
		payload, err := snap.pack()
		if err != nil {
			return nil, err
		}
		return seal(k, Header{Created: now.Truncate(time.Second), Version: s.o.Version, Reason: reason, Files: len(snap.data), Skipped: len(snap.Skipped),
			Parts: snap.has()}, payload)
	}
	b, err := pack()
	if errors.Is(err, ErrTooLarge) && dbfp != "" && !s.o.NeedDB { // o banco não cabe: a configuração vai sem ele, e a situação diz
		p := part1(st, PartDB)
		p.Error, p.OK, dbfp = "limit", part1(&prev, PartDB).OK, ""
		snap.drop(PartDB)
		b, err = pack()
	}
	if err != nil {
		return nil, "limit", err
	}
	name := FileName(now)
	for { // duas cópias no mesmo segundo não se sobrescrevem
		if _, err := s.root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			break
		}
		now = now.Add(time.Second)
		name = FileName(now)
	}
	if err := s.room(s.o.Dir, len(b)); err != nil {
		return nil, "disk", err
	}
	if err := writeAtomic(s.root, name, b, copyMode); err != nil {
		return nil, "write", err
	}
	if err := s.group(s.root, name); err != nil {
		return nil, "write", err
	}
	st.Fingerprint, st.Skipped = fp, snap.Skipped
	if dbfp != "" {
		st.DBPrint = dbfp
	}
	sum := sha256.Sum256(b)
	return &Item{Name: name, Created: now, Bytes: int64(len(b)), SHA256: hex.EncodeToString(sum[:]), Version: s.o.Version,
		Reason: reason, Files: len(snap.data), KeyID: k.ID(), Parts: snap.has()}, "", nil
}

func (s *Store) group(root *os.Root, name string) error {
	if s.o.Group < 0 {
		return nil
	}
	return root.Chown(name, -1, s.o.Group)
}

// names lists the copies, newest first.
func names(root *os.Root) ([]string, error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }() // só leitura
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if _, ok := ValidName(e.Name()); ok && e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out, nil
}

func (s *Store) newest() (time.Time, bool) {
	n, err := names(s.root)
	if err != nil || len(n) == 0 {
		return time.Time{}, false
	}
	return ValidName(n[0])
}

// Keep picks the copies that stay: the newest ones whatever their age, the
// last of each day and the last of each month inside the window. times must
// be newest first. A wrong clock can therefore never empty the folder.
func Keep(times []time.Time, now time.Time, s Settings) []bool {
	keep := make([]bool, len(times))
	days, months := map[string]bool{}, map[string]bool{}
	for i, t := range times {
		t = t.UTC()
		if i < s.Recent {
			keep[i] = true
		}
		if d := t.Format("2006-01-02"); !days[d] && now.Sub(t) < time.Duration(s.Daily)*24*time.Hour {
			days[d], keep[i] = true, true
		}
		if m := t.Format("2006-01"); !months[m] && t.After(now.UTC().AddDate(0, -s.Monthly, 0)) {
			months[m], keep[i] = true, true
		}
	}
	return keep
}

func (s *Store) prune(root *os.Root, now time.Time) error {
	n, err := names(root)
	if err != nil {
		return err
	}
	times := make([]time.Time, len(n))
	for i, x := range n {
		times[i], _ = ValidName(x)
	}
	var first error
	for i, k := range Keep(times, now, s.o.Settings) {
		if !k {
			if err := root.Remove(n[i]); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

// items describes every copy on disk; hashes of files already listed with the
// same size are taken from the previous status.
func (s *Store) items(prev []Item) ([]Item, error) {
	old := map[string]Item{}
	for _, i := range prev {
		old[i.Name] = i
	}
	n, err := names(s.root)
	if err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(n))
	for _, name := range n {
		it, err := s.describe(name, old[name])
		if err != nil {
			continue // arquivo estranho com nome de cópia: não aparece na lista e a restauração o recusa
		}
		out = append(out, it)
	}
	return out, nil
}

func (s *Store) describe(name string, old Item) (Item, error) {
	f, err := s.root.Open(name)
	if err != nil {
		return Item{}, err
	}
	defer func() { _ = f.Close() }() // só leitura
	fi, err := f.Stat()
	if err != nil {
		return Item{}, err
	}
	if old.Name == name && old.Bytes == fi.Size() {
		return old, nil
	}
	h, err := readHeader(f)
	if err != nil {
		return Item{}, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Item{}, err
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return Item{}, err
	}
	at, _ := ValidName(name)
	return Item{Name: name, Created: at, Bytes: fi.Size(), SHA256: hex.EncodeToString(sum.Sum(nil)), Version: h.Version, Reason: h.Reason,
		Files: h.Files, KeyID: h.KeyID, Parts: h.Parts}, nil
}

// mirror puts every copy in the second folder and rotates it the same way. A
// folder on the same disk is refused: an unmounted share looks exactly like
// that, and a copy there would die with the server.
func (s *Store) mirror(now time.Time, items []Item) string {
	fi, err := os.Stat(s.o.Settings.CopyDir)
	if err != nil || !fi.IsDir() {
		return "missing"
	}
	here, err := s.root.Stat(".")
	if err != nil || device(here) == device(fi) {
		return "same_disk"
	}
	return s.mirrorTo(now, items)
}

func (s *Store) mirrorTo(now time.Time, items []Item) string {
	dst, err := os.OpenRoot(s.o.Settings.CopyDir)
	if err != nil {
		return "missing"
	}
	defer func() { _ = dst.Close() }() // cada arquivo já foi sincronizado
	for _, it := range items {
		if fi, err := dst.Stat(it.Name); err == nil && fi.Size() == it.Bytes {
			continue
		}
		b, err := s.root.ReadFile(it.Name)
		if err != nil {
			return "write"
		}
		if s.room(s.o.Settings.CopyDir, len(b)) != nil {
			return "disk"
		}
		if err := writeAtomic(dst, it.Name, b, 0o600); err != nil {
			return "write"
		}
	}
	if c := s.mirrorSegments(dst); c != "" {
		return c
	}
	if s.o.SettingsErr == nil && (s.prune(dst, now) != nil || s.pruneSegments(dst, now) != nil) {
		return "write"
	}
	return ""
}

func (s *Store) readStatus() Status {
	st, err := ReadStatus(s.o.Dir)
	if err != nil {
		return Status{}
	}
	return st
}

func (s *Store) writeStatus(st Status) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(s.root, StatusFile, append(b, '\n'), statusMode); err != nil {
		return err
	}
	return s.group(s.root, StatusFile)
}

const maxStatus = 4 << 20

// ReadStatus reads the status next to the copies.
func ReadStatus(dir string) (Status, error) {
	var st Status
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return st, err
	}
	defer func() { _ = root.Close() }() // só leitura
	f, err := root.Open(StatusFile)
	if err != nil {
		return st, err
	}
	defer func() { _ = f.Close() }() // só leitura
	b, err := io.ReadAll(io.LimitReader(f, maxStatus+1))
	if err != nil {
		return st, err
	}
	if len(b) > maxStatus || json.Unmarshal(b, &st) != nil || st.V != 1 {
		return Status{}, errors.New("backup: status unreadable")
	}
	return st, nil
}

// Health sums the status up for a screen or an alarm.
const (
	HealthOK     = "ok"
	HealthNever  = "never"         // no copy yet
	HealthFailed = "failed"        // the last run failed
	HealthStale  = "stale"         // the timer stopped running
	HealthPart   = "part"          // the configuration is copied, but another part is not
	HealthCopy   = "copy"          // the second folder is not receiving
	HealthKey    = "key_on_server" // the recovery key is still on the server
)

// staleAfter: the timer runs every hour.
const staleAfter = 3 * time.Hour

// Health says what needs attention first.
func (st Status) Health(now time.Time) string {
	switch {
	case !st.Failed.IsZero():
		return HealthFailed
	case len(st.Items) == 0:
		return HealthNever
	case now.Sub(st.Checked) > staleAfter:
		return HealthStale
	case slices.ContainsFunc(st.Parts, func(p PartStatus) bool { return p.Error != "" }):
		return HealthPart
	case st.Copy.Error != "":
		return HealthCopy
	case st.KeyOnServer:
		return HealthKey
	}
	return HealthOK
}
