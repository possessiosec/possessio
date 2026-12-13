// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package heal

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/indicators"
	"possessio/sensor/internal/webcode"
)

// Node is one path found on disk, never through a symbolic link.
type Node struct {
	Path   string
	Type   string
	Size   int64
	Mode   uint32
	UID    int
	GID    int
	SHA256 string // regular files within the hashing budget; empty otherwise
	Target string // symbolic links
}

// Record is what quarantine keeps next to each moved path (BK-N235).
type Record struct {
	Root     string    `json:"root"`
	Path     string    `json:"path"`
	Type     string    `json:"type"`
	SHA256   string    `json:"sha256,omitempty"`
	Size     int64     `json:"size"`
	Mode     uint32    `json:"mode"`
	UID      int       `json:"uid"`
	GID      int       `json:"gid"`
	Target   string    `json:"target,omitempty"`
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
	ListHash string    `json:"list_sha256"`
}

// FS is the privileged file system access, confined to the declared roots
// and the quarantine. The Linux implementation walks only through directory
// descriptors opened without following links; tests use a double.
type FS interface {
	// Scan lists everything under root (not root itself), hashing regular
	// files whose size is at most maxHash, at most maxNodes entries.
	Scan(root string, maxNodes int, maxHash int64) ([]Node, error)
	// Quarantine renames root/rel into the quarantine and writes its record.
	Quarantine(root, rel string, rec Record) (string, error)
	// WriteFile replaces root/rel atomically with content whose hash must
	// be sha, with mode and owner; the parent must exist.
	WriteFile(root, rel string, content io.Reader, sha string, mode uint32, uid, gid int) error
	Mkdir(root, rel string, mode uint32, uid, gid int) error
	Symlink(root, rel, target string, uid, gid int) error
	SetMeta(root, rel string, mode uint32, uid, gid int) error
	// Read returns at most max bytes of a regular file, without following links.
	Read(root, rel string, max int64) ([]byte, error)
	// QuarantinedFiles maps the SHA-256 of each regular file moved to the
	// quarantine to its name there, from the records.
	QuarantinedFiles() (map[string]string, error)
	// ReadQuarantined returns at most max bytes of one quarantined regular file.
	ReadQuarantined(name string, max int64) ([]byte, error)
}

// Store keeps the good copy by SHA-256 (BK-N220).
type Store interface {
	Has(sha string) bool
	Put(sha string, content []byte) error
	Open(sha string) (io.ReadCloser, error)
}

// Root is a declared web root.
type Root struct {
	Path string
	// Mutable folders are written by the application at runtime (uploads,
	// sessions, cache, logs): never frozen, never restored (BK-N223).
	Mutable []string
	// MutableExecutable: the server is known to execute code in the mutable
	// folders (BK-N234); executables that appear there are quarantined.
	MutableExecutable bool
}

func (r Root) mutable(rel string) bool {
	for _, m := range r.Mutable {
		if rel == m || strings.HasPrefix(rel, m+"/") {
			return true
		}
	}
	return false
}

// Budget bounds one cycle (ST-338).
type Budget struct {
	MaxNodes   int   // entries scanned per root
	MaxHash    int64 // bytes of a single file hashed
	MaxActions int   // quarantines and restores per cycle
}

// DefaultBudget of one cycle.
var DefaultBudget = Budget{MaxNodes: 200000, MaxHash: MaxCopyBytes, MaxActions: 1000}

// Change kinds of a difference (BK-N231).
const (
	ChangeAdded    = "added"
	ChangeModified = "modified"
	ChangeRemoved  = "removed"
	ChangeMeta     = "metadata"
)

// Diff is one difference between the disk and the good list.
type Diff struct {
	Root       string   `json:"root"`
	Path       string   `json:"path"`
	Change     string   `json:"change"`
	Type       string   `json:"type"`
	SHA256     string   `json:"sha256,omitempty"`
	Executable bool     `json:"executable,omitempty"`
	Indicators []string `json:"indicators,omitempty"`
	// Action is what apply would do: quarantine, restore, quarantine_only
	// (no good copy: secret, too large or missing), metadata, none.
	Action string `json:"action"`
}

// Actions on a difference.
const (
	ActQuarantine     = "quarantine"
	ActRestore        = "restore"
	ActQuarantineOnly = "quarantine_only"
	ActMetadata       = "metadata"
	ActNone           = "none"
)

// Event is one thing heal did (BK-N233), shipped upstream.
type Event struct {
	Root       string `json:"root"`
	Path       string `json:"path"`
	Action     string `json:"action"`
	Result     string `json:"result"`
	Reason     string `json:"reason,omitempty"`
	Quarantine string `json:"quarantine,omitempty"`
}

// Event results and reasons.
const (
	ResultDone   = "done"
	ResultFailed = "failed"

	ReasonNotListed         = "not_in_list"
	ReasonChanged           = "changed"
	ReasonNoGoodCopy        = "no_good_copy"
	ReasonMutableExecutable = "mutable_executable"
	ReasonVerifyFailed      = "verify_failed"
	ReasonBudget            = "budget"
	ReasonTypeChanged       = "type_changed"
)

// Engine compares the declared roots with the good list and heals.
type Engine struct {
	FS     FS
	Store  Store
	Roots  []Root
	Budget Budget
}

func (e *Engine) budget() Budget {
	b := e.Budget
	if b.MaxNodes == 0 {
		b.MaxNodes = DefaultBudget.MaxNodes
	}
	if b.MaxHash == 0 {
		b.MaxHash = DefaultBudget.MaxHash
	}
	if b.MaxActions == 0 {
		b.MaxActions = DefaultBudget.MaxActions
	}
	return b
}

func (e *Engine) listFor(l List, root string) []Entry {
	for _, r := range l.Roots {
		if r.Root == root {
			return r.Entries
		}
	}
	return nil
}

// Diff compares every declared root with the list. extra are entries the
// operator accepted for this freeze (BK-N231). Under a quarantined
// directory nothing more is listed: it moves whole.
func (e *Engine) Diff(l List, extra map[string][]Entry) ([]Diff, error) {
	b := e.budget()
	var out []Diff
	for _, r := range e.Roots {
		nodes, err := e.FS.Scan(r.Path, b.MaxNodes, b.MaxHash)
		if err != nil {
			return nil, err
		}
		list := append(append([]Entry(nil), e.listFor(l, r.Path)...), extra[r.Path]...)
		sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
		onDisk := map[string]Node{}
		var gone []string // quarantined directories: their contents move with them
		under := func(p string) bool {
			for _, g := range gone {
				if strings.HasPrefix(p, g+"/") {
					return true
				}
			}
			return false
		}
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].Path < nodes[j].Path })
		for _, n := range nodes {
			onDisk[n.Path] = n
			if under(n.Path) {
				continue
			}
			if r.mutable(n.Path) {
				if r.MutableExecutable && n.Type == fim.TypeFile && webcode.Classify(n.Path) == webcode.Executable && find(list, n.Path) == nil {
					out = append(out, Diff{Root: r.Path, Path: n.Path, Change: ChangeAdded, Type: n.Type, SHA256: n.SHA256, Executable: true, Action: ActQuarantine})
				}
				continue
			}
			le := find(list, n.Path)
			if le == nil {
				d := Diff{Root: r.Path, Path: n.Path, Change: ChangeAdded, Type: n.Type, SHA256: n.SHA256, Action: ActQuarantine}
				e.inspect(r.Path, n, &d)
				out = append(out, d)
				if n.Type == fim.TypeDir {
					gone = append(gone, n.Path)
				}
				continue
			}
			switch {
			case le.Type != n.Type:
				d := Diff{Root: r.Path, Path: n.Path, Change: ChangeModified, Type: n.Type, SHA256: n.SHA256, Action: e.restoreAction(*le)}
				e.inspect(r.Path, n, &d)
				out = append(out, d)
				if n.Type == fim.TypeDir {
					gone = append(gone, n.Path)
				}
			case n.Type == fim.TypeFile && n.SHA256 != le.SHA256, n.Type == fim.TypeSymlink && n.Target != le.Target:
				d := Diff{Root: r.Path, Path: n.Path, Change: ChangeModified, Type: n.Type, SHA256: n.SHA256, Action: e.restoreAction(*le)}
				e.inspect(r.Path, n, &d)
				out = append(out, d)
			case n.Mode != le.Mode || n.UID != le.UID || n.GID != le.GID:
				if n.Type != fim.TypeSymlink {
					out = append(out, Diff{Root: r.Path, Path: n.Path, Change: ChangeMeta, Type: n.Type, Action: ActMetadata})
				}
			}
		}
		for _, le := range list {
			if _, ok := onDisk[le.Path]; ok || r.mutable(le.Path) {
				continue
			}
			act := e.restoreAction(le)
			if act == ActQuarantineOnly {
				act = ActNone // nothing on disk to move, nothing to restore it from
			}
			out = append(out, Diff{Root: r.Path, Path: le.Path, Change: ChangeRemoved, Type: le.Type, SHA256: le.SHA256, Action: act})
		}
	}
	return out, nil
}

func (e *Engine) restoreAction(le Entry) string {
	if le.Type == fim.TypeFile && (le.Secret || le.Size > MaxCopyBytes || e.Store == nil || !e.Store.Has(le.SHA256)) {
		return ActQuarantineOnly
	}
	return ActRestore
}

// inspect runs the code indicators on an executable that appeared or changed
// (BK-N231, BK-N53). It reads at most 1 MiB and never runs anything.
func (e *Engine) inspect(root string, n Node, d *Diff) {
	if n.Type != fim.TypeFile || webcode.Classify(n.Path) != webcode.Executable {
		return
	}
	d.Executable = true
	if b, err := e.FS.Read(root, n.Path, 1<<20); err == nil {
		d.Indicators = indicators.Evaluate(b)
	}
}

// PlanHash is the identity of a simulation (BK-N232): the differences in a
// canonical text form.
func PlanHash(listHash string, ds []Diff) string {
	h := sha256.New()
	_, _ = io.WriteString(h, "heal-plan-v1\n"+listHash+"\n") // hash.Hash nunca falha
	for _, d := range ds {
		_, _ = io.WriteString(h, strings.Join([]string{d.Root, d.Path, d.Change, d.Type, d.SHA256, d.Action}, "\x00")+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Heal acts on the differences of one cycle (BK-N232, BK-N233, BK-N237),
// at most MaxActions of them; the rest waits for the next cycle and is
// reported as budget.
func (e *Engine) Heal(l List, listHash string, extra map[string][]Entry, now time.Time) ([]Event, error) {
	ds, err := e.Diff(l, extra)
	if err != nil {
		return nil, err
	}
	b := e.budget()
	var out []Event
	acted := 0
	for _, d := range ds {
		if d.Action == ActNone {
			continue
		}
		if acted >= b.MaxActions {
			out = append(out, Event{Root: d.Root, Path: d.Path, Action: d.Action, Result: ResultFailed, Reason: ReasonBudget})
			continue
		}
		acted++
		out = append(out, e.act(l, listHash, extra, d, now)...)
	}
	return out, nil
}

func (e *Engine) entry(l List, extra map[string][]Entry, root, p string) *Entry {
	list := append(append([]Entry(nil), e.listFor(l, root)...), extra[root]...)
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	return find(list, p)
}

func (e *Engine) quarantine(d Diff, reason, listHash string, now time.Time) Event {
	rec := Record{Root: d.Root, Path: d.Path, Type: d.Type, SHA256: d.SHA256, Reason: reason, At: now.UTC(), ListHash: listHash}
	q, err := e.FS.Quarantine(d.Root, d.Path, rec)
	ev := Event{Root: d.Root, Path: d.Path, Action: ActQuarantine, Result: ResultDone, Reason: reason, Quarantine: q}
	if err != nil {
		ev.Result, ev.Reason = ResultFailed, reason+": "+err.Error()
	}
	return ev
}

func (e *Engine) act(l List, listHash string, extra map[string][]Entry, d Diff, now time.Time) []Event {
	le := e.entry(l, extra, d.Root, d.Path)
	switch {
	case d.Change == ChangeAdded:
		reason := ReasonNotListed
		if d.Executable && le == nil && e.isMutable(d.Root, d.Path) {
			reason = ReasonMutableExecutable
		}
		return []Event{e.quarantine(d, reason, listHash, now)}
	case d.Change == ChangeMeta && le != nil:
		ev := Event{Root: d.Root, Path: d.Path, Action: ActMetadata, Result: ResultDone}
		if err := e.FS.SetMeta(d.Root, d.Path, le.Mode, le.UID, le.GID); err != nil {
			ev.Result, ev.Reason = ResultFailed, err.Error()
		}
		return []Event{ev}
	case le == nil:
		return nil
	}
	var out []Event
	if d.Change == ChangeModified {
		reason := ReasonChanged
		if le.Type != d.Type {
			reason = ReasonTypeChanged
		}
		q := e.quarantine(d, reason, listHash, now)
		out = append(out, q)
		if q.Result != ResultDone {
			return out
		}
	}
	if d.Action == ActQuarantineOnly {
		return append(out, Event{Root: d.Root, Path: d.Path, Action: ActRestore, Result: ResultFailed, Reason: ReasonNoGoodCopy})
	}
	return append(out, e.restore(d.Root, *le))
}

func (e *Engine) isMutable(root, p string) bool {
	for _, r := range e.Roots {
		if r.Path == root {
			return r.mutable(p)
		}
	}
	return false
}

// restore writes the listed entry back and verifies it, retrying once
// (BK-N237).
func (e *Engine) restore(root string, le Entry) Event {
	ev := Event{Root: root, Path: le.Path, Action: ActRestore, Result: ResultDone}
	var err error
	for try := 0; try < 2; try++ {
		switch le.Type {
		case fim.TypeDir:
			err = e.FS.Mkdir(root, le.Path, le.Mode, le.UID, le.GID)
		case fim.TypeSymlink:
			err = e.FS.Symlink(root, le.Path, le.Target, le.UID, le.GID)
		default:
			var rc io.ReadCloser
			if rc, err = e.Store.Open(le.SHA256); err == nil {
				err = e.FS.WriteFile(root, le.Path, rc, le.SHA256, le.Mode, le.UID, le.GID)
				_ = rc.Close() // só leitura da cópia boa
			}
		}
		if err == nil {
			return ev
		}
		if !errors.Is(err, ErrVerify) {
			break
		}
	}
	ev.Result, ev.Reason = ResultFailed, err.Error()
	if errors.Is(err, ErrVerify) {
		ev.Reason = ReasonVerifyFailed
	}
	return ev
}

// ErrVerify is returned when the restored file does not hash to the listed value.
var ErrVerify = errors.New("heal: restored content does not match the list")

// Capture copies into the store every listed file whose content on disk
// matches the list now (BK-N220, BK-N222, BK-N224). During a freeze a
// deploy is undone before its release notice is read (BK-N241): the content
// the notice names is then in the quarantine, and is taken from there when
// its hash matches. It returns how many were copied and the paths that did
// not match anywhere, which stay without a copy.
func (e *Engine) Capture(l List) (copied int, mismatched []string, err error) {
	b := e.budget()
	var inQ map[string]string
	fromQ := func(sha string) []byte {
		if inQ == nil {
			if inQ, _ = e.FS.QuarantinedFiles(); inQ == nil {
				inQ = map[string]string{}
			}
		}
		name, ok := inQ[sha]
		if !ok {
			return nil
		}
		data, err := e.FS.ReadQuarantined(name, b.MaxHash)
		if s := sha256.Sum256(data); err != nil || hex.EncodeToString(s[:]) != sha {
			return nil
		}
		return data
	}
	for _, rl := range l.Roots {
		for _, le := range rl.Entries {
			if le.Type != fim.TypeFile || le.Secret || le.Size > MaxCopyBytes || e.Store.Has(le.SHA256) {
				continue
			}
			data, rerr := e.FS.Read(rl.Root, le.Path, b.MaxHash)
			if s := sha256.Sum256(data); rerr != nil || hex.EncodeToString(s[:]) != le.SHA256 {
				if data = fromQ(le.SHA256); data == nil {
					mismatched = append(mismatched, rl.Root+"/"+le.Path)
					continue
				}
			}
			if err := e.Store.Put(le.SHA256, data); err != nil {
				return copied, mismatched, err
			}
			copied++
		}
	}
	return copied, mismatched, nil
}

// QuarantineName is a unique, flat name inside the quarantine for one move:
// time, sequence and a short hash of the original path. It never contains a
// separator, so a hostile path cannot steer where the move lands.
func QuarantineName(now time.Time, seq uint64, root, rel string) string {
	h := sha256.Sum256([]byte(root + "\x00" + rel))
	base := path.Base(rel)
	clean := make([]byte, 0, 32)
	for i := 0; i < len(base) && len(clean) < 32; i++ {
		c := base[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' {
			clean = append(clean, c)
		}
	}
	return now.UTC().Format("20060102T150405Z") + "-" + strconv.FormatUint(seq, 10) + "-" + hex.EncodeToString(h[:6]) + "-" + strings.TrimLeft(string(clean), ".")
}
