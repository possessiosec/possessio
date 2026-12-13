// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/internal/pqc"
)

// The console's own trail: every sign-in, refusal, invitation, revocation
// and sign-out, chained by hash and checkpointed with a key of its own
// (go/audit, the same format as the suite's trail). The key signs only
// checkpoints of this trail; it is not an operator key (BK-CO14).
//
// S-0057: the key is composite ML-DSA-65 + Ed25519 (audit-pq.key). A console
// that already had the Ed25519 audit.key keeps it only to check the older
// checkpoints; from the first start on this version every new checkpoint is
// composite, and the trail view refuses an Ed25519 checkpoint after it.
const (
	trailID        = "console"
	trailKeyID     = "console-audit"
	trailPQKeyID   = "console-audit-pq"
	trailKeyFile   = "audit.key"
	trailPQKeyFile = "audit-pq.key"
	maxTrailRead   = 32 << 20
)

// openTrail opens dir/audit, creating dir/audit-pq.key (0600) on first use,
// and returns the checkpoint keys of the trail (composite, and the legacy
// Ed25519 one when it exists).
func openTrail(dir string, now func() time.Time) (*audit.Trail, map[string][]byte, error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }() // só para a chave; a trilha abre o próprio diretório
	seed, err := loadOrCreateSeed(root, trailPQKeyFile, pqc.PrivateKeySize)
	if err != nil {
		return nil, nil, err
	}
	key, err := pqc.NewPrivateKey(seed)
	if err != nil {
		return nil, nil, err
	}
	keys := map[string][]byte{trailPQKeyID: key.Public().Bytes()}
	if legacy, err := readSeed(root, trailKeyFile, ed25519.SeedSize); err == nil {
		keys[trailKeyID] = ed25519.NewKeyFromSeed(legacy).Public().(ed25519.PublicKey)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	if err := root.Mkdir("audit", 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, nil, err
	}
	tr, err := audit.Open(filepath.Join(filepath.Clean(dir), "audit"), audit.Options{ID: trailID, Signer: audit.NewCompositeSigner(trailPQKeyID, key),
		CheckpointEvery: 50, CheckpointInterval: time.Hour, Clock: now})
	if err != nil {
		return nil, nil, err
	}
	return tr, keys, nil
}

func readSeed(root *os.Root, name string, size int) ([]byte, error) {
	b, err := root.ReadFile(name)
	if err != nil {
		return nil, err
	}
	seed, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if derr != nil || len(seed) != size {
		return nil, errors.New("console: " + name + " unreadable")
	}
	return seed, nil
}

func loadOrCreateSeed(root *os.Root, name string, size int) ([]byte, error) {
	seed, err := readSeed(root, name, size)
	if !errors.Is(err, fs.ErrNotExist) {
		return seed, err
	}
	seed = make([]byte, size)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(seed) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return seed, nil
}

// TrailSource is a trail directory to show, with the checkpoint keys known
// for it (key id -> Ed25519 public key). Without a key, signatures are shown
// as not checked, never as valid.
type TrailSource struct {
	Dir  string
	Keys map[string][]byte
}

// TrailEntry is one line of a trail.
type TrailEntry struct {
	Seq    uint64            `json:"seq"`
	TS     string            `json:"ts"`
	Type   string            `json:"type"`
	Fields map[string]string `json:"fields"`
}

// CheckpointInfo is a checkpoint line and whether its signature checked.
type CheckpointInfo struct {
	AtSeq    uint64 `json:"at_seq"`
	TS       string `json:"ts"`
	Key      string `json:"key"`
	Verified bool   `json:"verified"`
	Checked  bool   `json:"checked"`
}

// TrailReport is what the audit screen shows of a trail.
type TrailReport struct {
	Dir                  string          `json:"dir"`
	ID                   string          `json:"id"`
	Error                string          `json:"error,omitempty"`
	Lines                int             `json:"lines"`
	BrokenAt             int             `json:"broken_at"` // 1-based line of the first broken link; 0 = intact
	StartsAfterRetention bool            `json:"starts_after_retention"`
	Truncated            bool            `json:"truncated"`
	Checkpoints          int             `json:"checkpoints"`
	CheckpointsBad       int             `json:"checkpoints_bad"`
	CheckpointsUnchecked int             `json:"checkpoints_unchecked"`
	LastCheckpoint       *CheckpointInfo `json:"last_checkpoint,omitempty"`
	Entries              []TrailEntry    `json:"entries"`
}

var segRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,63})-([0-9]{6})\.log$`)

// ReadTrails reads each source read-only and verifies chain and checkpoints;
// keep is how many newest entries each report carries.
func ReadTrails(srcs []TrailSource, keep int) ([]TrailReport, error) {
	var out []TrailReport
	for _, src := range srcs {
		dir := filepath.Clean(src.Dir)
		root, err := os.OpenRoot(dir)
		if err != nil {
			out = append(out, TrailReport{Dir: dir, Error: errText(err)})
			continue
		}
		names, err := fs.Glob(root.FS(), "*.log")
		if err != nil {
			_ = root.Close() // só leitura
			out = append(out, TrailReport{Dir: dir, Error: "unreadable"})
			continue
		}
		byID := map[string][]string{}
		for _, n := range names {
			if m := segRe.FindStringSubmatch(n); m != nil {
				byID[m[1]] = append(byID[m[1]], n)
			}
		}
		ids := make([]string, 0, len(byID))
		for id := range byID {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if len(ids) == 0 {
			out = append(out, TrailReport{Dir: dir, Error: "empty"})
		}
		for _, id := range ids {
			segs := byID[id]
			sort.Strings(segs) // six-digit numbers sort as text
			out = append(out, readTrail(root, dir, id, segs, src.Keys, keep))
		}
		_ = root.Close() // só leitura
	}
	return out, nil
}

func errText(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "not_found"
	case errors.Is(err, fs.ErrPermission):
		return "permission_denied"
	}
	return "unreadable"
}

func readTrail(root *os.Root, dir, id string, segs []string, keys map[string][]byte, keep int) TrailReport {
	var ratchet pqc.Ratchet
	r := TrailReport{Dir: dir, ID: id}
	var lines []string
	total := 0
	for i := len(segs) - 1; i >= 0; i-- { // newest segments first, so a cap drops the oldest
		f, err := root.Open(segs[i])
		if err != nil {
			r.Error = errText(err)
			return r
		}
		var seg []string
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			if ln := sc.Text(); ln != "" {
				seg = append(seg, ln)
				total += len(ln)
			}
		}
		err = sc.Err()
		_ = f.Close() // só leitura
		if err != nil {
			r.Error = "unreadable"
			return r
		}
		lines = append(seg, lines...)
		if total > maxTrailRead {
			r.Truncated = true
			break
		}
	}
	r.Lines = len(lines)
	if len(lines) == 0 {
		return r
	}
	genesis := audit.Genesis(id)
	var first struct {
		Prev string `json:"prev"`
	}
	if json.Unmarshal([]byte(lines[0]), &first) == nil && first.Prev != genesis {
		r.StartsAfterRetention = !r.Truncated // older segments removed after a checkpoint covered them
		genesis = first.Prev
	}
	r.BrokenAt = audit.VerifyChain(genesis, lines)
	for _, ln := range lines {
		var m map[string]interface{}
		if json.Unmarshal([]byte(ln), &m) != nil {
			continue
		}
		e := TrailEntry{Fields: map[string]string{}}
		for k, v := range m {
			switch k {
			case "v", "prev", "hash":
			case "seq":
				if f, ok := v.(float64); ok && f >= 0 {
					e.Seq = uint64(f)
				}
			case "ts":
				e.TS, _ = v.(string)
			case "type":
				e.Type, _ = v.(string)
			default:
				e.Fields[k] = valueText(v)
			}
		}
		if e.Type == "audit.checkpoint" {
			r.Checkpoints++
			sig, _ := m["sig"].(string) // inteira: a composta passa do corte de 256 de Fields
			cp := checkpointOf(id, e, sig, keys, &ratchet)
			switch {
			case !cp.Checked:
				r.CheckpointsUnchecked++
			case !cp.Verified:
				r.CheckpointsBad++
			}
			r.LastCheckpoint = &cp
		}
		r.Entries = append(r.Entries, e)
	}
	// newest first, at most keep
	for i, j := 0, len(r.Entries)-1; i < j; i, j = i+1, j-1 {
		r.Entries[i], r.Entries[j] = r.Entries[j], r.Entries[i]
	}
	if len(r.Entries) > keep {
		r.Entries = r.Entries[:keep]
	}
	return r
}

func valueText(v interface{}) string {
	switch x := v.(type) {
	case string:
		if len(x) > 256 {
			return x[:256]
		}
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

// checkpointOf confere um checkpoint com a chave conhecida; o tamanho dela diz se é composta ou Ed25519 antiga
// (pqc.ParseKey), e depois do primeiro composto válido um Ed25519 conta como ruim (BK-PQ04).
func checkpointOf(id string, e TrailEntry, sigText string, keys map[string][]byte, ratchet *pqc.Ratchet) CheckpointInfo {
	at, _ := strconv.ParseUint(e.Fields["at_seq"], 10, 64)
	info := CheckpointInfo{AtSeq: at, TS: e.Fields["cp_ts"], Key: e.Fields["key"]}
	pub, ok := keys[info.Key]
	if !ok {
		return info
	}
	info.Checked = true
	sig, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil || e.Fields["trail"] != id {
		return info
	}
	k, err := pqc.ParseKey(pub)
	if err != nil || !ratchet.Allow(k) {
		return info
	}
	c := audit.Checkpoint{Trail: id, AtSeq: at, AtHash: e.Fields["at_hash"], TS: info.TS, Key: info.Key, Sig: sig}
	if info.Verified = c.VerifyKey(k); info.Verified {
		ratchet.Verified(k)
	}
	return info
}
