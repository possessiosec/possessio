// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-trap serves the decoy subdomain (S-0066, spec/suite/edge-trap.md): the deception zone (labyrinth, fake
// catalog, tactics) for a name nobody legitimate reaches. The edge Envoy sends every request of the decoy host here
// and nothing else: no WAF, no gate, never the protected application.
//
// The zone keys its sessions on the opaque id the gate sends. Here there is no gate, so the session comes from the
// client address the edge decided and wrote in TrapClientHeader (overwriting whatever the client sent): an HMAC of
// it under the install key, so the zone never sees the address and the same client keeps the same labyrinth. Any
// possessio-deceive-* header the client sent is dropped first (BK-TRAP09).
//
// The install key lives in the state directory (created on first start, 0600) so the fake base looks the same after
// a restart and differs from every other install (BK-Z84). Only listens; opens no outbound connection.
//
//	possessio-trap -listen 0.0.0.0:9195 -state /var/lib/possessio-trap [-openapi spec.json] [-langs pt,en]
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/deceive"
	"possessiosec.com/possessio/go/deceive/schema"
	"possessiosec.com/possessio/go/deceive/zone"
)

// TrapClientHeader carries the client address from the edge (request_headers_to_add, OVERWRITE_IF_EXISTS_OR_ADD).
const TrapClientHeader = "possessio-trap-client"

const (
	keyFile             = "trap.key"
	keyLen              = 32
	indicatorsFile      = "indicators.jsonl"
	crackLedgerName     = "crack-ledger.jsonl" // senhas crackáveis servidas -> sessão (BK-TRAP23)
	maxCrackLedgerBytes = 64 << 20             // teto do arquivo do registro; acima disso, a entrada nova fica só na memória
	maxIndicators       = 64 << 20             // one rotation to .1 past this size
	maxOpenAPI          = 4 << 20
)

type clock struct{}

func (clock) Now() time.Time { return time.Now() }

// envInt reads a non-negative integer from an environment variable, or def when unset or invalid.
func envInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return def
	}
	return n
}

// clampMiB keeps the compression-bomb cap in the range zone.SqueezeConfig accepts (1..64 MiB).
func clampMiB(m int) int {
	if m < 1 {
		return 1
	}
	if m > 64 {
		return 64
	}
	return m
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("possessio-trap", flag.ContinueOnError)
	fl.SetOutput(stderr)
	listen := fl.String("listen", "0.0.0.0:9195", "address the edge reaches")
	state := fl.String("state", "/var/lib/possessio-trap", "install key and indicators")
	openapi := fl.String("openapi", "", "OpenAPI of the protected application (optional: the fake base borrows its vocabulary)")
	langs := fl.String("langs", os.Getenv("POSSESSIO_DECEIVE_LANGS"), "languages of the fake base (auto or en,pt,...)")
	total := fl.Int("max-total", 64, "concurrent requests in the zone")
	perSource := fl.Int("max-per-source", 8, "concurrent requests per client")
	// Transport-only compression bomb (S-0066, BK-TRAP22), off by default. MiB the body inflates to in the memory of
	// a client that decompresses gzip by itself; 0 = off. Only this bounded, memory-only variant exists (edge-secret-files.md).
	squeezeMiB := fl.Int("squeeze-mib", envInt("POSSESSIO_DECEIVE_SQUEEZE_MIB", 0), "gzip compression bomb: MiB inflated in the client's memory (0 = off)")
	// Crackable fake password ledger (BK-TRAP23): how long a served password still points to its session.
	crackTTL := fl.Duration("crack-ttl", envDuration("POSSESSIO_DECEIVE_CRACK_TTL", zone.DefaultCrackTTL), "how long a crackable fake password stays attributable (0 = no expiry)")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 || *crackTTL < 0 {
		return 2
	}
	root, err := os.OpenRoot(filepath.Clean(*state))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "possessio-trap: state directory %s: missing\n", *state)
		return 1
	}
	defer func() { _ = root.Close() }()
	key, err := loadOrCreateKey(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "possessio-trap: %v\n", err)
		return 1
	}
	sc, err := loadSchema(*openapi)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "possessio-trap: %v\n", err)
		return 2
	}
	ind := &cappedFile{root: root, name: indicatorsFile, max: maxIndicators}
	crack := &crackLedgerFile{root: root, name: crackLedgerName, max: maxCrackLedgerBytes}
	h, err := newHandler(key, sc, zone.ParseLangs(*langs), zone.NewJSONLinesSink(ind), zone.NewCapacityLimiter(*total, *perSource), time.Sleep, *squeezeMiB, crack, *crackTTL)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "possessio-trap: %v\n", err)
		return 1
	}
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	_, _ = fmt.Fprintf(stderr, "possessio-trap: listening on %s\n", *listen)
	if err := srv.ListenAndServe(); err != nil {
		_, _ = fmt.Fprintf(stderr, "possessio-trap: %v\n", err)
		return 1
	}
	return 0
}

// newHandler builds the zone (labyrinth, tactics and admission on, flavored by the install key) behind the session
// derivation. crack (nil = memory only) keeps the crackable password ledger across restarts for crackTTL.
func newHandler(key []byte, sc *schema.LearnedSchema, langs []string, sink zone.IndicatorSink, capacity *zone.CapacityLimiter, sleep func(time.Duration), squeezeMiB int, crack zone.CrackLedgerStore, crackTTL time.Duration) (http.Handler, error) {
	ck := clock{}
	z := zone.NewZone(sc, key, zone.DefaultStageThresholds(), zone.DefaultReservedRanges(), nil, zone.NewCostBreaker(1, 1, 1, ck), zone.NewMetrics(), sink, ck, "/")
	f := zone.NewFlavor(key, zone.HarvestInput{Schema: sc, Langs: langs})
	z.EnableMaze(zone.NewMazeFlavored(key, zone.DefaultMazeConfig(), f, ck))
	mint := zone.NewCanaryMint(key)
	t := zone.NewTactics(zone.DefaultTacticConfig(), zone.DefaultReservedRanges(), mint)
	t.SetFlavor(f)
	z.EnableTactics(t)
	// Fake sensitive files (.git, .env, dumps, backups) with the same canary mint, so a leaked fake credential
	// used back is attributed to the session (S-0066, BK-TRAP13).
	secrets := zone.NewSecrets(zone.DefaultSecretConfig(), zone.DefaultReservedRanges(), mint)
	if crack != nil {
		// the attacker who spends hours cracking the fake password comes back after a restart (BK-TRAP23, ST-997)
		if err := secrets.SetCrackStore(crack, crackTTL, nil); err != nil {
			return nil, fmt.Errorf("crack ledger: %w", err)
		}
	}
	z.EnableSecrets(secrets)
	z.SetAdmission(zone.DefaultZoneAdmission(), func(string, deceive.ExpelReason) {})
	// Transport-only compression bomb (BK-TRAP22), only when the operator turns it on; clamped to the allowed range.
	if squeezeMiB > 0 {
		z.EnableSqueeze(zone.NewSqueeze(zone.SqueezeConfig{MaxInflatedBytes: clampMiB(squeezeMiB) << 20}))
	}
	inner := zone.Handler(z, capacity, sleep, nil, 0)
	return &sessioner{key: key, next: inner}, nil
}

// envDuration reads a non-negative duration from an environment variable, or def when unset or invalid.
func envDuration(name string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(os.Getenv(name))
	if err != nil || d < 0 {
		return def
	}
	return d
}

// sessioner turns the edge's client address into the zone's session and source ids (BK-TRAP09).
type sessioner struct {
	key  []byte
	next http.Handler
}

func (s *sessioner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(r.Header.Get(TrapClientHeader))
	for k := range r.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "possessio-deceive-") || lk == TrapClientHeader {
			r.Header.Del(k)
		}
	}
	if err != nil {
		// not from the edge: nothing to say
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
		return
	}
	ip := a.Unmap().String()
	r.Header.Set(zone.SessionHeader, "t"+s.mac("trap-session|" + ip)[:31])
	r.Header.Set(zone.SourceHeader, s.mac("trap-source|" + ip)[:16])
	s.next.ServeHTTP(w, r)
}

func (s *sessioner) mac(v string) string {
	m := hmac.New(sha256.New, s.key)
	_, _ = m.Write([]byte(v))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// loadOrCreateKey reads the install key from the state directory, or creates it (0600, O_EXCL) on first start. A key
// that is not a regular file of exactly keyLen bytes, or that others can read, stops the service. Everything goes
// through os.Root: no name leaves the directory nor follows a link out of it.
func loadOrCreateKey(root *os.Root) ([]byte, error) {
	fi, err := root.Lstat(keyFile)
	if errors.Is(err, fs.ErrNotExist) {
		k := make([]byte, keyLen)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		f, err := root.OpenFile(keyFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, errors.New("install key: cannot create")
		}
		if _, err := f.Write(k); err != nil {
			_ = f.Close()
			return nil, errors.New("install key: cannot write")
		}
		if err := f.Close(); err != nil {
			return nil, errors.New("install key: cannot write")
		}
		return k, nil
	}
	if err != nil {
		return nil, errors.New("install key: unreadable")
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || fi.Size() != keyLen {
		return nil, fmt.Errorf("install key: must be a regular 0600 file of %d bytes", keyLen)
	}
	k, err := root.ReadFile(keyFile)
	if err != nil || len(k) != keyLen {
		return nil, errors.New("install key: unreadable")
	}
	return k, nil
}

// loadSchema reads the optional OpenAPI; without one the zone has no endpoints and only the labyrinth and the
// tactics answer.
func loadSchema(path string) (*schema.LearnedSchema, error) {
	raw := []byte(`{"openapi":"3.0.3","paths":{}}`)
	if path != "" {
		root, err := os.OpenRoot(filepath.Dir(path))
		if err != nil {
			return nil, fmt.Errorf("openapi %s: unreadable", path)
		}
		defer func() { _ = root.Close() }()
		f, err := root.Open(filepath.Base(path))
		if err != nil {
			return nil, fmt.Errorf("openapi %s: unreadable", path)
		}
		defer func() { _ = f.Close() }()
		b, err := io.ReadAll(io.LimitReader(f, maxOpenAPI+1))
		if err != nil || len(b) > maxOpenAPI {
			return nil, fmt.Errorf("openapi %s: unreadable or larger than 4 MiB", path)
		}
		raw = b
	}
	sc, err := schema.LoadOpenAPI(raw)
	if err != nil {
		return nil, fmt.Errorf("openapi: %v", err)
	}
	return sc, nil
}

// cappedFile appends indicator lines in the state directory and rotates once to .1 past max bytes, so an attacker
// cannot fill the disk. A write error is dropped (the zone never fails a response on telemetry).
type cappedFile struct {
	mu   sync.Mutex
	root *os.Root
	name string
	max  int64
	f    *os.File
	size int64
}

func (c *cappedFile) rotate() {
	if c.f != nil {
		_ = c.f.Close()
		c.f = nil
	}
	_ = c.root.Rename(c.name, c.name+".1")
	c.size = 0
}

func (c *cappedFile) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f != nil && c.size+int64(len(p)) > c.max {
		c.rotate()
	}
	if c.f == nil {
		f, err := c.root.OpenFile(c.name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return len(p), nil
		}
		fi, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return len(p), nil
		}
		c.f, c.size = f, fi.Size()
		if c.size > 0 && c.size+int64(len(p)) > c.max {
			c.rotate()
			if c.f, err = c.root.OpenFile(c.name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600); err != nil {
				c.f = nil
				return len(p), nil
			}
		}
	}
	n, _ := c.f.Write(p)
	c.size += int64(n)
	return len(p), nil
}

// crackLedgerFile keeps the crackable fake password ledger in the state directory (BK-TRAP23): one JSON line per
// served password, 0600, through os.Root like the other state files. Load drops a damaged line instead of failing;
// Replace rewrites the file compacted (the zone calls it once on start); Append stops past max bytes, and the entry
// then stays only in memory until the next compaction.
type crackLedgerFile struct {
	mu   sync.Mutex
	root *os.Root
	name string
	max  int64
}

func (c *crackLedgerFile) Load() ([]zone.CrackEntry, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, err := c.root.Open(c.name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []zone.CrackEntry
	sc := bufio.NewScanner(io.LimitReader(f, c.max))
	sc.Buffer(make([]byte, 0, 512), 4096)
	for sc.Scan() {
		var e zone.CrackEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	// a line longer than the buffer ends the scan: what came before is kept and the compaction drops the rest
	return out, nil
}

func (c *crackLedgerFile) Append(e zone.CrackEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	f, err := c.root.OpenFile(c.name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || fi.Size()+int64(len(line))+1 > c.max {
		return errors.New("crack ledger: file full")
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

func (c *crackLedgerFile) Replace(entries []zone.CrackEntry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	tmp := c.name + ".tmp"
	f, err := c.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			_ = f.Close()
			return err
		}
		_, _ = w.Write(append(line, '\n'))
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return c.root.Rename(tmp, c.name)
}
