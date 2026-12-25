// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/guard"
)

const guardContract = `{"format":"possessio-guard/1","application":"shop","release":"1","contract_set":"partial",
"routes":[{"method":"GET","path":"/orders","query":{"page":{"type":"integer","minimum":1,"maximum":99}}}]}`

type guardFolder struct {
	t   *testing.T
	dir string
	key *ecdsa.PrivateKey
}

func newGuardFolder(t *testing.T) *guardFolder {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &guardFolder{t: t, dir: t.TempDir(), key: k}
	f.write(guard.LocalPublicKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	f.write("shop.json", []byte(guardContract))
	return f
}

func (f *guardFolder) path(n string) string { return filepath.Join(f.dir, n) }

func (f *guardFolder) write(n string, b []byte) {
	f.t.Helper()
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(n, b, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *guardFolder) sign(payload []byte) {
	f.t.Helper()
	h := sha256.Sum256(payload)
	s, err := ecdsa.SignASN1(rand.Reader, f.key, h[:])
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(guard.LocalContracts, payload)
	f.write(guard.LocalSignature, []byte(base64.StdEncoding.EncodeToString(s)))
}

func (f *guardFolder) run(args ...string) (code int, out, errs string) {
	var o, e bytes.Buffer
	code = guardCommand(append(args, "-dir", f.dir), &o, &e)
	return code, o.String(), e.String()
}

// step runs a command that must work and signs what it printed.
func (f *guardFolder) step(args ...string) string {
	f.t.Helper()
	code, out, errs := f.run(args...)
	if code != 0 {
		f.t.Fatalf("%v: %d %s", args, code, errs)
	}
	f.sign([]byte(out))
	return errs
}

func TestGuardCommandBuildsTheNextVersion(t *testing.T) {
	f := newGuardFolder(t)
	if code, _, errs := f.run("check"); code != 1 || !strings.Contains(errs, "absent") {
		t.Fatal(code, errs)
	}
	if n := f.step("put", "-app", "shop", "-contract", f.path("shop.json")); !strings.Contains(n, "shop: added in monitor") {
		t.Fatal(n)
	}
	if code, out, _ := f.run("check"); code != 0 || !strings.Contains(out, "sequence=1 ") || !strings.Contains(out, `shop mode=monitor release="1" set=partial routes=1`) {
		t.Fatal(code, out)
	}
	first, _ := os.ReadFile(f.path(guard.LocalContracts))
	f.write("first.json", first)
	if n := f.step("mode", "-app", "shop", "-mode", "enforce"); !strings.Contains(n, "monitor -> enforce") || strings.Contains(n, "ATTENTION") {
		t.Fatal(n)
	}
	// a new contract goes back to observation, unless the operator keeps the mode
	f.write("shop.json", []byte(strings.Replace(guardContract, "99", "999", 1)))
	if n := f.step("put", "-app", "shop", "-contract", f.path("shop.json"), "-keep-mode"); !strings.Contains(n, "contract changed") || !strings.Contains(n, "ATTENTION") || strings.Contains(n, "->") {
		t.Fatal(n)
	}
	if n := f.step("put", "-app", "shop", "-contract", f.path("shop.json")); !strings.Contains(n, "enforce -> monitor") {
		t.Fatal(n)
	}
	f.step("restore", "-from", f.path("first.json"))
	if _, out, _ := f.run("check"); !strings.Contains(out, "sequence=5 ") || !strings.Contains(out, "mode=monitor") {
		t.Fatal("restore does not go back in the sequence:", out)
	}
	if n := f.step("remove", "-app", "shop", "-after", "40"); !strings.Contains(n, "removed") {
		t.Fatal(n)
	}
	if _, out, _ := f.run("check"); !strings.Contains(out, "sequence=41 ") {
		t.Fatal("the sequence must pass the last one applied on this machine:", out)
	}
}

func TestGuardCommandRefuses(t *testing.T) {
	f := newGuardFolder(t)
	f.write("bad.json", []byte(`{"format":"possessio-guard/1"}`))
	for _, c := range []struct {
		code int
		args []string
	}{
		{2, []string{"put"}}, {2, []string{"mode", "-app", "shop", "-mode", "block"}}, {2, []string{"nada"}}, {2, []string{"check", "x"}}, {2, []string{"check", "-x"}},
		{1, []string{"put", "-app", "other", "-contract", f.path("shop.json")}}, {1, []string{"put", "-app", "shop", "-contract", f.path("bad.json")}},
		{1, []string{"put", "-app", "shop", "-contract", f.path("none")}}, {1, []string{"mode", "-app", "shop", "-mode", "enforce"}},
		{1, []string{"remove", "-app", "shop"}}, {1, []string{"restore", "-from", f.path("none")}}, {1, []string{"restore", "-from", f.path("shop.json")}},
	} {
		if code, out, errs := f.run(c.args...); code != c.code || out != "" || errs == "" {
			t.Errorf("%v: %d %q %q", c.args, code, out, errs)
		}
	}
	var o, e bytes.Buffer
	if guardCommand(nil, &o, &e) != 2 || guardCommand([]string{"check"}, &o, &e) != 2 {
		t.Error("no command, no folder")
	}
	// ST-1262: a tampered file is not the base of a new signature; only restore, after a review, takes it
	f.step("put", "-app", "shop", "-contract", f.path("shop.json"))
	raw, _ := os.ReadFile(f.path(guard.LocalContracts))
	f.write(guard.LocalContracts, bytes.Replace(raw, []byte("99"), []byte("98"), 1))
	if code, out, errs := f.run("mode", "-app", "shop", "-mode", "enforce"); code != 1 || out != "" || !strings.Contains(errs, "guard.sh sign") {
		t.Fatal(code, out, errs)
	}
	f.step("restore", "-from", f.path(guard.LocalContracts))
	if code, out, _ := f.run("check"); code != 0 || !strings.Contains(out, "sequence=2 ") {
		t.Fatal(code, out)
	}
}

// BK-G94, ST-1260, ST-1261, ST-1265: only a signed and newer file changes what is in force.
func TestGuardWatch(t *testing.T) {
	f := newGuardFolder(t)
	ev := &events{}
	w := newGuardWatch(f.dir, ev, func() time.Time { return time.Unix(1_800_000_000, 0) })
	w.pause = func() {}
	w.load()
	if w.ext.Current() != nil || ev.kinds() != "" {
		t.Fatal("no file is not an alarm:", ev.kinds())
	}
	f.write(guard.LocalContracts, []byte("{}"))
	w.load()
	w.load() // the same problem is said once
	if w.ext.Current() != nil || ev.kinds() != "guard-refused" || ev.all[0].Fields["reason"] != "guard.file_unsigned" || ev.all[0].Fields["in_force"] != "false" {
		t.Fatal(ev.all)
	}
	if err := os.Remove(f.path(guard.LocalContracts)); err != nil {
		t.Fatal(err)
	}
	f.step("put", "-app", "shop", "-contract", f.path("shop.json"))
	one, _ := os.ReadFile(f.path(guard.LocalContracts))
	w.load()
	w.load()
	if ev.kinds() != "guard-refused,guard-loaded" || ev.all[1].Fields["version"] != "1" || ev.all[1].Fields["diff"] != "shop: added in monitor" {
		t.Fatal(ev.all)
	}
	f.step("mode", "-app", "shop", "-mode", "enforce")
	w.load()
	inForce := w.ext.Current()
	if inForce.App("shop").Mode != guard.Enforce {
		t.Fatal(inForce)
	}
	f.sign(one) // a file signed before, put back
	w.load()
	f.write(guard.LocalSignature, nil)
	w.load()
	if err := os.Remove(f.path(guard.LocalContracts)); err != nil {
		t.Fatal(err)
	}
	w.load()
	var why []string
	for _, e := range ev.all[3:] {
		why = append(why, e.Fields["reason"]+e.Fields["in_force"])
	}
	if w.ext.Current() != inForce || strings.Join(why, " ") != "guard.file_sequencetrue guard.file_unsignedtrue guard.file_absenttrue" {
		t.Fatal(w.ext.Current(), why)
	}
	var _ gate.DecisionExtension = w.ext
}

// The line that says which contracts are in force keeps its text after the whole line went through logSafe (the
// CodeQL go/log-injection finding of the v0.1.29 release): version, number of applications and the diff, one line.
func TestGuardWatchLogLine(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	f := newGuardFolder(t)
	w := newGuardWatch(f.dir, &events{}, func() time.Time { return time.Unix(1_800_000_000, 0) })
	w.pause = func() {}
	f.step("put", "-app", "shop", "-contract", f.path("shop.json"))
	w.load()
	out := buf.String()
	want := "possessio-gate: contratos em vigor: versão 1, 1 aplicação(ões): shop: added in monitor\n"
	if !strings.HasSuffix(out, want) || strings.Count(out, "\n") != 1 {
		t.Fatalf("%q", out)
	}
}

// Point 2 of the review (ST-1261, ST-1265): a pair caught half swapped (new content with the old signature, or the
// reverse) never replaces the version in force, even after the retries; the complete pair is taken at the next read.
func TestGuardWatchHalfSwappedPair(t *testing.T) {
	f := newGuardFolder(t)
	ev := &events{}
	w := newGuardWatch(f.dir, ev, func() time.Time { return time.Unix(1_800_000_000, 0) })
	w.pause = func() {}
	f.step("put", "-app", "shop", "-contract", f.path("shop.json"))
	w.load()
	inForce := w.ext.Current()
	oldSig, _ := os.ReadFile(f.path(guard.LocalSignature))
	_, next, _ := f.run("mode", "-app", "shop", "-mode", "enforce")
	f.write(guard.LocalContracts, []byte(next)) // the content is new, the signature still the old one
	w.load()
	if w.ext.Current() != inForce || ev.kinds() != "guard-loaded,guard-refused" || ev.all[1].Fields["reason"] != "guard.file_signature" {
		t.Fatal(w.ext.Current(), ev.all)
	}
	f.sign([]byte(next))
	old, _ := os.ReadFile(f.path(guard.LocalContracts))
	f.write(guard.LocalSignature, oldSig) // and the reverse
	w.load()
	if w.ext.Current() != inForce || w.ext.Current().App("shop").Mode != guard.Monitor {
		t.Fatal("a half swapped pair was taken")
	}
	f.sign(old)
	w.load()
	if c := w.ext.Current(); c == inForce || c.App("shop").Mode != guard.Enforce || c.Sequence != 2 {
		t.Fatal(c)
	}
	// guard.sh caught between the two writes: the gate reads again after a pause and takes the complete pair, with no
	// alarm for a change that was only half written
	_, third, _ := f.run("mode", "-app", "shop", "-mode", "monitor")
	f.write(guard.LocalContracts, []byte(third))
	waits := 0
	w.pause = func() {
		if waits++; waits == 2 {
			f.sign([]byte(third))
		}
	}
	n := len(ev.all)
	w.load()
	if c := w.ext.Current(); c.Sequence != 3 || waits != 2 || len(ev.all) != n+1 || ev.all[n].Kind != "guard-loaded" {
		t.Fatal(c.Sequence, waits, ev.all[n:])
	}
}

// POSSESSIO_GUARD=off (the start.sh hands the gate an empty POSSESSIO_GUARD_DIR): no extension at all, and the chained
// log says so. With the folder, the first read happens before the gate takes requests.
func TestStartGuard(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	for _, env := range []map[string]string{{}, {"POSSESSIO_GUARD_DIR": ""}} {
		ev := &events{}
		if w := startGuard(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, ev, clock); w != nil {
			t.Fatal("contracts on with POSSESSIO_GUARD_DIR empty")
		}
		if ev.kinds() != "guard-off" || ev.all[0].Fields["reason"] != "guard.off" {
			t.Fatal(ev.all)
		}
	}
	f := newGuardFolder(t)
	f.step("put", "-app", "shop", "-contract", f.path("shop.json"))
	ev := &events{}
	w := startGuard(func(k string) (string, bool) { return map[string]string{"POSSESSIO_GUARD_DIR": f.dir}[k], true }, ev, clock)
	if w == nil || w.ext.Current() == nil || w.ext.Current().App("shop") == nil || ev.kinds() != "guard-loaded" {
		t.Fatal(w, ev.all)
	}
}
