// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package heal

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/signed"
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// memNode and memFS are the file system double: same contract as LinuxFS,
// no privileges. Links are kept as links and never followed.
type memNode struct {
	typ      string
	data     []byte
	mode     uint32
	uid, gid int
	target   string
}

type memFS struct {
	roots map[string]map[string]*memNode
	q     map[string]*memNode
	recs  map[string]Record
	seq   uint64
	fail  map[string]error // path -> error on write
}

func newMem() *memFS {
	return &memFS{roots: map[string]map[string]*memNode{}, q: map[string]*memNode{}, recs: map[string]Record{}, fail: map[string]error{}}
}

func (m *memFS) put(root, p string, n *memNode) {
	if m.roots[root] == nil {
		m.roots[root] = map[string]*memNode{}
	}
	m.roots[root][p] = n
}

func (m *memFS) Scan(root string, maxNodes int, maxHash int64) ([]Node, error) {
	var out []Node
	for p, n := range m.roots[root] {
		nd := Node{Path: p, Type: n.typ, Size: int64(len(n.data)), Mode: n.mode, UID: n.uid, GID: n.gid, Target: n.target}
		if n.typ == fim.TypeFile && int64(len(n.data)) <= maxHash {
			nd.SHA256 = sum(n.data)
		}
		out = append(out, nd)
	}
	if len(out) > maxNodes {
		return nil, errors.New("budget")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (m *memFS) Quarantine(root, rel string, rec Record) (string, error) {
	n, ok := m.roots[root][rel]
	if !ok {
		return "", errors.New("gone")
	}
	m.seq++
	q := QuarantineName(t0, m.seq, root, rel)
	m.q[q] = n
	m.recs[q] = rec
	delete(m.roots[root], rel)
	for p, c := range m.roots[root] {
		if strings.HasPrefix(p, rel+"/") {
			m.q[q+"/"+strings.TrimPrefix(p, rel+"/")] = c
			delete(m.roots[root], p)
		}
	}
	return q, nil
}

func (m *memFS) parentOK(root, rel string) error {
	if !CleanRel(rel) {
		return errors.New("not clean")
	}
	for d := pathDir(rel); d != "."; d = pathDir(d) {
		if n := m.roots[root][d]; n == nil || n.typ != fim.TypeDir {
			return errors.New("no parent directory (a link is never followed)")
		}
	}
	return nil
}

func pathDir(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return "."
}

func (m *memFS) WriteFile(root, rel string, content io.Reader, sha string, mode uint32, uid, gid int) error {
	if err := m.parentOK(root, rel); err != nil {
		return err
	}
	if err := m.fail[rel]; err != nil {
		return err
	}
	b, _ := io.ReadAll(content)
	if sum(b) != sha {
		return ErrVerify
	}
	if n := m.roots[root][rel]; n != nil && n.typ == fim.TypeDir {
		return errors.New("is a directory")
	}
	m.put(root, rel, &memNode{typ: fim.TypeFile, data: b, mode: mode, uid: uid, gid: gid})
	return nil
}

func (m *memFS) Mkdir(root, rel string, mode uint32, uid, gid int) error {
	if err := m.parentOK(root, rel); err != nil {
		return err
	}
	m.put(root, rel, &memNode{typ: fim.TypeDir, mode: mode, uid: uid, gid: gid})
	return nil
}

func (m *memFS) Symlink(root, rel, target string, uid, gid int) error {
	if err := m.parentOK(root, rel); err != nil {
		return err
	}
	m.put(root, rel, &memNode{typ: fim.TypeSymlink, target: target, mode: 0o777, uid: uid, gid: gid})
	return nil
}

func (m *memFS) SetMeta(root, rel string, mode uint32, uid, gid int) error {
	n := m.roots[root][rel]
	if n == nil || n.typ == fim.TypeSymlink {
		return errors.New("not there")
	}
	n.mode, n.uid, n.gid = mode, uid, gid
	return nil
}

func (m *memFS) Read(root, rel string, max int64) ([]byte, error) {
	n := m.roots[root][rel]
	if n == nil || n.typ != fim.TypeFile {
		return nil, errors.New("not a regular file")
	}
	if int64(len(n.data)) > max {
		return nil, errors.New("too large")
	}
	return n.data, nil
}

type memStore map[string][]byte

func (s memStore) Has(sha string) bool { _, ok := s[sha]; return ok }
func (s memStore) Put(sha string, b []byte) error {
	if sum(b) != sha {
		return errors.New("mismatch")
	}
	s[sha] = append([]byte(nil), b...)
	return nil
}
func (s memStore) Open(sha string) (io.ReadCloser, error) {
	b, ok := s[sha]
	if !ok {
		return nil, errors.New("no copy")
	}
	return io.NopCloser(strings.NewReader(string(b))), nil
}

type memLists struct {
	remote map[string][]byte
	local  map[string][]byte
}

func (l *memLists) Fetch(sha string) ([]byte, error) {
	b, ok := l.remote[sha]
	if !ok {
		return nil, errors.New("404")
	}
	return b, nil
}
func (l *memLists) Load(sha string) ([]byte, error) {
	b, ok := l.local[sha]
	if !ok {
		return nil, errors.New("missing")
	}
	return b, nil
}
func (l *memLists) Save(sha string, b []byte) error { l.local[sha] = b; return nil }

const www = "/var/www/html"

// site is the release on disk: index.php, lib/db.php, css/site.css, a link
// and an uploads folder the application writes.
func site(m *memFS) {
	m.put(www, "index.php", &memNode{typ: fim.TypeFile, data: []byte("<?php include 'lib/db.php';"), mode: 0o644, uid: 33, gid: 33})
	m.put(www, "lib", &memNode{typ: fim.TypeDir, mode: 0o755, uid: 33, gid: 33})
	m.put(www, "lib/db.php", &memNode{typ: fim.TypeFile, data: []byte("<?php $db = 1;"), mode: 0o640, uid: 33, gid: 33})
	m.put(www, "css", &memNode{typ: fim.TypeDir, mode: 0o755, uid: 33, gid: 33})
	m.put(www, "css/site.css", &memNode{typ: fim.TypeFile, data: []byte("body{}"), mode: 0o644, uid: 33, gid: 33})
	m.put(www, "current", &memNode{typ: fim.TypeSymlink, target: "lib", mode: 0o777, uid: 33, gid: 33})
	m.put(www, "uploads", &memNode{typ: fim.TypeDir, mode: 0o775, uid: 33, gid: 33})
	m.put(www, "config.php", &memNode{typ: fim.TypeFile, data: []byte("<?php $pw='s3cret';"), mode: 0o600, uid: 33, gid: 33})
}

// listOf builds the good list from the disk, as the manifest command does.
func listOf(t *testing.T, m *memFS, secret ...string) []byte {
	t.Helper()
	nodes, _ := m.Scan(www, 1000, MaxCopyBytes)
	var es []Entry
	for _, n := range nodes {
		if strings.HasPrefix(n.Path, "uploads/") {
			continue
		}
		e := Entry{Path: n.Path, Type: n.Type, Size: n.Size, Mode: n.Mode, UID: n.UID, GID: n.GID, SHA256: n.SHA256, Target: n.Target}
		for _, s := range secret {
			e.Secret = e.Secret || s == n.Path
		}
		es = append(es, e)
	}
	b, err := json.Marshal(List{V: 1, Source: "pipeline", Roots: []RootList{{Root: www, Entries: es}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type op struct {
	id   string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newOp(id string) op { pub, priv, _ := ed25519.GenerateKey(rand.Reader); return op{id, priv, pub} }

type henv struct {
	m     *memFS
	store memStore
	lists *memLists
	c     *Controller
	a, b  op
	seq   uint64
	now   time.Time
	list  string
}

func hsetup(t *testing.T) *henv {
	t.Helper()
	e := &henv{m: newMem(), store: memStore{}, lists: &memLists{remote: map[string][]byte{}, local: map[string][]byte{}}, a: newOp("ana"), b: newOp("bruno"), now: t0}
	site(e.m)
	eng := &Engine{FS: e.m, Store: e.store, Roots: []Root{{Path: www, Mutable: []string{"uploads"}}}}
	c, err := New(Policy{Host: "web-01", Operators: map[string]ed25519.PublicKey{"ana": e.a.pub, "bruno": e.b.pub}}, eng, e.lists, State{})
	if err != nil {
		t.Fatal(err)
	}
	e.c = c
	return e
}

func (e *henv) wire(cmd Command, signers ...op) []byte {
	if cmd.ID == "" {
		e.seq++
		cmd.ID, cmd.Seq = fmt.Sprintf("h-%d", e.seq), e.seq
	}
	if cmd.V == 0 {
		cmd.V = 1
	}
	if cmd.Cap == "" {
		cmd.Cap = Capability
	}
	if cmd.Host == "" {
		cmd.Host = "web-01"
	}
	if cmd.IssuedAt == "" {
		cmd.IssuedAt, cmd.ExpiresAt = e.now.Add(-time.Minute).Format(time.RFC3339), e.now.Add(10*time.Minute).Format(time.RFC3339)
	}
	body, _ := json.Marshal(cmd)
	w, _ := signed.Sign(body, signers[0].id, signers[0].priv)
	for _, s := range signers[1:] {
		w, _ = signed.AddSignature(w, s.id, s.priv)
	}
	return w
}

func (e *henv) do(cmd Command, signers ...op) Report {
	r, _ := e.c.Handle(e.wire(cmd, signers...), e.now)
	return r
}

// release publishes the current disk as the good list (the pipeline's notice).
func (e *henv) release(t *testing.T, secret ...string) {
	t.Helper()
	b := listOf(t, e.m, secret...)
	h := Hash(b)
	e.lists.remote[h] = b
	if r := e.do(Command{Action: ActionRelease, ListSHA256: h, Source: "pipeline", Reason: "release 1.2.3"}, e.a); r.Result != ResultOK {
		t.Fatalf("release: %+v", r)
	}
	e.list = h
}

func (e *henv) freeze(t *testing.T, acc ...Accepted) Report {
	t.Helper()
	sim := e.do(Command{Action: ActionSimulate, Posture: "paranoia", ListSHA256: e.list, Accept: acc}, e.a)
	if sim.Result != ResultOK {
		t.Fatalf("simulate: %+v", sim)
	}
	r := e.do(Command{Action: ActionFreeze, Posture: "paranoia", ListSHA256: e.list, PlanHash: sim.PlanHash, Accept: acc}, e.a)
	if r.Result != ResultOK {
		t.Fatalf("freeze: %+v", r)
	}
	return r
}

func TestParseListRefuses(t *testing.T) {
	good := Entry{Path: "a.php", Type: fim.TypeFile, Mode: 0o644, SHA256: sum([]byte("x"))}
	mk := func(es ...Entry) []byte {
		b, _ := json.Marshal(List{V: 1, Source: "operator", Roots: []RootList{{Root: www, Entries: es}}})
		return b
	}
	if _, err := ParseList(mk(good)); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"dot-dot":       mk(Entry{Path: "../etc/passwd", Type: fim.TypeFile, SHA256: good.SHA256}),
		"absolute":      mk(Entry{Path: "/etc/passwd", Type: fim.TypeFile, SHA256: good.SHA256}),
		"no hash":       mk(Entry{Path: "a.php", Type: fim.TypeFile}),
		"setuid+":       mk(Entry{Path: "a.php", Type: fim.TypeFile, SHA256: good.SHA256, Mode: 0o17777}),
		"no parent":     mk(Entry{Path: "lib/a.php", Type: fim.TypeFile, SHA256: good.SHA256}),
		"file parent":   mk(good, Entry{Path: "a.php/b", Type: fim.TypeFile, SHA256: good.SHA256}),
		"duplicate":     mk(good, good),
		"other type":    mk(Entry{Path: "p", Type: fim.TypeOther}),
		"link no tgt":   mk(Entry{Path: "l", Type: fim.TypeSymlink}),
		"unknown field": []byte(`{"v":1,"source":"operator","roots":[{"root":"/var/www/html","entries":[]}],"x":1}`),
		"bad source":    []byte(`{"v":1,"source":"me","roots":[{"root":"/var/www/html","entries":[]}]}`),
		"rel root":      []byte(`{"v":1,"source":"operator","roots":[{"root":"var/www","entries":[]}]}`),
		"backslash":     mk(Entry{Path: `a\..\b`, Type: fim.TypeFile, SHA256: good.SHA256}),
	} {
		if _, err := ParseList(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestCheckRoot (BK-N236): never /, a home or a system path; roots do not
// nest; the quarantine and the state live outside every root.
func TestCheckRoot(t *testing.T) {
	for _, bad := range []string{"/", "/etc", "/etc/nginx", "/home", "/home/ana", "/root/site", "/usr", "/usr/lib/cgi-bin", "/var", "/var/lib/app", "/tmp", "var/www", "/var/www/../etc"} {
		if CheckRoot(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for _, ok := range []string{"/var/www/html", "/srv/www", "/home/ana/public_html", "/usr/share/nginx/html", "/opt/app/public"} {
		if err := CheckRoot(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	r := []Root{{Path: "/var/www/html"}}
	if CheckLayout(r, "/var/www/html/q", "/var/lib/possessio-heal") == nil || CheckLayout(r, "/var/possessio-heal/q", "/var/www/html/s") == nil {
		t.Fatal("quarantine or state inside a root")
	}
	if CheckLayout(append(r, Root{Path: "/var/www/html/admin"}), "/var/q", "/var/s") == nil {
		t.Fatal("nested roots")
	}
	if CheckLayout([]Root{{Path: "/var/www/html", Mutable: []string{"../x"}}}, "/var/q", "/var/s") == nil {
		t.Fatal("mutable outside the root")
	}
	if err := CheckLayout(r, "/var/possessio-heal/quarantine", "/var/lib/possessio-heal"); err != nil {
		t.Fatal(err)
	}
}

// TestNT94FreezeHealsShellAndScript: frozen, a planted web shell goes to
// quarantine and an altered script is restored, both reported; mutable
// folders are left alone.
func TestNT94FreezeHealsShellAndScript(t *testing.T) {
	e := hsetup(t)
	e.release(t)
	e.freeze(t)
	e.m.put(www, "lib/x.php", &memNode{typ: fim.TypeFile, data: []byte(`<?php eval(base64_decode($_POST['c']));`), mode: 0o644, uid: 33, gid: 33})
	e.m.roots[www]["index.php"].data = []byte(`<?php system($_GET['c']); include 'lib/db.php';`)
	e.m.put(www, "uploads/photo.jpg", &memNode{typ: fim.TypeFile, data: []byte("jpg"), mode: 0o644, uid: 33, gid: 33})
	rep := e.c.Tick(e.now.Add(10 * time.Second))
	if rep == nil {
		t.Fatal("nothing reported")
	}
	got := map[string]string{}
	for _, ev := range rep.Events {
		got[ev.Path+" "+ev.Action] = ev.Result + " " + ev.Reason
	}
	if got["lib/x.php quarantine"] != "done not_in_list" || got["index.php quarantine"] != "done changed" || got["index.php restore"] != "done " {
		t.Fatalf("events %v", got)
	}
	if string(e.m.roots[www]["index.php"].data) != "<?php include 'lib/db.php';" || e.m.roots[www]["lib/x.php"] != nil {
		t.Fatal("not healed")
	}
	if e.m.roots[www]["uploads/photo.jpg"] == nil {
		t.Fatal("a mutable folder is never frozen (BK-N223)")
	}
	if e.c.Tick(e.now.Add(20*time.Second)) != nil {
		t.Fatal("a clean cycle reports nothing")
	}
	if st := e.c.State(); st.Quarantined != 2 || st.Restored != 1 {
		t.Fatalf("counters %+v", st)
	}
	for q, rec := range e.m.recs {
		if strings.Contains(q, "/") || rec.ListHash != e.list || rec.Root != www {
			t.Fatalf("record %s %+v", q, rec)
		}
	}
}

// TestNT95ShellBeforeFreeze: a shell planted before the freeze shows in
// the simulation with its indicators and is quarantined on apply.
func TestNT95ShellBeforeFreeze(t *testing.T) {
	e := hsetup(t)
	e.release(t)
	e.m.put(www, "css/c.php", &memNode{typ: fim.TypeFile, data: []byte(`<?php system($_REQUEST['x']);`), mode: 0o644, uid: 33, gid: 33})
	sim := e.do(Command{Action: ActionSimulate, Posture: "paranoia", ListSHA256: e.list}, e.a)
	if sim.Result != ResultOK || len(sim.Plan.Diffs) != 1 {
		t.Fatalf("simulate: %+v", sim)
	}
	d := sim.Plan.Diffs[0]
	if d.Path != "css/c.php" || d.Change != ChangeAdded || !d.Executable || len(d.Indicators) == 0 || d.Action != ActQuarantine {
		t.Fatalf("diff %+v", d)
	}
	r := e.do(Command{Action: ActionFreeze, Posture: "paranoia", ListSHA256: e.list, PlanHash: sim.PlanHash}, e.a)
	if r.Result != ResultOK || e.m.roots[www]["css/c.php"] != nil {
		t.Fatalf("freeze: %+v", r)
	}
}

// TestAcceptedForThisFreeze (BK-N231): a new file the operator marks as
// legitimate stays, joins the list for this freeze and is restored if
// changed later; one whose content changed since the simulation refuses.
func TestAcceptedForThisFreeze(t *testing.T) {
	e := hsetup(t)
	e.release(t)
	hot := []byte("<?php echo 'hotfix';")
	e.m.put(www, "hotfix.php", &memNode{typ: fim.TypeFile, data: hot, mode: 0o644, uid: 33, gid: 33})
	acc := Accepted{Root: www, Path: "hotfix.php", SHA256: sum(hot)}
	e.freeze(t, acc)
	if e.m.roots[www]["hotfix.php"] == nil {
		t.Fatal("accepted file quarantined")
	}
	e.m.roots[www]["hotfix.php"].data = []byte("<?php evil();")
	e.c.Tick(e.now.Add(10 * time.Second))
	if string(e.m.roots[www]["hotfix.php"].data) != string(hot) {
		t.Fatal("accepted file not restored")
	}
	e2 := hsetup(t)
	e2.release(t)
	e2.m.put(www, "hotfix.php", &memNode{typ: fim.TypeFile, data: hot, mode: 0o644})
	if r := e2.do(Command{Action: ActionSimulate, Posture: "paranoia", ListSHA256: e2.list, Accept: []Accepted{{Root: www, Path: "hotfix.php", SHA256: sum([]byte("other"))}}}, e2.a); r.Reason != ReasonAccept {
		t.Fatalf("accept with another hash: %+v", r)
	}
}

// TestNT96LinkPlantedPointingOutside: a link planted in the root is
// quarantined as a link; nothing outside is touched; a listed link that
// was repointed is restored as a link.
func TestNT96LinkPlantedPointingOutside(t *testing.T) {
	e := hsetup(t)
	e.release(t)
	e.freeze(t)
	e.m.put(www, "lib/passwd", &memNode{typ: fim.TypeSymlink, target: "/etc/passwd", mode: 0o777, uid: 33, gid: 33})
	e.m.roots[www]["current"].target = "/etc"
	rep := e.c.Tick(e.now.Add(10 * time.Second))
	if rep == nil || e.m.roots[www]["lib/passwd"] != nil || e.m.roots[www]["current"].target != "lib" || e.m.roots[www]["current"].typ != fim.TypeSymlink {
		t.Fatalf("links: %+v", rep)
	}
	for q, n := range e.m.q {
		if strings.HasSuffix(q, "passwd") && (n.typ != fim.TypeSymlink || n.target != "/etc/passwd") {
			t.Fatal("quarantined as a link, target kept as evidence")
		}
	}
}

// TestNT97DeployDuringFreeze (BK-N241): without the notice the deploy is
// undone; with it, the new list is applied by a new freeze command.
func TestNT97DeployDuringFreeze(t *testing.T) {
	e := hsetup(t)
	e.release(t)
	e.freeze(t)
	v2 := []byte("<?php include 'lib/db.php'; // v2")
	e.m.roots[www]["index.php"].data = v2
	e.c.Tick(e.now.Add(10 * time.Second))
	if string(e.m.roots[www]["index.php"].data) == string(v2) {
		t.Fatal("deploy without notice must be undone")
	}
	e.m.roots[www]["index.php"].data = v2
	e.release(t) // the pipeline's notice for v2
	if e.c.State().FrozenList == e.list {
		t.Fatal("a running freeze keeps its list until a new freeze names the new one")
	}
	e.freeze(t)
	if e.c.State().FrozenList != e.list {
		t.Fatal("refreeze with the new list")
	}
	e.c.Tick(e.now.Add(20 * time.Second))
	if string(e.m.roots[www]["index.php"].data) != string(v2) {
		t.Fatal("deploy with notice must stay")
	}
}

// TestNT98ForgedExpiredReplayed and the signature rules of freeze and thaw.
func TestNT98ForgedExpiredReplayed(t *testing.T) {
	e := hsetup(t)
	e.release(t)
	mallory := newOp("ana") // same id, another key
	if r := e.do(Command{Action: ActionSimulate, Posture: "paranoia", ListSHA256: e.list}, mallory); r.Reason != ReasonBadSignature {
		t.Fatalf("forged: %+v", r)
	}
	old := Command{Action: ActionSimulate, Posture: "paranoia", ListSHA256: e.list,
		IssuedAt: e.now.Add(-20 * time.Minute).Format(time.RFC3339), ExpiresAt: e.now.Add(-10 * time.Minute).Format(time.RFC3339)}
	if r := e.do(old, e.a); r.Reason != ReasonExpired {
		t.Fatalf("expired: %+v", r)
	}
	w := e.wire(Command{Action: ActionSimulate, Posture: "paranoia", ListSHA256: e.list}, e.a)
	if r, _ := e.c.Handle(w, e.now); r.Result != ResultOK {
		t.Fatal(r)
	}
	if r, _ := e.c.Handle(w, e.now); r.Reason != ReasonReplay {
		t.Fatalf("replayed: %+v", r)
	}
	if r := e.do(Command{Action: ActionSimulate, Posture: "normal", ListSHA256: e.list}, e.a); r.Reason != ReasonNotParanoia {
		t.Fatalf("freeze only under paranoia (BK-N230): %+v", r)
	}
	if r := e.do(Command{Action: ActionSimulate, Posture: "paranoia", ListSHA256: sum([]byte("old"))}, e.a); r.Reason != ReasonOtherList {
		t.Fatalf("other list: %+v", r)
	}
	if r := e.do(Command{Action: ActionFreeze, Posture: "paranoia", ListSHA256: e.list, PlanHash: "00"}, e.a); r.Reason != ReasonNoPlan {
		t.Fatalf("freeze without plan: %+v", r)
	}
	if r := e.do(Command{Action: ActionThaw}, e.a, e.b); r.Reason != ReasonNotFrozen {
		t.Fatalf("thaw when not frozen: %+v", r)
	}
	e.freeze(t)
	if r := e.do(Command{Action: ActionThaw, Reason: "incident closed"}, e.a); r.Reason != ReasonSignatures || !e.c.State().Frozen {
		t.Fatalf("thaw with one (BK-N240): %+v", r)
	}
	if r := e.do(Command{Action: ActionThaw, Reason: "incident closed"}, e.a, e.a); r.Reason != ReasonSignatures {
		t.Fatalf("the same operator twice is one: %+v", r)
	}
	if r := e.do(Command{Action: ActionThaw, Reason: "incident closed"}, e.a, e.b); r.Result != ResultOK || e.c.State().Frozen {
		t.Fatalf("thaw with two: %+v", r)
	}
	if r := e.do(Command{Action: ActionRelease, ListSHA256: e.list, Source: "pipeline"}, e.a); r.Reason != ReasonMalformed {
		t.Fatalf("release without a reason: %+v", r)
	}
	other := e.wire(Command{Action: ActionSimulate, Posture: "paranoia", ListSHA256: e.list, Host: "web-02"}, e.a)
	if r, _ := e.c.Handle(other, e.now); r.Reason != ReasonOtherHost {
		t.Fatalf("other host: %+v", r)
	}
	fence := []byte(`{"v":1,"id":"f","host":"web-01","seq":99,"issued_at":"` + e.now.Format(time.RFC3339) + `","expires_at":"` + e.now.Add(time.Minute).Format(time.RFC3339) + `","action":"apply","rule":{"port":80,"proto":"tcp","allow":["10.0.0.5"]}}`)
	fw, _ := signed.Sign(fence, "ana", e.a.priv)
	if r, _ := e.c.Handle(fw, e.now); r.Reason != ReasonMalformed {
		t.Fatalf("a fence command is not a heal command: %+v", r)
	}
}

// TestReleaseChecksTheList: the bytes must hash to the signed value and
// cover the declared roots; only files matching the list are copied.
func TestReleaseChecksTheList(t *testing.T) {
	e := hsetup(t)
	b := listOf(t, e.m, "config.php")
	h := Hash(b)
	e.lists.remote[h] = append([]byte(" "), b...)
	if r := e.do(Command{Action: ActionRelease, ListSHA256: h, Source: "pipeline", Reason: "r"}, e.a); r.Reason != ReasonListInvalid {
		t.Fatalf("tampered bytes: %+v", r)
	}
	e.lists.remote[h] = b
	if r := e.do(Command{Action: ActionRelease, ListSHA256: h, Source: "operator", Reason: "r"}, e.a); r.Reason != ReasonListInvalid {
		t.Fatalf("source differs from the list: %+v", r)
	}
	if r := e.do(Command{Action: ActionRelease, ListSHA256: sum([]byte("none")), Source: "pipeline", Reason: "r"}, e.a); r.Reason != ReasonListFetch {
		t.Fatalf("missing: %+v", r)
	}
	e.m.roots[www]["lib/db.php"].data = []byte("<?php changed before the notice;")
	r := e.do(Command{Action: ActionRelease, ListSHA256: h, Source: "pipeline", Reason: "r"}, e.a)
	if r.Result != ResultOK || r.Copied != 2 || len(r.Mismatched) != 1 || r.Mismatched[0] != www+"/lib/db.php" {
		t.Fatalf("release: %+v", r)
	}
	if e.store.Has(sum([]byte("<?php $pw='s3cret';"))) {
		t.Fatal("a secret file is never copied (BK-N224)")
	}
	// Frozen, the secret file changed: quarantined, not restored.
	e.list = h
	e.m.roots[www]["lib/db.php"].data = []byte("<?php $db = 1;")
	e.freeze(t)
	e.m.roots[www]["config.php"].data = []byte("<?php $pw='leaked';")
	rep := e.c.Tick(e.now.Add(10 * time.Second))
	reasons := map[string]string{}
	for _, ev := range rep.Events {
		reasons[ev.Path+" "+ev.Action] = ev.Reason
	}
	if reasons["config.php quarantine"] != ReasonChanged || reasons["config.php restore"] != ReasonNoGoodCopy {
		t.Fatalf("secret: %v", reasons)
	}
}

// TestBudgetAndMetadataAndLocalThaw (ST-338, BK-N237, BK-N242).
func TestBudgetAndMetadataAndLocalThaw(t *testing.T) {
	e := hsetup(t)
	e.c.eng.Budget.MaxActions = 3
	e.release(t)
	e.freeze(t)
	for i := 0; i < 10; i++ {
		e.m.put(www, fmt.Sprintf("css/f%02d.php", i), &memNode{typ: fim.TypeFile, data: []byte("x"), mode: 0o644})
	}
	rep := e.c.Tick(e.now.Add(10 * time.Second))
	done, budget := 0, 0
	for _, ev := range rep.Events {
		switch {
		case ev.Result == ResultDone:
			done++
		case ev.Reason == ReasonBudget:
			budget++
		}
	}
	if done != 3 || budget != 7 {
		t.Fatalf("done %d budget %d", done, budget)
	}
	for i := 0; i < 3; i++ {
		e.c.Tick(e.now.Add(time.Duration(20+i) * time.Second))
	}
	e.m.roots[www]["lib/db.php"].mode = 0o666
	e.c.Tick(e.now.Add(time.Minute))
	if e.m.roots[www]["lib/db.php"].mode != 0o640 {
		t.Fatal("mode comes back from the list")
	}
	if r := e.c.LocalThaw(); r.Reason != ReasonBreakGlass || e.c.State().Frozen {
		t.Fatalf("local thaw: %+v", r)
	}
	if e.c.Tick(e.now.Add(2*time.Minute)) != nil {
		t.Fatal("thawed: no healing")
	}
}

// TestMutableExecutable (BK-N234): where the server executes code in a
// mutable folder, an executable that appears there is quarantined; other
// files there are left alone.
func TestMutableExecutable(t *testing.T) {
	e := hsetup(t)
	e.c.eng.Roots[0].MutableExecutable = true
	e.release(t)
	e.freeze(t)
	e.m.put(www, "uploads/shell.php", &memNode{typ: fim.TypeFile, data: []byte("<?php system($_GET[1]);"), mode: 0o644})
	e.m.put(www, "uploads/cat.png", &memNode{typ: fim.TypeFile, data: []byte("png"), mode: 0o644})
	rep := e.c.Tick(e.now.Add(10 * time.Second))
	if rep == nil || len(rep.Events) != 1 || rep.Events[0].Reason != ReasonMutableExecutable || e.m.roots[www]["uploads/cat.png"] == nil {
		t.Fatalf("%+v", rep)
	}
}

func TestNewRefusesOneOperator(t *testing.T) {
	a := newOp("ana")
	if _, err := New(Policy{Host: "h", Operators: map[string]ed25519.PublicKey{"ana": a.pub}}, &Engine{}, &memLists{}, State{}); err == nil {
		t.Fatal("one operator cannot thaw")
	}
	b := newOp("b")
	if _, err := New(Policy{Host: "h", Operators: map[string]ed25519.PublicKey{"ana": a.pub, "b": b.pub}, RequiredThaw: 1}, &Engine{}, &memLists{}, State{}); err == nil {
		t.Fatal("thaw with one signature")
	}
}

func TestQuarantineNameIsFlat(t *testing.T) {
	n := QuarantineName(t0, 7, www, "a/../../etc/.htpasswd\n")
	if strings.ContainsAny(n, "/\n") || strings.Contains(n, "..") {
		t.Fatalf("%q", n)
	}
}

// TestParseListHostilePaths: whatever path a list carries, an accepted list
// only holds clean relative paths (a stand-in for a Fuzz target until the
// CI's fuzz list takes the sensor module).
func TestParseListHostilePaths(t *testing.T) {
	for _, p := range []string{"a", "a/b", "..", "../a", "a/..", "a/../b", "/a", "a//b", "./a", "a/.", ".", "", "a\\..\\b", "a\x00b", "a\nb",
		"%2e%2e/a", "a/" + strings.Repeat("b", 5000), "…/a", "a/ ", " a"} {
		e := Entry{Path: p, Type: fim.TypeFile, SHA256: sum([]byte("x"))}
		b, _ := json.Marshal(List{V: 1, Source: "operator", Roots: []RootList{{Root: www, Entries: []Entry{e}}}})
		l, err := ParseList(b)
		if err != nil {
			continue
		}
		for _, r := range l.Roots {
			for _, e := range r.Entries {
				if !CleanRel(e.Path) || strings.Contains(e.Path, "..") && !strings.Contains(e.Path, "…") {
					t.Fatalf("unclean path accepted: %q", e.Path)
				}
			}
		}
	}
}

func (m *memFS) QuarantinedFiles() (map[string]string, error) {
	out := map[string]string{}
	for q, r := range m.recs {
		if r.Type == fim.TypeFile && r.SHA256 != "" {
			out[r.SHA256] = q
		}
	}
	return out, nil
}

func (m *memFS) ReadQuarantined(name string, max int64) ([]byte, error) {
	n := m.q[name]
	if n == nil || n.typ != fim.TypeFile || int64(len(n.data)) > max {
		return nil, errors.New("not there")
	}
	return n.data, nil
}

// TestNT97ReleaseAfterTheDeployWasUndone: during a freeze the cycle undoes
// a deploy before its release notice arrives; the notice then takes the
// content from the quarantine and the new freeze puts it back (found by
// test/heal.sh on a real host, where the cycle is faster than the poll).
func TestNT97ReleaseAfterTheDeployWasUndone(t *testing.T) {
	e := hsetup(t)
	e.release(t)
	e.freeze(t)
	v2 := []byte("<?php include 'lib/db.php'; // v2")
	e.m.roots[www]["index.php"].data = v2
	b := listOf(t, e.m) // the pipeline's manifest of the deploy
	e.c.Tick(e.now.Add(5 * time.Second))
	if string(e.m.roots[www]["index.php"].data) == string(v2) {
		t.Fatal("deploy without notice must be undone first")
	}
	h := Hash(b)
	e.lists.remote[h] = b
	r := e.do(Command{Action: ActionRelease, ListSHA256: h, Source: "pipeline", Reason: "release 2"}, e.a)
	if r.Result != ResultOK || len(r.Mismatched) != 0 || !e.store.Has(sum(v2)) {
		t.Fatalf("release: %+v", r)
	}
	e.list = h
	e.freeze(t)
	if n := e.m.roots[www]["index.php"]; n == nil || string(n.data) != string(v2) {
		t.Fatal("the released content must come back from the quarantine copy")
	}
}
