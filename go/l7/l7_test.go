// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReferenceProfilesAreValidAndParanoiaOnlyTightens(t *testing.T) {
	n, p := Reference(Normal), Reference(Paranoia)
	if err := n.Validate(); err != nil {
		t.Fatalf("normal: %v", err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("paranoia: %v", err)
	}
	if err := CheckTightens(n, p); err != nil {
		t.Fatalf("reference paranoia must only tighten: %v", err)
	}
	if reflect.DeepEqual(n, p) {
		t.Fatal("paranoia must differ from normal")
	}
}

// BK-L7-21: every field of paranoia is at most the normal value; one looser field is refused, naming the field.
func TestCheckTightensRefusesAnyLooserField(t *testing.T) {
	n := Reference(Normal)
	for name, loosen := range map[string]func(*Profile){
		"Listener.PerSecond": func(p *Profile) { p.Listener.PerSecond = n.Listener.PerSecond + 1 },
		"PerIP.Burst":        func(p *Profile) { p.PerIP.Burst = n.PerIP.Burst + 1 },
		"PerCert.PerSecond":  func(p *Profile) { p.PerCert.PerSecond = n.PerCert.PerSecond + 1 },
		"Sensitive.Burst":    func(p *Profile) { p.Sensitive.Burst = n.Sensitive.Burst + 1 },
		"Unknown.PerSecond":  func(p *Profile) { p.Unknown.PerSecond = n.Unknown.PerSecond + 1 },
		"PerDevice.Burst":    func(p *Profile) { p.PerDevice.Burst = n.PerDevice.Burst + 1 },
		"Backend.MaxPending": func(p *Profile) { p.Backend.MaxPendingRequests = n.Backend.MaxPendingRequests + 1 },
		"Backend.MaxRetries": func(p *Profile) { p.Backend.MaxRetries = n.Backend.MaxRetries + 1 },
	} {
		p := Reference(Paranoia)
		loosen(&p)
		err := CheckTightens(n, p)
		if err == nil {
			t.Errorf("%s: looser paranoia accepted", name)
			continue
		}
		field := strings.Split(name, ".")[0]
		if !strings.Contains(err.Error(), field) {
			t.Errorf("%s: error does not name the field: %v", name, err)
		}
	}
}

func TestValidateRefusesEmptyOrInvertedBuckets(t *testing.T) {
	for name, bad := range map[string]func(*Profile){
		"zero per second":      func(p *Profile) { p.PerIP.PerSecond = 0 },
		"burst below fill":     func(p *Profile) { p.PerCert.Burst = p.PerCert.PerSecond - 1 },
		"zero listener":        func(p *Profile) { p.Listener = Bucket{} },
		"zero max requests":    func(p *Profile) { p.Backend.MaxRequests = 0 },
		"zero max connections": func(p *Profile) { p.Backend.MaxConnections = 0 },
		"zero pending":         func(p *Profile) { p.Backend.MaxPendingRequests = 0 },
		"ip above listener":    func(p *Profile) { p.PerIP.PerSecond = p.Listener.PerSecond + 1; p.PerIP.Burst = p.Listener.Burst + 1 },
	} {
		p := Reference(Normal)
		bad(&p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// BK-L7-20: the posture comes only from the signed bundle, as one of two exact words.
func TestParsePostureAcceptsOnlyTheTwoExactWords(t *testing.T) {
	for _, ok := range []string{"normal", "paranoia"} {
		if p, err := ParsePosture(ok); err != nil || string(p) != ok {
			t.Errorf("%q: %v %v", ok, p, err)
		}
	}
	for _, bad := range []string{"", "Paranoia", " normal", "paranoid", "off", "attack"} {
		if _, err := ParsePosture(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// BK-L7-22: the runtime layer switches the paranoia filters on and lowers the breakers; it never writes the key of the
// normal filters, so no runtime file can switch the normal limits off.
func TestRuntimeLayer(t *testing.T) {
	normal, err := Runtime(Normal, Reference(Paranoia))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(normal, map[string]string{ParanoiaKey: "0"}) {
		t.Fatalf("normal layer: %v", normal)
	}
	par, err := Runtime(Paranoia, Reference(Paranoia))
	if err != nil {
		t.Fatal(err)
	}
	p := Reference(Paranoia)
	want := map[string]string{
		ParanoiaKey: "100",
		"circuit_breakers.backend.default.max_connections":      u(p.Backend.MaxConnections),
		"circuit_breakers.backend.default.max_pending_requests": u(p.Backend.MaxPendingRequests),
		"circuit_breakers.backend.default.max_requests":         u(p.Backend.MaxRequests),
		"circuit_breakers.backend.default.max_retries":          u(p.Backend.MaxRetries),
	}
	if !reflect.DeepEqual(par, want) {
		t.Fatalf("paranoia layer:\n got %v\nwant %v", par, want)
	}
	for _, l := range []map[string]string{normal, par} {
		if _, ok := l[NormalKey]; ok {
			t.Fatal("the runtime layer must never write the normal filters' key")
		}
	}
	loose := Reference(Paranoia)
	loose.Backend.MaxRequests = Reference(Normal).Backend.MaxRequests + 1
	if _, err := Runtime(Paranoia, loose); err == nil {
		t.Fatal("a paranoia profile looser than normal must be refused")
	}
	if _, err := Runtime(Posture("off"), Reference(Paranoia)); err == nil {
		t.Fatal("unknown posture accepted")
	}
}

func TestWriteRuntimeSwapsTheLayerAtomically(t *testing.T) {
	root := t.TempDir()
	if err := WriteRuntime(root, Paranoia, Reference(Paranoia)); err != nil {
		t.Fatal(err)
	}
	// Abre a camada a cada leitura: a troca é atômica e current passa a apontar para outra pasta. os.Root prende a
	// leitura à camada (gosec G304).
	read := func(key string) (string, bool) {
		layer, err := os.OpenRoot(filepath.Join(root, "current", "envoy"))
		if err != nil {
			return "", false
		}
		defer func() { _ = layer.Close() }()
		raw, err := layer.ReadFile(filepath.FromSlash(strings.ReplaceAll(key, ".", "/")))
		return string(raw), err == nil
	}
	if v, ok := read(ParanoiaKey); !ok || v != "100" {
		t.Fatalf("paranoia key: %q %v", v, ok)
	}
	if _, ok := read("circuit_breakers.backend.default.max_requests"); !ok {
		t.Fatal("breaker key missing in paranoia")
	}
	if err := WriteRuntime(root, Normal, Reference(Paranoia)); err != nil {
		t.Fatal(err)
	}
	if v, ok := read(ParanoiaKey); !ok || v != "0" {
		t.Fatalf("after normal: %q %v", v, ok)
	}
	if _, ok := read("circuit_breakers.backend.default.max_requests"); ok {
		t.Fatal("leaving paranoia must drop the lowered breakers")
	}
	fi, err := os.Lstat(filepath.Join(root, "current"))
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("current must be a symlink: %v %v", fi, err)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) > 3 { // current + this version + the previous one
		t.Fatalf("old versions are not cleaned up: %d entries", len(entries))
	}
}

func TestRenderIsDeterministicAndOrdered(t *testing.T) {
	a, err := Render(Reference(Normal), Reference(Paranoia))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Render(Reference(Normal), Reference(Paranoia))
	if !reflect.DeepEqual(a, b) {
		t.Fatal("render is not deterministic")
	}
	for _, name := range BlockNames {
		if a[name] == "" {
			t.Fatalf("block %s is empty", name)
		}
	}
	pre := a["pre-auth"]
	if i, j, k := strings.Index(pre, "name: "+FilterIdentity), strings.Index(pre, "name: "+FilterLimit+"\n"),
		strings.Index(pre, "name: "+FilterLimitParanoia+"\n"); !(i >= 0 && i < j && j < k) {
		t.Fatalf("pre-auth order identity < limit < paranoia: %d %d %d", i, j, k)
	}
	if !strings.Contains(pre, "runtime_key: "+NormalKey) || !strings.Contains(pre, "runtime_key: "+ParanoiaKey) {
		t.Fatal("filters must be switched by their runtime keys")
	}
	if strings.Count(a["post-auth"], "stage: 1") != 2 {
		t.Fatal("post-auth filters read stage 1 descriptors")
	}
	if _, err := Render(Reference(Paranoia), Reference(Normal)); err == nil {
		t.Fatal("render must refuse a paranoia looser than normal")
	}
}

func TestReplaceBlocksRewritesOnlyMarkedRegions(t *testing.T) {
	blocks := map[string]string{"x": "  new: 1\n"}
	in := "a: 0\n  # possessio-l7:begin x\n  old: 1\n  # possessio-l7:end x\nb: 2\n"
	out, err := ReplaceBlocks(in, blocks)
	if err != nil {
		t.Fatal(err)
	}
	if out != "a: 0\n  # possessio-l7:begin x\n  new: 1\n  # possessio-l7:end x\nb: 2\n" {
		t.Fatalf("got:\n%s", out)
	}
	if _, err := ReplaceBlocks("  # possessio-l7:begin x\n", blocks); err == nil {
		t.Fatal("unterminated block accepted")
	}
	if _, err := ReplaceBlocks("  # possessio-l7:begin y\n  # possessio-l7:end y\n", blocks); err == nil {
		t.Fatal("unknown block accepted")
	}
}

func u(v uint32) string { return itoa(v) }
