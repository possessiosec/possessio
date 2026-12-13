// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"possessio/sensor/internal/cli"
	"possessio/sensor/internal/fence"
	"possessio/sensor/internal/shirudo"
	"possessio/sensor/internal/strictjson"
)

// Shirudo on the legacy server (shirudo-legacy.md, BK-SL01..BK-SL41): the
// profile learned from the Tetragon export becomes kernel containment, in
// observation first, in block after the promotion rules.

const shirudoUsage = `usage: possessio-tracer shirudo <command>
  probe                                        what the kernel offers: ebpf or fallback, and why
  generate --profile FILE --mode M --out DIR   write the policies and the ingress ruleset, without loading
  learn --profile FILE --events FILE           fold the Tetragon export into the profile (rewrites FILE)
  status --profile FILE --events FILE          would-be refusals and what still holds block back
  apply --profile FILE --mode observe          (root) load observation (never changes what the worker may do)
  apply --profile FILE --mode block [--events FILE] [--early --reason TEXT] [--accept-unseen-edge]
                                               (root) refuse; only when ready, or early with a reason
  rollback --subject S [--all]                 (root) block back to observation; --all removes everything
common: --state-dir DIR --policy-dir DIR --tetra PATH --tetra-server ADDR --nft PATH --iptables PATH --ip6tables PATH
`

// osFiles reaches every file through an os.Root opened on the file's own
// directory (state, policy, profile, output or /proc/net), so a name can never
// climb out of the directory the operator chose. Files are written 0600: the
// tracer, tetragon and nft all run as root and are the only readers.
type osFiles struct{}

// fileMode is the mode of everything the Shirudo writes (profile, state,
// policies, ingress ruleset).
const fileMode = 0o600

// inDir opens the directory of n as a root and returns the name inside it.
func inDir(n string) (*os.Root, string, error) {
	c := filepath.Clean(n)
	r, err := os.OpenRoot(filepath.Dir(c))
	if err != nil {
		return nil, "", err
	}
	return r, filepath.Base(c), nil
}

func (osFiles) ReadFile(n string) ([]byte, error) {
	r, name, err := inDir(n)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return r.ReadFile(name)
}

func (osFiles) Remove(n string) error {
	r, name, err := inDir(n)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return r.Remove(name)
}

func (osFiles) WriteFile(n string, b []byte) error {
	if err := mkdirAll(filepath.Dir(filepath.Clean(n))); err != nil {
		return err
	}
	r, name, err := inDir(n)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	tmp := name + ".tmp"
	if err := r.WriteFile(tmp, b, fileMode); err != nil {
		return err
	}
	return r.Rename(tmp, name)
}

func (osFiles) Exists(n string) bool { _, err := os.Stat(filepath.Clean(n)); return err == nil }

// mkdirAll creates dir (0750) through a root opened on its nearest existing
// ancestor, so the creation stays under that ancestor.
func mkdirAll(dir string) error {
	dir = filepath.Clean(dir)
	base := dir
	r, err := os.OpenRoot(base)
	for err != nil {
		up := filepath.Dir(base)
		if up == base {
			return err
		}
		base = up
		r, err = os.OpenRoot(base)
	}
	defer func() { _ = r.Close() }()
	rel, err := filepath.Rel(base, dir)
	if err != nil || rel == "." {
		return err
	}
	return r.MkdirAll(rel, 0o750)
}

// openFile opens n for reading through the root of its directory.
func openFile(n string) (*os.File, error) {
	r, name, err := inDir(n)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return r.Open(name)
}

var tetragonPaths = []string{"/usr/bin/tetragon", "/usr/local/bin/tetragon", "/var/run/tetragon/tetragon.sock"}

func firstExisting(paths ...string) string {
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

func readProfile(path string) (*shirudo.Profile, error) {
	raw, err := (osFiles{}).ReadFile(path)
	if err != nil {
		return nil, err
	}
	return shirudo.Load(raw)
}

func lastWouldBlock(p *shirudo.Profile, events string, since time.Time) (int, time.Time, error) {
	if events == "" {
		return 0, time.Time{}, nil
	}
	f, err := openFile(events)
	if err != nil {
		return 0, time.Time{}, err
	}
	evs, _, err := shirudo.ReadEvents(f, p.Subject, since)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, time.Time{}, err
	}
	n, last := 0, time.Time{}
	for _, ev := range evs {
		if ev.Mode == shirudo.ModeObserve && shirudo.WouldBlock(p, ev) {
			n++
			if ev.Time.After(last) {
				last = ev.Time
			}
		}
	}
	return n, last, nil
}

func runShirudo(args []string, stdout, stderr io.Writer, e env) int {
	cout, cerr := cli.New(stdout), cli.New(stderr)
	if len(args) == 0 {
		cerr.Print(shirudoUsage)
		return 2
	}
	fs := flag.NewFlagSet("shirudo "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "", "profile file")
	subject := fs.String("subject", "", "subject")
	mode := fs.String("mode", "", "observe or block")
	out := fs.String("out", "", "output directory")
	events := fs.String("events", "", "Tetragon JSON export")
	early := fs.Bool("early", false, "block before readiness (recorded)")
	reason := fs.String("reason", "", "why (recorded)")
	unseen := fs.Bool("accept-unseen-edge", false, "block even if the edge was never seen connecting")
	all := fs.Bool("all", false, "remove every policy and the ingress lock")
	stateDir := fs.String("state-dir", "/var/lib/possessio-tracer/shirudo", "state directory")
	policyDir := fs.String("policy-dir", "/etc/tetragon/tetragon.tp.d", "Tetragon policy directory")
	tetra := fs.String("tetra", firstExisting("/usr/bin/tetra", "/usr/local/bin/tetra"), "tetra")
	server := fs.String("tetra-server", "unix:///var/run/tetragon/tetragon.sock", "Tetragon gRPC address")
	nft := fs.String("nft", firstExisting("/usr/sbin/nft", "/sbin/nft"), "nft")
	ipt := fs.String("iptables", "", "iptables, when there is no nft")
	ip6t := fs.String("ip6tables", "", "ip6tables, when there is no nft")
	if fs.Parse(args[1:]) != nil {
		cerr.Print(shirudoUsage)
		return 2
	}
	fail := func(err error) int { cerr.Println(err); return 1 }
	root := func() error {
		if runtime.GOOS != "linux" {
			return errors.New("possessio-tracer shirudo " + args[0] + " runs on Linux only")
		}
		if e.euid() != 0 {
			return errors.New("shirudo " + args[0] + " needs root")
		}
		return nil
	}
	host := func() shirudo.Host {
		var allowed []string
		for _, p := range []string{*tetra, *nft, *ipt, *ip6t} {
			if p != "" {
				allowed = append(allowed, p)
			}
		}
		tools := shirudo.Tools{NFT: *nft, IPTables: *ipt, IP6Tables: *ip6t}
		if *tetra != "" {
			tools.Tetra = []string{*tetra, "--server-address", *server}
		}
		return shirudo.Host{Run: fence.ExecRunner{Allowed: allowed, Timeout: 60 * time.Second}, Files: osFiles{},
			Tools: tools, PolicyDir: *policyDir, StateDir: *stateDir, Now: e.now}
	}
	probe := func() shirudo.Probe {
		p := shirudo.RunProbe(osFiles{}, tetragonPaths)
		if p.Level == shirudo.LevelEBPF && *tetra == "" {
			p.Level, p.Reasons = shirudo.LevelFallback, append(p.Reasons, "no_tetra_cli")
		}
		return p
	}

	switch args[0] {
	case "probe":
		p := probe()
		b, _ := strictjson.Marshal(p)
		cout.Printf("%s\n%s\n", b, p.Explain())
	case "generate":
		if *profile == "" || *mode == "" || *out == "" {
			cerr.Print(shirudoUsage)
			return 2
		}
		p, err := readProfile(*profile)
		if err != nil {
			return fail(err)
		}
		pr := shirudo.Probe{}
		if runtime.GOOS == "linux" {
			pr = probe()
		}
		set, err := shirudo.Generate(p, *mode, pr.Enforcement())
		if err != nil {
			return fail(err)
		}
		dir := filepath.Clean(*out)
		if err := mkdirAll(dir); err != nil {
			return fail(err)
		}
		outRoot, err := os.OpenRoot(dir)
		if err != nil {
			return fail(err)
		}
		defer func() { _ = outRoot.Close() }() // os arquivos gravados já foram fechados
		for _, pol := range set.Policies {
			if err := outRoot.WriteFile(pol.Name+".yaml", pol.YAML, fileMode); err != nil {
				return fail(err)
			}
		}
		if p.Ingress != nil {
			rs, err := shirudo.NFTRuleset(p.Subject, p.Ingress, *mode)
			if err != nil {
				return fail(err)
			}
			if err := outRoot.WriteFile("possessio-legado-"+p.Subject+"-ingress-"+*mode+".nft", []byte(rs), fileMode); err != nil {
				return fail(err)
			}
		}
		cout.Print(set.Summary())
	case "learn", "status":
		if *profile == "" || *events == "" {
			cerr.Print(shirudoUsage)
			return 2
		}
		p, err := readProfile(*profile)
		if err != nil {
			return fail(err)
		}
		h := host()
		st, err := h.LoadState(p.Subject)
		if err != nil {
			return fail(err)
		}
		since, _ := time.Parse(time.RFC3339, st.ObserveSince)
		f, err := openFile(*events)
		if err != nil {
			return fail(err)
		}
		evs, skipped, err := shirudo.ReadEvents(f, p.Subject, since)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail(err)
		}
		if args[0] == "learn" {
			res := shirudo.Learn(p, evs, e.now())
			raw, err := p.Marshal()
			if err != nil {
				return fail(err)
			}
			if err := (osFiles{}).WriteFile(*profile, raw); err != nil {
				return fail(err)
			}
			cout.Printf("events %d, skipped %d, would-be refusals %d\n", len(evs), skipped, res.WouldBlock)
			for _, a := range res.Added {
				cout.Printf("  added    %s\n", a)
			}
			for _, a := range res.NewFlagged {
				cout.Printf("  flagged  %s (a person decides; it never enters by itself)\n", a)
			}
			return 0
		}
		n, last, _ := lastWouldBlock(p, *events, since)
		lastNew, _ := time.Parse(time.RFC3339, p.LastNew)
		r := shirudo.Readiness{ObserveSince: since, LastWouldBlock: last, LastNew: lastNew, Routines: p.Routines, Now: e.now()}
		cout.Printf("subject %s mode %q level %q sha256 %s\n", p.Subject, st.Mode, st.Level, st.SHA256)
		cout.Printf("would-be refusals since observation started: %d\n", n)
		if miss := r.Missing(); len(miss) > 0 {
			for _, m := range miss {
				cout.Printf("  missing: %s\n", m)
			}
		} else {
			cout.Println("  ready for block")
		}
	case "apply":
		if err := root(); err != nil {
			return fail(err)
		}
		if *profile == "" || (*mode != shirudo.ModeObserve && *mode != shirudo.ModeBlock) {
			cerr.Print(shirudoUsage)
			return 2
		}
		p, err := readProfile(*profile)
		if err != nil {
			return fail(err)
		}
		h, pr := host(), probe()
		cout.Println(pr.Explain())
		st, err := h.LoadState(p.Subject)
		if err != nil {
			return fail(err)
		}
		since, _ := time.Parse(time.RFC3339, st.ObserveSince)
		_, last, err := lastWouldBlock(p, *events, since)
		if err != nil {
			return fail(err)
		}
		if *mode == shirudo.ModeBlock && *events == "" && !*early {
			return fail(errors.New("block needs --events to count the would-be refusals (or --early --reason)"))
		}
		set, next, err := h.Apply(p, pr, shirudo.ApplyOptions{Mode: *mode, Early: *early, Reason: *reason,
			AcceptUnseenEdge: *unseen, LastWouldBlock: last})
		if err != nil {
			return fail(err)
		}
		cout.Print(set.Summary())
		if next.Ingress != "" {
			cout.Printf("ingress lock (%s) on ports %v in %s\n", next.Ingress, next.Ports, next.Mode)
		}
		if next.Early {
			cout.Printf("EARLY block, before readiness: %s (recorded)\n", next.Reason)
		}
		cout.Printf("rollback: possessio-tracer shirudo rollback --subject %s\n", p.Subject)
	case "rollback":
		if err := root(); err != nil {
			return fail(err)
		}
		if *subject == "" {
			cerr.Print(shirudoUsage)
			return 2
		}
		next, err := host().Rollback(*subject, probe(), *all)
		if err != nil {
			return fail(err)
		}
		cout.Printf("subject %s: %q -> %q\n", *subject, next.Previous, next.Mode)
	default:
		cerr.Print(shirudoUsage)
		return 2
	}
	return 0
}
