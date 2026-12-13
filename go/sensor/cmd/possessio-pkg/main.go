// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-pkg turns a built sensor or fence binary into deb, rpm,
// apk and tar.gz packages (BK-N17). Build-time only; it never ships.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"possessio/sensor/internal/cli"
	"possessio/sensor/internal/pkg"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

type component struct {
	name, binDst, summary, desc string
	files                       []pkg.File // read from the packaging directory: Body holds the source path
	post, pre                   string
}

var components = map[string]component{
	"sensor": {
		name: "possessio-sensor", binDst: "/usr/bin/possessio-sensor",
		summary: "Possessio read-only host sensor",
		desc:    "Read-only sensor for legacy web servers: file integrity, logs, web code\nindicators and gate bypass detection. Self-contained static binary.",
		files: []pkg.File{
			{Dst: "/etc/possessio-sensor/sensor.json.example", Mode: 0o640, Body: []byte("examples/sensor.json.example"), Config: true},
			{Dst: "/lib/systemd/system/possessio-sensor.service", Mode: 0o644, Body: []byte("systemd/possessio-sensor.service")},
			{Dst: "/etc/init.d/possessio-sensor", Mode: 0o755, Body: []byte("sysv/possessio-sensor")},
		},
		post: "scripts/sensor-postinst.sh", pre: "scripts/sensor-prerm.sh",
	},
	"fence": {
		name: "possessio-fence", binDst: "/usr/sbin/possessio-fence",
		summary: "Possessio fence: firewall rule ordered by signed commands",
		desc:    "Optional, privileged companion of the sensor. Keeps one firewall rule per\napplication port so that only the gate gets in. Self-contained static binary.",
		files: []pkg.File{
			{Dst: "/etc/possessio-fence/fence.json.example", Mode: 0o600, Body: []byte("examples/fence.json.example"), Config: true},
			{Dst: "/lib/systemd/system/possessio-fence.service", Mode: 0o644, Body: []byte("systemd/possessio-fence.service")},
			{Dst: "/etc/init.d/possessio-fence", Mode: 0o755, Body: []byte("sysv/possessio-fence")},
		},
		post: "scripts/fence-postinst.sh", pre: "scripts/fence-prerm.sh",
	},
	"heal": {
		name: "possessio-heal", binDst: "/usr/sbin/possessio-heal",
		summary: "Possessio heal: web root that heals while frozen",
		desc:    "Optional, privileged healer of the declared web roots (S-0037). Under a\nsigned freeze it quarantines what is not in the good list and restores\nwhat changed. Self-contained static binary.",
		files: []pkg.File{
			{Dst: "/etc/possessio-heal/heal.json.example", Mode: 0o600, Body: []byte("examples/heal.json.example"), Config: true},
			{Dst: "/lib/systemd/system/possessio-heal.service", Mode: 0o644, Body: []byte("systemd/possessio-heal.service")},
			{Dst: "/etc/init.d/possessio-heal", Mode: 0o755, Body: []byte("sysv/possessio-heal")},
		},
		post: "scripts/heal-postinst.sh", pre: "scripts/heal-prerm.sh",
	},
	"tracer": {
		name: "possessio-tracer", binDst: "/usr/sbin/possessio-tracer",
		summary: "Possessio tracer: learning of the application profile",
		desc:    "Optional, privileged learning mode of the sensor (S-0051). Puts the\napplication runtime in an AppArmor profile in complain mode, adds auditd\nrules, reports what it does and applies the enforce profile an\nadministrator brings from the console. Self-contained static binary.",
		files: []pkg.File{
			{Dst: "/etc/possessio-tracer/tracer.json.example", Mode: 0o600, Body: []byte("examples/tracer.json.example"), Config: true},
			{Dst: "/lib/systemd/system/possessio-tracer.service", Mode: 0o644, Body: []byte("systemd/possessio-tracer.service")},
			{Dst: "/etc/init.d/possessio-tracer", Mode: 0o755, Body: []byte("sysv/possessio-tracer")},
		},
		post: "scripts/tracer-postinst.sh", pre: "scripts/tracer-prerm.sh",
	},
}

// read reads rel (slash-separated, relative) from the -dir tree. os.DirFS refuses absolute names and "..", so a
// file list entry can never pull a file from outside the tree into a package.
func read(dir, rel string) ([]byte, error) {
	return fs.ReadFile(os.DirFS(dir), rel)
}

// withFormat marks a script with the package format, so the removal script
// can tell a removal from an upgrade the way each package manager says it.
func withFormat(script []byte, format string) string {
	s := string(script)
	if i := strings.IndexByte(s, '\n'); i >= 0 && strings.HasPrefix(s, "#!") {
		return s[:i+1] + "PKGFMT=" + format + "\n" + s[i+1:]
	}
	return "PKGFMT=" + format + "\n" + s
}

func run(args []string, stdout, stderr io.Writer) (code int) {
	cout := cli.New(stdout)
	cerr := cli.New(stderr)
	defer func() { code = cli.Exit(code, cout, cerr) }() // saída que falhou não passa por lida
	fs := flag.NewFlagSet("possessio-pkg", flag.ContinueOnError)
	fs.SetOutput(stderr)
	comp := fs.String("component", "", "sensor, fence, heal or tracer")
	version := fs.String("version", "", "version")
	release := fs.String("release", "1", "package release")
	arch := fs.String("arch", "", "amd64, 386, arm64 or armv7")
	tier := fs.String("tier", "modern", "modern or legacy-linux")
	bin := fs.String("bin", "", "built binary")
	dir := fs.String("packaging", "packaging", "packaging directory")
	out := fs.String("out", "dist", "output directory")
	epoch := fs.Int64("epoch", 0, "timestamp of every entry (default SOURCE_DATE_EPOCH or 0)")
	if fs.Parse(args) != nil {
		return 2
	}
	c, ok := components[*comp]
	if !ok || *version == "" || *bin == "" || (*tier != "modern" && *tier != "legacy-linux") {
		cerr.Println("usage: possessio-pkg --component sensor|fence|heal|tracer --version V --arch A --bin FILE [--tier modern|legacy-linux]")
		return 2
	}
	if _, err := pkg.ArchOf(*arch); err != nil {
		cerr.Println(err)
		return 2
	}
	t := *epoch
	if t == 0 {
		t, _ = strconv.ParseInt(os.Getenv("SOURCE_DATE_EPOCH"), 10, 64)
	}
	body, err := os.ReadFile(*bin)
	if err != nil {
		cerr.Println(err)
		return 1
	}
	files := []pkg.File{{Dst: c.binDst, Mode: 0o755, Body: body}}
	for _, f := range c.files {
		if !f.Dir {
			b, err := read(*dir, string(f.Body))
			if err != nil {
				cerr.Println(err)
				return 1
			}
			f.Body = b
		}
		files = append(files, f)
	}
	post, err1 := read(*dir, c.post)
	pre, err2 := read(*dir, c.pre)
	if err1 != nil || err2 != nil {
		cerr.Println("install scripts missing")
		return 1
	}
	base := pkg.Spec{Name: c.name, Version: *version, Release: *release, Arch: *arch, Summary: c.summary, Description: c.desc,
		License: "AGPL-3.0-only", Maintainer: "Under Protection <opensource@underprotection.com.br>", URL: "https://possessiosec.com",
		Time: time.Unix(t, 0), Files: files}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		cerr.Println(err)
		return 1
	}
	a, _ := pkg.ArchOf(*arch)
	type job struct {
		format, file string
		write        func(io.Writer, pkg.Spec) error
		release      string
	}
	var jobs []job
	if *tier == "modern" {
		jobs = []job{
			{"deb", fmt.Sprintf("%s_%s-%s_%s.deb", c.name, *version, *release, a.Deb), pkg.Deb, *release},
			{"rpm", fmt.Sprintf("%s-%s-%s.%s.rpm", c.name, *version, *release, a.RPM), pkg.RPM, *release},
			{"apk", fmt.Sprintf("%s-%s-r%s.%s.apk", c.name, *version, *release, a.APK), pkg.APK, *release},
		}
	} else {
		// Kernel 2.6.32 hosts: EL6 and its rebuilds as rpm, anything else as tar.
		jobs = []job{{"rpm", fmt.Sprintf("%s-%s-%s.el6.%s.rpm", c.name, *version, *release, a.RPM), pkg.RPM, *release + ".el6"}}
	}
	jobs = append(jobs, job{"tar", fmt.Sprintf("%s-%s-%s-linux-%s.tar.gz", c.name, *version, *tier, *arch), pkg.Tar, *release})
	for _, j := range jobs {
		s := base
		s.Release = j.release
		s.PostInstall, s.PreRemove = withFormat(post, j.format), withFormat(pre, j.format)
		if j.format == "apk" {
			s.Files = append(append([]pkg.File(nil), files[:1]...), alpineFiles(files[1:], *dir, c, cerr)...)
		}
		var buf bytes.Buffer
		if err := j.write(&buf, s); err != nil {
			cerr.Println(err)
			return 1
		}
		p := filepath.Join(*out, j.file)
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil { // só o dono lê o artefato; a publicação copia o conteúdo
			cerr.Println(err)
			return 1
		}
		cout.Println(p)
	}
	return 0
}

// alpineFiles swaps the SysV script for the OpenRC one and drops the
// systemd unit, which Alpine does not use.
func alpineFiles(files []pkg.File, dir string, c component, cerr *cli.Console) []pkg.File {
	var out []pkg.File
	for _, f := range files {
		switch {
		case strings.HasPrefix(f.Dst, "/lib/systemd/"):
			continue
		case strings.HasPrefix(f.Dst, "/etc/init.d/"):
			b, err := read(dir, "openrc/"+c.name)
			if err != nil {
				cerr.Println(err)
				continue
			}
			f.Body = b
		}
		out = append(out, f)
	}
	return out
}
