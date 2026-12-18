// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package selfcheck holds the tests of BK-N16: the sensor and the fence are
// self-contained. They need no interpreter, runtime, shared library or other
// package on the host; the sensor never starts another program, and the
// fence starts only the host's own firewall tool.
package selfcheck

import (
	"debug/elf"
	"debug/pe"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func moduleRoot(t *testing.T) string {
	wd, _ := os.Getwd()
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

// NT-42 (BK-N16), source half: only internal/fence/exec.go may start a
// process, and nothing uses cgo or plugins.
func TestNT42NoProcessNoCgo(t *testing.T) {
	root := moduleRoot(t)
	forbidden := map[string]bool{"C": true, "plugin": true, "os/exec": true}
	n := 0
	if err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		n++
		for _, im := range f.Imports {
			path, _ := strconv.Unquote(im.Path.Value)
			if !forbidden[path] {
				continue
			}
			if path == "os/exec" && filepath.ToSlash(rel) == "internal/fence/exec.go" {
				continue
			}
			t.Errorf("%s imports %s", rel, path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n < 30 {
		t.Fatalf("walked only %d files", n)
	}
}

type target struct{ goos, goarch, goarm string }

var targets = []target{
	{"linux", "amd64", ""}, {"linux", "386", ""}, {"linux", "arm64", ""}, {"linux", "arm", "7"},
	{"windows", "amd64", ""},
}

// Windows system DLLs present on every supported Windows Server.
var systemDLLs = map[string]bool{"kernel32.dll": true, "ws2_32.dll": true, "advapi32.dll": true, "iphlpapi.dll": true,
	"ntdll.dll": true, "winmm.dll": true, "userenv.dll": true, "bcryptprimitives.dll": true, "powrprof.dll": true,
	"crypt32.dll": true, "dnsapi.dll": true, "mswsock.dll": true, "secur32.dll": true, "netapi32.dll": true, "shell32.dll": true}

// NT-42 (BK-N16), binary half: every Linux binary (sensor, fence, heal, tracer) is a static ELF with no
// interpreter and no needed library; Windows binaries import only system
// DLLs.
// nt42Build devolve o go build de um dos comandos, com argumentos constantes.
func nt42Build(t *testing.T, cmd string) *exec.Cmd {
	switch cmd {
	case "possessio-sensor":
		return exec.Command("go", "build", "-trimpath", "-o", "nt42.bin", "possessio/sensor/cmd/possessio-sensor")
	case "possessio-fence":
		return exec.Command("go", "build", "-trimpath", "-o", "nt42.bin", "possessio/sensor/cmd/possessio-fence")
	case "possessio-heal":
		return exec.Command("go", "build", "-trimpath", "-o", "nt42.bin", "possessio/sensor/cmd/possessio-heal")
	case "possessio-tracer":
		return exec.Command("go", "build", "-trimpath", "-o", "nt42.bin", "possessio/sensor/cmd/possessio-tracer")
	}
	t.Fatalf("comando desconhecido: %s", cmd)
	return nil
}

func TestNT42StaticBinaries(t *testing.T) {
	if testing.Short() {
		t.Skip("builds fifteen binaries")
	}
	root := moduleRoot(t)
	out := t.TempDir()
	for _, tg := range targets {
		for _, cmd := range []string{"possessio-sensor", "possessio-fence", "possessio-heal", "possessio-tracer"} {
			// cada build roda numa pasta temporária com um go.work que usa o módulo; os argumentos são constantes
			// e o binário é lido depois em dir/nt42.bin
			dir := filepath.Join(out, cmd+"-"+tg.goos+"-"+tg.goarch)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "go.work"), []byte("go 1.20\n\nuse "+strconv.Quote(root)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(dir, "nt42.bin")
			b := nt42Build(t, cmd)
			b.Dir = dir
			b.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+tg.goos, "GOARCH="+tg.goarch, "GOARM="+tg.goarm, "GOFLAGS=")
			if o, err := b.CombinedOutput(); err != nil {
				t.Fatalf("%s %s/%s: %v\n%s", cmd, tg.goos, tg.goarch, err, o)
			}
			if tg.goos == "windows" {
				f, err := pe.Open(bin)
				if err != nil {
					t.Fatal(err)
				}
				libs, _ := f.ImportedLibraries()
				syms, _ := f.ImportedSymbols()
				for _, s := range syms {
					if i := strings.LastIndexByte(s, ':'); i >= 0 {
						libs = append(libs, s[i+1:])
					}
				}
				for _, l := range libs {
					if !systemDLLs[strings.ToLower(l)] {
						t.Errorf("%s windows imports %s", cmd, l)
					}
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				continue
			}
			f, err := elf.Open(bin)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range f.Progs {
				if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
					t.Errorf("%s %s: dynamic program header %v", cmd, tg.goarch, p.Type)
				}
			}
			if libs, _ := f.ImportedLibraries(); len(libs) > 0 {
				t.Errorf("%s %s needs %v", cmd, tg.goarch, libs)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
