// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/strictjson"
)

func TestBuildsEveryFormatWithDistroNames(t *testing.T) {
	out := t.TempDir()
	bin := filepath.Join(t.TempDir(), "possessio-sensor")
	if err := os.WriteFile(bin, []byte("\x7fELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"--component", "sensor", "--version", "0.2.0", "--arch", "armv7", "--tier", "modern",
		"--bin", bin, "--packaging", "../../packaging", "--out", out, "--epoch", "1800000000"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("%d %s", code, stderr.String())
	}
	ents, _ := os.ReadDir(out)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	want := []string{
		"possessio-sensor-0.2.0-1.armv7hl.rpm",
		"possessio-sensor-0.2.0-modern-linux-armv7.tar.gz",
		"possessio-sensor-0.2.0-r1.armv7.apk",
		"possessio-sensor_0.2.0-1_armhf.deb",
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v", names)
	}
}

func TestLegacyTierIsEL6RPMAndTarOnly(t *testing.T) {
	out := t.TempDir()
	bin := filepath.Join(t.TempDir(), "possessio-fence")
	if err := os.WriteFile(bin, []byte("\x7fELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--component", "fence", "--version", "0.2.0", "--arch", "386", "--tier", "legacy-linux",
		"--bin", bin, "--packaging", "../../packaging", "--out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("%d %s", code, stderr.String())
	}
	ents, _ := os.ReadDir(out)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "possessio-fence-0.2.0-1.el6.i686.rpm,possessio-fence-0.2.0-legacy-linux-linux-386.tar.gz" {
		t.Fatalf("got %v", names)
	}
}

func TestSensorExampleConfigIsStrictlyValid(t *testing.T) {
	b, err := os.ReadFile("../../packaging/examples/sensor.json.example")
	if err != nil {
		t.Fatal(err)
	}
	var c agent.Config
	if err := strictjson.Decode(b, &c); err != nil {
		t.Fatal(err)
	}
}

func TestRefusesUnknownComponentAndArch(t *testing.T) {
	var o, e bytes.Buffer
	if run([]string{"--component", "x", "--version", "1", "--arch", "amd64", "--bin", "/x", "--out", t.TempDir()}, &o, &e) == 0 {
		t.Fatal("unknown component")
	}
	if run([]string{"--component", "sensor", "--version", "1", "--arch", "ppc64le", "--bin", "/x", "--out", t.TempDir()}, &o, &e) == 0 {
		t.Fatal("unknown arch")
	}
}

// The heal packages (S-0037) are built like the fence's: modern deb, rpm,
// apk and tar; the init files come from the packaging tree.
func TestHealPackages(t *testing.T) {
	out := t.TempDir()
	bin := filepath.Join(t.TempDir(), "possessio-heal")
	if err := os.WriteFile(bin, []byte("\x7fELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--component", "heal", "--version", "0.2.0", "--arch", "amd64", "--tier", "modern",
		"--bin", bin, "--packaging", "../../packaging", "--out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("%d %s", code, stderr.String())
	}
	ents, _ := os.ReadDir(out)
	if len(ents) != 4 {
		t.Fatalf("got %v", ents)
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "possessio-heal") {
			t.Fatalf("got %s", e.Name())
		}
	}
}
