// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

const labCA = `exec bash ../../deploy/hardening/mtls/lab-ca.sh "$OUT" --ca-only`

// BK-CR04, ST-1147: the banner starts 90 days before the internal CA expires, and only with a CA to read.
func TestInternalCABanner(t *testing.T) {
	for _, b := range []string{"bash", "openssl"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Fatalf("%s is required by this test: %v", b, err)
		}
	}
	dir := t.TempDir()
	c := exec.Command("bash", "-c", labCA) // the directory goes by the environment
	c.Env = append(os.Environ(), "POSSESSIO_CA_DAYS=3650", "OUT="+dir)
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	ca := filepath.Join(dir, "ca.crt")
	day := 24 * time.Hour
	end := time.Now().Add(3650 * day)
	for name, k := range map[string]struct {
		at   time.Time
		days int
	}{"91 days": {end.Add(-91*day - time.Hour), 91}, "90 days": {end.Add(-90*day - time.Hour), 90}, "over": {end.Add(day), 0}} {
		if d, ok := caDays(ca, k.at); !ok || d != k.days {
			t.Errorf("%s: %d %v", name, d, ok)
		}
	}
	for _, p := range []string{"", filepath.Join(dir, "none"), filepath.Join(dir, "ca.key")} {
		if _, ok := caDays(p, end); ok {
			t.Errorf("%q: answered without a certificate", p)
		}
	}
	// The console reads the days against its own clock, and the CAs above are made against the real one.
	r := newRigAt(t, "", time.Now())
	op := r.enroll(softauthn.New("localhost", origin), "operador")
	r.srv.cfg.InternalCA = ca
	if s := string(r.do("GET", "/api/session", nil, op, nil).body); strings.Contains(s, "internal_ca_days") {
		t.Fatalf("banner with ten years left: %s", s)
	}
	c = exec.Command("bash", "-c", labCA)
	c.Env = append(os.Environ(), "POSSESSIO_CA_DAYS=60", "OUT="+filepath.Join(dir, "short"))
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	r.srv.cfg.InternalCA = filepath.Join(dir, "short", "ca.crt")
	if s := string(r.do("GET", "/api/session", nil, op, nil).body); !strings.Contains(s, "internal_ca_days") {
		t.Fatalf("no banner with 60 days left: %s", s)
	}
}
