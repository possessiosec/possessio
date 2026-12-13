// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package osupdates

import (
	"testing"
	"time"
)

// S-0053 BK-PB10: a system out of support gets the oldest supported release of its family and the one with the
// longest support; a system with more than a year of support left gets no advice.
func TestAdvise(t *testing.T) {
	for _, c := range []struct{ id, ver, min, best string }{
		{"ubuntu", "16.04", "ubuntu 24.04", "ubuntu 26.04"},
		{"ubuntu", "14.04", "ubuntu 24.04", "ubuntu 26.04"},
		{"ubuntu", "25.10", "ubuntu 24.04", "ubuntu 26.04"}, // not in the table (interim release): move to an LTS
		{"debian", "9", "debian 12", "debian 13"},
		{"centos", "7", "rocky 8", "rocky 10"}, // no CentOS left in support: the compatible successor
		{"centos", "6", "rocky 8", "rocky 10"},
		{"amzn", "2", "amzn 2023", "amzn 2023"},
		{"ubuntu", "24.04", "", ""},                      // supported until 2029: nothing to advise
		{"alpine", "3.21", "alpine 3.22", "alpine 3.23"}, // none with a year left: any in support
		{"slackware", "14", "", ""},
	} {
		min, best, _ := advise(c.id, c.ver, now)
		if min != c.min || best != c.best {
			t.Errorf("advise(%s %s) = %q, %q; want %q, %q", c.id, c.ver, min, best, c.min, c.best)
		}
	}
	// Ubuntu 22.04 ends in 2027-04: within a year of now (2026-11) it already gets advice, and not itself.
	if min, best, _ := advise("ubuntu", "22.04", now); min != "ubuntu 24.04" || best != "ubuntu 26.04" {
		t.Errorf("22.04 near its end: %q %q", min, best)
	}
	_ = time.Now
}

// S-0053 BK-PB09: Shirudo is read from files only; ready only with the BPF LSM, a TPM and the signed-loader
// keyring options on the command line.
func TestShirudo(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"16.04\"\n", 0)
	write(t, root, "sys/kernel/security/lsm", "lockdown,capability,yama,apparmor", 0)
	write(t, root, "proc/cmdline", "BOOT_IMAGE=/vmlinuz ro quiet", 0)
	r := Check(root, now)
	if r.Shirudo == nil || r.Shirudo.Present || r.Shirudo.Ready != "no" {
		t.Fatalf("plain host: %+v", r.Shirudo)
	}
	if r.Recommend != "ubuntu 26.04" || r.MinSupported != "ubuntu 24.04" || r.RecommendEOL == "" {
		t.Fatalf("advice for 16.04: %+v", r)
	}
	write(t, root, "usr/lib/systemd/system/shirudo-keepalive.service", "[Unit]\n", 0)
	write(t, root, "sys/kernel/security/lsm", "lockdown,capability,yama,apparmor,bpf", 0)
	write(t, root, "dev/tpmrm0", "", 0)
	write(t, root, "proc/cmdline", "ro bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1", 0)
	r = Check(root, now)
	if r.Shirudo == nil || !r.Shirudo.Present || r.Shirudo.Ready != "yes" || len(r.Shirudo.Evidence) != 1 {
		t.Fatalf("Shirudo host: %+v", r.Shirudo)
	}
	empty := t.TempDir()
	write(t, empty, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", 0)
	if r := Check(empty, now); r.Shirudo != nil || r.Recommend != "" {
		t.Fatalf("nothing readable and supported: %+v %+v", r.Shirudo, r)
	}
}
