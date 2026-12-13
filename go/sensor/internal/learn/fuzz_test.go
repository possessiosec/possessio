// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"strings"
	"testing"
)

var fuzzSeeds = []string{
	`type=SYSCALL msg=audit(1733100000.123:4567): arch=c000003e syscall=59 success=yes exit=0 ppid=900 pid=901 uid=108 exe="/bin/dash" key="possessio_learn_exec"`,
	`type=EXECVE msg=audit(1733100000.123:4567): argc=3 a0="sh" a1="-c" a2=69642026206D7973716C202D7053656372657420`,
	`type=SOCKADDR msg=audit(1733100000.200:4568): saddr=020001BBC0A8010A0000000000000000`,
	`type=PATH msg=audit(1733100000.300:4569): item=0 name="/var/lib/jetty/webapps/ROOT/cmd.jsp" nametype=CREATE` + "\x1dUID=\"jetty\"",
	`Dec  2 10:00:00 web01 kernel: [ 12.3] audit: type=1400 audit(1733100000.400:4570): apparmor="ALLOWED" operation="exec" profile="possessio.shop" name="/bin/dash" pid=901 comm="java" requested_mask="x" denied_mask="x"`,
	`type=EOE msg=audit(1733100000.123:4567): `,
	`type= msg=audit(:): a="`,
}

// FuzzParseLine: no panic on any line, nothing read from a line over the cap,
// and every accessor bounded by the line it came from (BK-AP11, BK-AP12).
func FuzzParseLine(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, ok := ParseLine(s)
		if !ok {
			return
		}
		if len(s) > maxLine {
			t.Fatalf("line of %d bytes parsed", len(s))
		}
		if len(r.Fields) > len(s) {
			t.Fatalf("%d fields from %d bytes", len(r.Fields), len(s))
		}
		_ = r.Time()
		for k := range r.Fields {
			if v := r.Str(k); len(v) > len(s) {
				t.Fatalf("field %q decoded to %d bytes from a %d-byte line", k, len(v), len(s))
			}
			_ = r.Num(k)
		}
	})
}

// FuzzAssembleEvents: any sequence of lines assembles into bounded events and
// the observer reads them without panic, with bounded items and alerts
// (BK-AP12, BK-AP14, BK-AP20).
func FuzzAssembleEvents(f *testing.F) {
	f.Add(strings.Join(fuzzSeeds, "\n"))
	f.Add(fuzzSeeds[0] + "\n" + fuzzSeeds[1] + "\n" + fuzzSeeds[5] + "\n" + fuzzSeeds[4])
	f.Fuzz(func(t *testing.T, in string) {
		lines := strings.Split(in, "\n")
		if len(lines) > 512 {
			lines = lines[:512]
		}
		var a Assembler
		for _, l := range lines {
			if r, ok := ParseLine(l); ok {
				a.Add(r)
			}
		}
		evs := a.Flush()
		if len(evs) > len(lines) {
			t.Fatalf("%d events from %d lines", len(evs), len(lines))
		}
		o := &Observer{Subjects: []Subject{{Name: "shop", Exe: "/usr/bin/java", UID: 108, Writable: []string{"/tmp"}}},
			Parent: func(int) string { return "/usr/bin/java" }}
		for _, e := range evs {
			if len(e.Records) > maxRecordsPerEvent {
				t.Fatalf("event with %d records", len(e.Records))
			}
			for _, res := range o.Observe(e) {
				if len(res.Items) > 2*len(e.Records)+4 || len(res.Alerts) > len(e.Records)+2 {
					t.Fatalf("%d items, %d alerts from %d records", len(res.Items), len(res.Alerts), len(e.Records))
				}
				for _, al := range res.Alerts {
					if len(al.Argv) > 512+16 {
						t.Fatalf("argv of %d bytes", len(al.Argv))
					}
				}
			}
		}
	})
}
