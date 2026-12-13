// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var app = Subject{Name: "shop", Exe: "/usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java", UID: 108, Writable: []string{"/var/log/jetty", "/tmp", "/var/lib/jetty/uploads/"}}

func events(t *testing.T, lines ...string) []Event {
	t.Helper()
	var a Assembler
	for _, l := range lines {
		r, ok := ParseLine(l)
		if !ok {
			t.Fatalf("unreadable: %s", l)
		}
		a.Add(r)
	}
	return a.Flush()
}

func observe(o *Observer, evs []Event) ([]Item, []Alert) {
	var items []Item
	var alerts []Alert
	for _, e := range evs {
		for _, r := range o.Observe(e) {
			items = append(items, r.Items...)
			alerts = append(alerts, r.Alerts...)
		}
	}
	return items, alerts
}

// NT-126 (BK-AP12, BK-AP20, BK-AP13): a shell started by the runtime, seen by
// auditd, is an alert at once with its arguments redacted; the same shell
// started by cron for the account is learned, never alerted.
func TestNT126ShellByRuntimeIsAlert(t *testing.T) {
	cmd := hex.EncodeToString([]byte("mysql -pSegredo shop; id"))
	lines := []string{
		`type=SYSCALL msg=audit(1733100000.120:4567): arch=c000003e syscall=59 success=yes exit=0 a0=7f a1=7f a2=7f a3=0 items=2 ppid=2001 pid=2077 auid=4294967295 uid=108 gid=113 euid=108 suid=108 fsuid=108 egid=113 sgid=113 fsgid=113 tty=(none) ses=4294967295 comm="sh" exe="/bin/dash" key="possessio_learn_exec"`,
		`type=EXECVE msg=audit(1733100000.120:4567): argc=3 a0="sh" a1="-c" a2=` + cmd,
		`type=CWD msg=audit(1733100000.120:4567): cwd="/var/lib/jetty"`,
		`type=PATH msg=audit(1733100000.120:4567): item=0 name="/bin/sh" inode=12 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL`,
		`type=PROCTITLE msg=audit(1733100000.120:4567): proctitle=7368002D63`,
		`type=EOE msg=audit(1733100000.120:4567): `,
		`type=SYSCALL msg=audit(1733100060.000:4600): arch=c000003e syscall=59 success=yes exit=0 a0=7f a1=7f a2=7f a3=0 items=2 ppid=900 pid=2100 auid=108 uid=108 gid=113 euid=108 comm="sh" exe="/bin/dash" key="possessio_learn_exec"`,
		`type=EXECVE msg=audit(1733100060.000:4600): argc=3 a0="sh" a1="-c" a2="/opt/shop/bin/close-month"`,
	}
	o := &Observer{Subjects: []Subject{app}, Parent: func(pid int) string {
		return map[int]string{2001: app.Exe, 900: "/usr/sbin/cron"}[pid]
	}}
	items, alerts := observe(o, events(t, lines...))
	if len(alerts) != 1 || alerts[0].Kind != AlertShell || alerts[0].Exe != "/bin/dash" || alerts[0].Parent != app.Exe {
		t.Fatalf("alerts %+v", alerts)
	}
	if strings.Contains(alerts[0].Argv, "Segredo") || !strings.Contains(alerts[0].Argv, "-p[REDACTED]") {
		t.Fatalf("argv not redacted: %q", alerts[0].Argv)
	}
	if len(items) != 2 || items[0].Flag != FlagShell || items[0].Cat != CatExec {
		t.Fatalf("items %+v", items)
	}
}

// NT-127 (BK-AP11, BK-AP20): AppArmor in complain, read from kern.log with no
// auditd, attributes the exec to the subject by profile; child accesses under
// the null profile still belong to the subject.
func TestNT127AppArmorKernLog(t *testing.T) {
	lines := []string{
		`Dec  2 10:00:00 web01 kernel: [ 12.3] audit: type=1400 audit(1733100000.200:61): apparmor="ALLOWED" operation="exec" profile="possessio.shop" name="/bin/dash" pid=2077 comm="java" requested_mask="x" denied_mask="x" fsuid=108 ouid=0 target="possessio.shop//null-/bin/dash"`,
		`Dec  2 10:00:00 web01 kernel: [ 12.4] audit: type=1400 audit(1733100000.210:62): apparmor="ALLOWED" operation="open" profile="possessio.shop//null-/bin/dash" name="/etc/passwd" pid=2077 comm="sh" requested_mask="r" denied_mask="r" fsuid=108 ouid=0`,
		`Dec  2 10:00:01 web01 kernel: [ 12.5] audit: type=1400 audit(1733100001.000:63): apparmor="ALLOWED" operation="capable" profile="possessio.shop" pid=2001 comm="java" capability=10 capname="net_bind_service"`,
		`Dec  2 10:00:02 web01 kernel: [ 12.6] audit: type=1400 audit(1733100002.000:64): apparmor="ALLOWED" operation="create" profile="possessio.shop" pid=2001 comm="java" family="inet6" sock_type="stream" protocol=6 requested_mask="create" denied_mask="create"`,
		`Dec  2 10:00:03 web01 kernel: [ 12.7] audit: type=1400 audit(1733100003.000:65): apparmor="ALLOWED" operation="open" profile="other.profile" name="/etc/shadow" pid=1 comm="x" requested_mask="r" denied_mask="r" fsuid=0 ouid=0`,
	}
	items, alerts := observe(&Observer{Subjects: []Subject{app}}, events(t, lines...))
	if len(alerts) != 1 || alerts[0].Kind != AlertShell || alerts[0].Source != SourceAppArmor {
		t.Fatalf("alerts %+v", alerts)
	}
	got := map[string]string{}
	for _, it := range items {
		got[it.Cat+" "+it.Key] = it.Access
	}
	for _, want := range []string{"exec /bin/dash", "file /etc/passwd", "cap net_bind_service", "net inet6 stream"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if _, ok := got["file /etc/shadow"]; ok {
		t.Error("another profile's access was attributed to the subject")
	}
}

// NT-128 (BK-AP12, BK-AP22): writes outside the declared writable paths are
// flagged; a server page written there is an alert; outbound connects decode.
func TestNT128WritesAndConnects(t *testing.T) {
	lines := []string{
		`type=SYSCALL msg=audit(1733100100.000:700): arch=c000003e syscall=257 success=yes exit=5 a0=ffffff9c a1=7f a2=241 a3=1b6 items=2 ppid=1 pid=2001 uid=108 comm="java" exe="/usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java" key="possessio_learn_write"`,
		`type=CWD msg=audit(1733100100.000:700): cwd="/var/lib/jetty"`,
		`type=PATH msg=audit(1733100100.000:700): item=0 name="webapps/ROOT/" inode=1 nametype=PARENT`,
		`type=PATH msg=audit(1733100100.000:700): item=1 name="webapps/ROOT/cmd.jsp" inode=2 nametype=CREATE`,
		`type=SYSCALL msg=audit(1733100101.000:701): arch=c000003e syscall=257 success=yes exit=5 items=1 ppid=1 pid=2001 uid=108 comm="java" exe="/x" key="possessio_learn_write"`,
		`type=PATH msg=audit(1733100101.000:701): item=0 name="/var/log/jetty/2026_12_02.request.log" inode=3 nametype=NORMAL`,
		`type=SYSCALL msg=audit(1733100102.000:702): arch=c000003e syscall=42 success=no exit=-115 items=0 ppid=1 pid=2001 uid=108 comm="java" exe="/x" key="possessio_learn_net"`,
		`type=SOCKADDR msg=audit(1733100102.000:702): saddr=02001538C0A8000A0000000000000000`,
		`type=SYSCALL msg=audit(1733100103.000:703): arch=c000003e syscall=42 success=yes exit=0 items=0 ppid=1 pid=2001 uid=108 comm="java" exe="/x" key="possessio_learn_net"`,
		`type=SOCKADDR msg=audit(1733100103.000:703): saddr=0A0001BB00000000200148600000000000000000000088880000000000000000`,
	}
	items, alerts := observe(&Observer{Subjects: []Subject{app}}, events(t, lines...))
	if len(alerts) != 1 || alerts[0].Kind != AlertExecWritten || alerts[0].Path != "/var/lib/jetty/webapps/ROOT/cmd.jsp" {
		t.Fatalf("alerts %+v", alerts)
	}
	keys := map[string]string{}
	for _, it := range items {
		keys[it.Key] = it.Flag
	}
	if keys["/var/log/jetty/2026_12_02.request.log"] != "" {
		t.Error("an expected log write was flagged")
	}
	if _, ok := keys["connect 192.168.0.10:5432"]; !ok {
		t.Errorf("connect in progress not decoded: %v", keys)
	}
	if _, ok := keys["connect [2001:4860::8888]:443"]; !ok {
		t.Errorf("IPv6 connect not decoded: %v", keys)
	}
}

// NT-129 (BK-AP14): the aggregator merges counters and access letters,
// caps new items and counts what it dropped.
func TestNT129Aggregator(t *testing.T) {
	a := Aggregator{Max: 2}
	a.Add(Result{Subject: "shop", Items: []Item{{Cat: CatFile, Key: "/a", Access: "r", Source: SourceAppArmor, First: 5, Last: 5, Count: 1}}})
	a.Add(Result{Subject: "shop", Items: []Item{{Cat: CatFile, Key: "/a", Access: "w", Source: SourceAppArmor, First: 3, Last: 9, Count: 2}}})
	a.Add(Result{Subject: "shop", Items: []Item{{Cat: CatFile, Key: "/b", Access: "r", Source: SourceAppArmor, Count: 1}, {Cat: CatFile, Key: "/c", Access: "r", Source: SourceAppArmor, Count: 1}}})
	b := a.Drain()
	if len(b) != 1 || len(b[0].Items) != 2 || b[0].Dropped != 1 {
		t.Fatalf("%+v", b)
	}
	if it := b[0].Items[0]; it.Key != "/a" || it.Access != "rw" || it.Count != 3 || it.First != 3 || it.Last != 9 {
		t.Fatalf("%+v", it)
	}
	if len(a.Drain()) != 0 {
		t.Fatal("drain did not start over")
	}
}

// NT-130 (BK-AP04, BK-AP05): rules per architecture by uid, never control
// lines; a host whose audit failure mode panics is refused.
func TestNT130AuditRules(t *testing.T) {
	r, err := AuditRules("amd64", []Subject{app})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-F arch=b64 -S execve -F uid=108 -k possessio_learn_exec", "-F arch=b32 -S socketcall -F a0=3", "-S openat -F a2&3"} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	for _, l := range strings.Split(r, "\n") {
		if strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "-a always,exit ") {
			t.Errorf("control line %q", l)
		}
	}
	arm, _ := AuditRules("arm64", []Subject{app})
	if strings.Contains(arm, " -S open ") || strings.Contains(arm, "creat") || strings.Contains(arm, "b32") {
		t.Errorf("arm64 has no open, creat or b32:\n%s", arm)
	}
	if _, err := AuditRules("amd64", []Subject{{Name: "root", Exe: "/bin/x", UID: 0}}); err == nil {
		t.Error("uid 0 accepted")
	}
	st, err := ParseAuditStatus("enabled 1\nfailure 2\npid 512\nrate_limit 0\nbacklog_limit 8192\nlost 0\nbacklog 0\n")
	if err != nil || st.Failure != 2 {
		t.Fatalf("%+v %v", st, err)
	}
	if CheckAudit(st, false) == nil || CheckAudit(st, true) != nil {
		t.Error("failure 2 not refused without the flag")
	}
	old, _ := ParseAuditStatus("AUDIT_STATUS: enabled=2 flag=1 pid=600 rate_limit=0 backlog_limit=320 lost=0 backlog=0")
	if CheckAudit(old, true) == nil {
		t.Error("immutable rules accepted")
	}
}

// NT-131 (BK-AP03, BK-AP32): the learning profile is complain; an enforce
// profile from the console is checked before it is applied.
func TestNT131Profiles(t *testing.T) {
	p, err := ComplainProfile(app, AttachPath)
	if err != nil || !strings.Contains(p, "profile possessio.shop "+app.Exe+" flags=(complain) {") {
		t.Fatalf("%v\n%s", err, p)
	}
	u, _ := ComplainProfile(app, AttachUnit)
	if strings.Contains(u, app.Exe+" flags") {
		t.Fatal("unit mode attaches by path")
	}
	good := "#include <tunables/global>\nprofile possessio.shop " + app.Exe + " {\n  #include <abstractions/base>\n  capability net_bind_service,\n  network inet stream,\n  /opt/shop/** r,\n  /usr/bin/convert ix,\n  /var/log/jetty/* w,\n  audit deny /bin/dash x,\n}\n"
	if err := CheckEnforceProfile(app, AttachPath, good); err != nil {
		t.Fatal(err)
	}
	// a subject attached by its unit (a shared runtime) refuses a profile
	// that would attach by path and confine every service of that runtime
	if CheckEnforceProfile(app, AttachUnit, good) == nil {
		t.Fatal("path attachment accepted for a unit subject")
	}
	if err := CheckEnforceProfile(app, AttachUnit, strings.Replace(good, " "+app.Exe+" {", " {", 1)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"complain":   strings.Replace(good, " {\n", " flags=(complain) {\n", 1),
		"other":      good + "profile evil /bin/x {\n}\n",
		"px":         strings.Replace(good, "/usr/bin/convert ix", "/usr/bin/convert Px", 1),
		"unconfined": strings.Replace(good, "/usr/bin/convert ix", "/usr/bin/convert ux", 1),
		"include":    strings.Replace(good, "<abstractions/base>", "\"/tmp/evil\"", 1),
		"transition": strings.Replace(good, "/usr/bin/convert ix", "/usr/bin/convert px -> unconfined", 1),
		"other exe":  strings.Replace(good, app.Exe+" {", "/usr/bin/** {", 1),
		// a profile edited by hand that allows everything (BK-AP32)
		"all caps":    strings.Replace(good, "capability net_bind_service,", "capability,", 1),
		"all network": strings.Replace(good, "network inet stream,", "network,", 1),
		"all files":   strings.Replace(good, "/opt/shop/** r,", "/** rwk,", 1),
		"all files 2": strings.Replace(good, "/opt/shop/** r,", "/{,**} r,", 1),
		"file rule":   strings.Replace(good, "/opt/shop/** r,", "file,", 1),
		"owner all":   strings.Replace(good, "/opt/shop/** r,", "owner /** rw,", 1),
	} {
		if CheckEnforceProfile(app, AttachPath, bad) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// NT-132 (BK-AP06, BK-AP16): subject state from /proc labels, other accounts
// on the same runtime counted, crontab routines of the account read.
func TestNT132HostState(t *testing.T) {
	root := t.TempDir()
	mk := func(rel, s string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	proc := func(pid, uid, label string) {
		mk("proc/"+pid+"/status", "Name:\tjava\nPPid:\t1\nUid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\n")
		mk("proc/"+pid+"/attr/current", label)
		if err := os.Symlink(app.Exe, filepath.Join(root, "proc", pid, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	proc("2001", "108", "unconfined\n")
	proc("3001", "1000", "unconfined\n")
	h := Host{Root: root}
	if st := h.State(app); st.State != StatePendingRestart || st.Procs != 1 || st.OtherUID != 1 {
		t.Fatalf("%+v", st)
	}
	if err := os.WriteFile(filepath.Join(root, "proc/2001/attr/current"), []byte("possessio.shop (complain)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := h.State(app); st.State != StateLearning {
		t.Fatalf("%+v", st)
	}
	mk("etc/crontab", "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n0 3 1 * * jetty /opt/shop/bin/close-month --password=x\n")
	mk("var/spool/cron/crontabs/jetty", "# m h dom mon dow command\n@weekly /opt/shop/bin/reindex\n")
	rs := h.Routines("jetty")
	if len(rs) != 2 {
		t.Fatalf("%+v", rs)
	}
	for _, r := range rs {
		if strings.Contains(r.Command, "password=x") {
			t.Errorf("not redacted: %+v", r)
		}
	}
}

// NT-133 (BK-AP11): hostile or broken lines are refused, never guessed.
func TestNT133HostileLines(t *testing.T) {
	for _, l := range []string{"", "type=SYSCALL", "type=AVC msg=audit(abc): x=y", strings.Repeat("a", maxLine+1),
		`type=AVC msg=audit(1.2:3): apparmor="ALLOWED" operation="exec" profile="possessio.shop" name="relative"`} {
		if r, ok := ParseLine(l); ok {
			items, alerts := observe(&Observer{Subjects: []Subject{app}}, []Event{{Serial: r.Serial, Records: []Record{r}}})
			if len(items)+len(alerts) > 0 {
				t.Errorf("%q produced %v %v", l, items, alerts)
			}
		}
	}
	if Classify("/usr/bin/python3.6") != FlagInterpreter || Classify("/bin/bash") != FlagShell || Classify("/usr/bin/shred") != "" {
		t.Error("classes")
	}
}

// NT-142 (BK-AP32), tracer half: the profile the console builds for the
// reference learning passes the check the tracer runs before applying.
func TestNT142ConsoleProfileAccepted(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "console", "learnprofile", "testdata", "shop.profile"))
	if err != nil {
		t.Skip("console testdata not in this tree")
	}
	s := Subject{Name: "shop", Exe: "/usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java", UID: 108}
	if err := CheckEnforceProfile(s, AttachPath, string(b)); err != nil {
		t.Fatal(err)
	}
}
