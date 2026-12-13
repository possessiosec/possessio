// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package shirudo

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// Profiles of the four groups of the lab (nginx, PHP under Apache, Node, Ruby).
func groupProfiles() map[string]*Profile {
	in := func(port uint16) *Ingress {
		return &Ingress{Ports: []uint16{port}, Edge: []string{"172.30.0.2"}, Admin: []string{"10.9.0.0/24"}}
	}
	return map[string]*Profile{
		"nginx": {Format: Format, Subject: "nginx-rift", Class: "nginx", Workers: []string{"/usr/sbin/nginx"},
			WebRoots: []string{"/usr/share/nginx/html"}, Ingress: in(8080)},
		"php": {Format: Format, Subject: "php", Class: "httpd", Workers: []string{"/usr/sbin/apache2"},
			Exec: []string{"/usr/sbin/sendmail"}, WebRoots: []string{"/var/www/html"}, Egress: []string{"10.20.0.5"}, Ingress: in(80)},
		"node": {Format: Format, Subject: "node", Class: "node", Workers: []string{"/usr/local/bin/node"},
			WebRoots: []string{"/app"}, Egress: []string{"10.20.0.0/16"}, Ingress: in(3000)},
		"ruby": {Format: Format, Subject: "ruby", Class: "ruby", Workers: []string{"/usr/local/bin/ruby"},
			WebRoots: []string{"/app/public"}, Ingress: in(4567)},
	}
}

// BK-SL02, BK-SL06, BK-SL32, BK-SL33 (ST-751, ST-754)
func TestProfileValidation(t *testing.T) {
	ok := groupProfiles()["php"]
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(p *Profile){
		"format":           func(p *Profile) { p.Format = "x" },
		"subject":          func(p *Profile) { p.Subject = "Bad_Name" },
		"class":            func(p *Profile) { p.Class = "iis" },
		"worker of class":  func(p *Profile) { p.Workers = []string{"/usr/sbin/nginx"} },
		"relative worker":  func(p *Profile) { p.Workers = []string{"apache2"} },
		"quote in exec":    func(p *Profile) { p.Exec = []string{`/bin/a"b`} },
		"glob in exec":     func(p *Profile) { p.Exec = []string{"/usr/bin/*"} },
		"unclean path":     func(p *Profile) { p.Exec = []string{"/usr/bin/../bin/sh"} },
		"web root /":       func(p *Profile) { p.WebRoots = []string{"/"} },
		"wide egress":      func(p *Profile) { p.Egress = []string{"0.0.0.0/0"} },
		"ipv6 egress":      func(p *Profile) { p.Egress = []string{"2001:db8::1"} },
		"ssh port":         func(p *Profile) { p.Ingress.Ports = []uint16{22} },
		"no edge":          func(p *Profile) { p.Ingress.Edge = nil },
		"bad source":       func(p *Profile) { p.Ingress.Admin = []string{"10.0.0.0/33"} },
		"too many workers": func(p *Profile) { p.Workers = strings.Fields(strings.Repeat("/usr/sbin/apache2 ", MaxWorkers+1)) },
	}
	for name, mut := range cases {
		p := *groupProfiles()["php"]
		in := *p.Ingress
		p.Ingress = &in
		mut(&p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// BK-SL05 (ST-754)
func TestProfileStrictJSON(t *testing.T) {
	good := `{"format":"possessio-shirudo-legacy/1","subject":"s","class":"nginx","workers":["/usr/sbin/nginx"],"exec":null,"web_roots":null,"egress":null}`
	if _, err := Load([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"duplicate": strings.Replace(good, `"subject":"s"`, `"subject":"s","subject":"t"`, 1),
		"unknown":   strings.Replace(good, `"subject":"s"`, `"subject":"s","allow_all":true`, 1),
		"trailing":  good + "{}",
		"utf8":      strings.Replace(good, `"s"`, "\"s\xff\"", 1),
	} {
		if _, err := Load([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// BK-SL10, BK-SL11, BK-SL12, BK-SL13, BK-SL14, BK-SL15, BK-SL16, BK-SL17 (ST-746, ST-747, ST-748, ST-749)
func TestGenerateEveryGroup(t *testing.T) {
	enf := Enforcement{Override: map[string]bool{"sys_openat": true, "sys_renameat2": true, "sys_socket": true,
		"sys_connect": true, "sys_finit_module": true, "sys_init_module": true}}
	for g, p := range groupProfiles() {
		obs, err := Generate(p, ModeObserve, enf)
		if err != nil {
			t.Fatalf("%s: %v", g, err)
		}
		blk, err := Generate(p, ModeBlock, enf)
		if err != nil {
			t.Fatalf("%s: %v", g, err)
		}
		want := []string{ReasonEgress, ReasonExec, ReasonIngress, ReasonModule, ReasonSocket, ReasonWebWrite}
		if len(obs.Policies) != len(want) {
			t.Fatalf("%s: %d policies", g, len(obs.Policies))
		}
		for _, pol := range obs.Policies {
			y := string(pol.YAML)
			if !strings.HasPrefix(pol.Name, "possessio-legado-"+p.Subject+"-") || !strings.HasSuffix(pol.Name, "-observe") {
				t.Errorf("%s: name %s", g, pol.Name)
			}
			if strings.Contains(y, "Sigkill") || strings.Contains(y, "Override") {
				t.Errorf("%s: observation policy %s can change what the worker may do", g, pol.Name)
			}
			if !strings.Contains(y, "followChildren: true") || !strings.Contains(y, `"`+p.Workers[0]+`"`) {
				t.Errorf("%s: %s does not follow the worker's descendants", g, pol.Name)
			}
			if !strings.HasPrefix(y, fileHeader) {
				t.Errorf("%s: %s without the tracer's header", g, pol.Name)
			}
		}
		by := map[string]string{}
		for _, pol := range blk.Policies {
			by[pol.Reason] = string(pol.YAML)
		}
		// exec cannot fail at its hook: block kills the child about to run the program.
		if !strings.Contains(by[ReasonExec], "action: Sigkill") || strings.Contains(by[ReasonExec], "Override") {
			t.Errorf("%s: exec in block: %s", g, by[ReasonExec])
		}
		ww := by[ReasonWebWrite]
		if !strings.Contains(ww, `"sys_openat"`) || !strings.Contains(ww, `"sys_renameat2"`) || !strings.Contains(ww, `- "67"`) ||
			strings.Count(ww, "action: Override") != 2 || strings.Contains(ww, "Sigkill") ||
			!strings.Contains(ww, `"`+strings.TrimSuffix(p.WebRoots[0], "/")+`/"`) {
			t.Errorf("%s: web write in block: %s", g, ww)
		}
		if strings.Contains(obsBy(obs)[ReasonWebWrite], "sys_openat") {
			t.Errorf("%s: observation records at the LSM hook only", g)
		}
		if !strings.Contains(by[ReasonSocket], `"sys_socket"`) || !strings.Contains(by[ReasonSocket], `- "38"`) ||
			!strings.Contains(by[ReasonSocket], `- "132"`) || strings.Count(by[ReasonSocket], "action: Override") != 2 {
			t.Errorf("%s: socket policy: %s", g, by[ReasonSocket])
		}
		for _, sys := range []string{"security_kernel_module_request", "sys_finit_module", "sys_init_module"} {
			if !strings.Contains(by[ReasonModule], sys) {
				t.Errorf("%s: module policy without %s", g, sys)
			}
		}
		if !strings.Contains(by[ReasonEgress], `"127.0.0.0/8"`) || !strings.Contains(by[ReasonEgress], "NotSAddr") ||
			!strings.Contains(by[ReasonEgress], `"AF_INET"`) || !strings.Contains(by[ReasonEgress], `operator: "NotSPort"`) ||
			!strings.Contains(by[ReasonEgress], "action: Override") {
			t.Errorf("%s: egress policy: %s", g, by[ReasonEgress])
		}
		for _, e := range p.Egress {
			pf, _ := ParsePrefix(e)
			if !strings.Contains(by[ReasonEgress], `"`+pf.String()+`"`) {
				t.Errorf("%s: learned destination %s missing", g, e)
			}
		}
		if strings.Contains(by[ReasonIngress], "Sigkill") || strings.Contains(by[ReasonIngress], "Override") {
			t.Errorf("%s: ingress in eBPF is observation only; the lock is netfilter", g)
		}
		for _, x := range append(append([]string(nil), p.Workers...), p.Exec...) {
			if !strings.Contains(by[ReasonExec], `"`+x+`"`) {
				t.Errorf("%s: exec allow list without %s", g, x)
			}
		}
		again, _ := Generate(p, ModeObserve, enf)
		if again.SHA256 != obs.SHA256 || obs.SHA256 == blk.SHA256 {
			t.Errorf("%s: hash not deterministic or equal across modes", g)
		}
	}
}

func obsBy(s *Set) map[string]string {
	m := map[string]string{}
	for _, pol := range s.Policies {
		m[pol.Reason] = string(pol.YAML)
	}
	return m
}

// BK-SL03, BK-SL12: without error injection only exec kills (the child);
// the other hooks record, because killing a single-process worker would
// take the application down.
func TestGenerateWithoutOverrideKills(t *testing.T) {
	set, err := Generate(groupProfiles()["node"], ModeBlock, Enforcement{})
	if err != nil {
		t.Fatal(err)
	}
	for _, pol := range set.Policies {
		y := string(pol.YAML)
		if strings.Contains(y, "Override") {
			t.Errorf("%s: Override without error injection", pol.Name)
		}
		if kills := strings.Contains(y, "Sigkill"); kills != (pol.Reason == ReasonExec) {
			t.Errorf("%s: Sigkill only on exec, got %v", pol.Name, kills)
		}
	}
	by := obsBy(set)
	if !strings.Contains(by[ReasonEgress], `"tcp_connect"`) || !strings.Contains(by[ReasonSocket], `"security_socket_create"`) {
		t.Errorf("fallback hooks: %v", by)
	}
	e := Enforcement{}
	if !e.Refuses(ReasonExec) || e.Refuses(ReasonEgress) || e.Refuses(ReasonWebWrite) {
		t.Error("Refuses without error injection")
	}
}

// BK-SL30, BK-SL31, BK-SL32, BK-SL33, BK-SL34 (ST-750, ST-751)
func TestIngressRuleset(t *testing.T) {
	p := groupProfiles()["php"]
	obs, err := NFTRuleset(p.Subject, p.Ingress, ModeObserve)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := NFTRuleset(p.Subject, p.Ingress, ModeBlock)
	for _, s := range []string{obs, blk} {
		for _, want := range []string{"table inet possessio_legado_in_php", "delete table inet possessio_legado_in_php",
			`iif "lo" tcp dport { 80 } accept`, "ip saddr { 10.9.0.0/24, 172.30.0.2/32 } tcp dport { 80 } accept"} {
			if !strings.Contains(s, want) {
				t.Errorf("ruleset without %q:\n%s", want, s)
			}
		}
		if strings.Contains(s, "dport 22") || strings.Contains(s, "{ 22") {
			t.Error("ruleset touches SSH")
		}
	}
	if strings.Contains(obs, "drop") || !strings.Contains(obs, "log prefix") {
		t.Errorf("observation must only log:\n%s", obs)
	}
	if !strings.Contains(blk, "counter drop") {
		t.Errorf("block must drop:\n%s", blk)
	}
	cmds, _ := IPTablesCmds("/sbin/iptables", "", p.Subject, p.Ingress, ModeObserve)
	joined := ""
	for _, c := range cmds {
		joined += strings.Join(c, " ") + "\n"
	}
	if strings.Contains(joined, "DROP") || !strings.Contains(joined, "-j LOG") || !strings.Contains(joined, "-s 172.30.0.2/32 -j RETURN") {
		t.Errorf("iptables observe:\n%s", joined)
	}
	cmds, _ = IPTablesCmds("/sbin/iptables", "", p.Subject, p.Ingress, ModeBlock)
	if c := cmds[len(cmds)-2]; c[len(c)-1] != "DROP" {
		t.Errorf("iptables block: %v", cmds)
	}
	if len(IngressChain("a-very-long-subject-name-x", 65535)) > 28 {
		t.Error("iptables chain name over 28 characters")
	}
	if WouldRefuse(p.Ingress, netip.MustParseAddr("172.30.0.2")) || WouldRefuse(p.Ingress, netip.MustParseAddr("127.0.0.1")) ||
		!WouldRefuse(p.Ingress, netip.MustParseAddr("172.30.0.9")) || WouldRefuse(p.Ingress, netip.MustParseAddr("10.9.0.7")) {
		t.Error("WouldRefuse")
	}
	if CheckLockout(p.Ingress, false) == nil {
		t.Error("block allowed with the edge never seen")
	}
	p.Ingress.Seen = []string{"172.30.0.2"}
	if CheckLockout(p.Ingress, false) != nil {
		t.Error("edge seen, still refused")
	}
}

type fakeFS map[string]string

func (f fakeFS) ReadFile(n string) ([]byte, error) {
	if v, ok := f[n]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}
func (f fakeFS) Exists(n string) bool { _, ok := f[n]; return ok }

// BK-SL03 (ST-756)
func TestProbe(t *testing.T) {
	old := RunProbe(fakeFS{"/proc/sys/kernel/osrelease": "3.10.0-1160.el7.x86_64\n"}, []string{"/usr/bin/tetragon"})
	if old.Level != LevelFallback || !strings.Contains(old.Explain(), "sensor") || !strings.Contains(old.Explain(), "fence") {
		t.Errorf("CentOS 7: %+v %s", old, old.Explain())
	}
	nobtf := RunProbe(fakeFS{"/proc/sys/kernel/osrelease": "5.4.0-42-generic", "/usr/bin/tetragon": ""}, []string{"/usr/bin/tetragon"})
	if nobtf.Level != LevelFallback || strings.Join(nobtf.Reasons, ",") != "kernel_below_5.8,no_btf" {
		t.Errorf("5.4: %+v", nobtf)
	}
	ok := RunProbe(fakeFS{"/proc/sys/kernel/osrelease": "6.8.0-49-generic", "/sys/kernel/btf/vmlinux": "", "/usr/bin/tetragon": "",
		"/sys/kernel/debug/error_injection/list": "__arm64_sys_finit_module\tERRNO\n__arm64_sys_connect\tERRNO\n__x64_sys_socket\tERRNO\nsecurity_file_permission\tERRNO\nshould_failslab\tERRNO\n"},
		[]string{"/usr/bin/tetragon"})
	if ok.Level != LevelEBPF || !ok.Override["sys_finit_module"] || !ok.Override["sys_connect"] || !ok.Override["sys_socket"] || ok.Override["security_file_permission"] {
		t.Errorf("6.8: %+v", ok)
	}
	if x := ok.Explain(); !strings.Contains(x, "refuses exec, socket, egress") || !strings.Contains(x, "only records webwrite, module") {
		t.Errorf("explain: %s", x)
	}
	noTetra := RunProbe(fakeFS{"/proc/sys/kernel/osrelease": "6.1.0", "/sys/kernel/btf/vmlinux": ""}, []string{"/usr/bin/tetragon"})
	if noTetra.Level != LevelFallback || noTetra.Reasons[0] != "no_tetragon" {
		t.Errorf("no tetragon: %+v", noTetra)
	}
}

// Lines in the shape of the Tetragon JSON export (process_kprobe).
const exportSample = `{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":40},"parent":{"binary":"/usr/sbin/apache2"},"function_name":"security_bprm_creds_for_exec","args":[{"linux_binprm_arg":{"path":"/usr/sbin/sendmail"}}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-exec-observe"},"time":"2026-12-09T10:00:00.000000001Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":41},"function_name":"security_bprm_creds_for_exec","args":[{"linux_binprm_arg":{"path":"/usr/bin/dash"}}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-exec-observe"},"time":"2026-12-09T10:00:01Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":42},"function_name":"tcp_connect","args":[{"sock_arg":{"family":"AF_INET","saddr":"172.30.0.3","daddr":"10.20.0.9","sport":40000,"dport":5432}}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-egress-observe"},"time":"2026-12-09T10:00:02Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":42},"function_name":"tcp_connect","args":[{"sock_arg":{"family":"AF_INET","saddr":"172.30.0.3","daddr":"203.0.113.9","sport":40001,"dport":4444}}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-egress-observe"},"time":"2026-12-09T10:00:03Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":43},"function_name":"inet_csk_accept","return":{"sock_arg":{"family":"AF_INET","saddr":"172.30.0.3","daddr":"172.30.0.2","sport":80,"dport":51000}},"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-ingress-observe"},"time":"2026-12-09T10:00:04Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":43},"function_name":"inet_csk_accept","return":{"sock_arg":{"family":"AF_INET","saddr":"172.30.0.3","daddr":"172.30.0.66","sport":80,"dport":51001}},"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-ingress-observe"},"time":"2026-12-09T10:00:05Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":44},"function_name":"security_socket_create","args":[{"int_arg":2},{"int_arg":1},{"int_arg":132},{"int_arg":0}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-socket-observe"},"time":"2026-12-09T10:00:06Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":44},"function_name":"security_file_permission","args":[{"file_arg":{"path":"/var/www/html/x.php"}},{"int_arg":2}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-webwrite-observe"},"time":"2026-12-09T10:00:07Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2"},"function_name":"security_bprm_creds_for_exec","args":[{"linux_binprm_arg":{"path":"/bin/x"}}],"policy_name":"possessio-legado-other-exec-observe"},"time":"2026-12-09T10:00:08Z"}
{"process_kprobe":{"policy_name":"possessio-legado-php-exec-observe","policy_name":"x"},"time":"2026-12-09T10:00:09Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":45},"function_name":"__arm64_sys_connect","args":[{"int_arg":7},{"sockaddr_arg":{"family":"AF_INET","addr":"198.51.100.7","port":4444}}],"action":"KPROBE_ACTION_OVERRIDE","policy_name":"possessio-legado-php-egress-block"},"time":"2026-12-09T10:00:10Z"}
{"process_kprobe":{"process":{"binary":"/usr/sbin/apache2","pid":45},"function_name":"__arm64_sys_openat","args":[{"int_arg":-100},{"string_arg":"/var/www/html/s.php"},{"int_arg":577}],"action":"KPROBE_ACTION_OVERRIDE","policy_name":"possessio-legado-php-webwrite-block"},"time":"2026-12-09T10:00:11Z"}
not json possessio-legado-php-
`

// BK-SL04, BK-SL07, BK-SL08 (ST-753, ST-754)
func TestReadEventsAndLearn(t *testing.T) {
	evs, skipped, err := ReadEvents(strings.NewReader(exportSample), "php", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 10 || skipped != 2 {
		t.Fatalf("events %d skipped %d", len(evs), skipped)
	}
	// Block-mode events decode (syscall hooks) but are refusals, never learning.
	got := map[string]bool{}
	for _, ev := range evs {
		if ev.Mode == ModeBlock {
			got[ev.Reason+" "+ev.Item+" "+ev.Action] = true
		}
	}
	if !got["egress 198.51.100.7 KPROBE_ACTION_OVERRIDE"] || !got["webwrite /var/www/html/s.php KPROBE_ACTION_OVERRIDE"] {
		t.Errorf("block events: %v", got)
	}
	p := groupProfiles()["php"]
	p.Exec, p.Egress = nil, nil
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	res := Learn(p, evs, now)
	if strings.Join(p.Exec, ",") != "/usr/sbin/sendmail" {
		t.Errorf("exec learned: %v", p.Exec)
	}
	if strings.Join(p.Egress, ",") != "10.20.0.9/32" {
		t.Errorf("egress learned: %v", p.Egress)
	}
	if strings.Join(p.Ingress.Seen, ",") != "172.30.0.2/32,172.30.0.66/32" {
		t.Errorf("sources seen: %v", p.Ingress.Seen)
	}
	kinds := map[string]bool{}
	for _, f := range p.Flagged {
		kinds[f.Kind+" "+f.Item] = true
	}
	for _, want := range []string{"exec /usr/bin/dash", "egress 203.0.113.9/32", "ingress 172.30.0.66/32",
		"socket family=2 protocol=132", "webwrite /var/www/html/x.php"} {
		if !kinds[want] {
			t.Errorf("not flagged: %s (%v)", want, p.Flagged)
		}
	}
	if res.WouldBlock != 7 || p.LastNew != "2026-12-09T12:00:00Z" {
		t.Errorf("would-be refusals %d (want 7: the edge's accept is not one), last_new %s", res.WouldBlock, p.LastNew)
	}
	// Flagged items never enter by themselves, also on a second pass.
	Learn(p, evs, now)
	if len(p.Exec) != 1 || len(p.Egress) != 1 || p.Flagged[0].Count != 2 {
		t.Errorf("second pass: exec %v egress %v flagged %v", p.Exec, p.Egress, p.Flagged)
	}
	if CheckLockout(p.Ingress, false) != nil {
		t.Error("edge seen in the export, still a lockout")
	}
	// Events before the observation start are not read.
	late, _, _ := ReadEvents(strings.NewReader(exportSample), "php", time.Date(2026, 12, 9, 10, 0, 5, 0, time.UTC))
	if len(late) != 5 {
		t.Errorf("since: %d", len(late))
	}
}

// BK-SL20, BK-SL21, BK-SL22, BK-SL23 (ST-752)
func TestReadiness(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := Readiness{ObserveSince: start, Now: start.Add(10 * 24 * time.Hour)}
	if len(r.Missing()) == 0 || CanBlock(r, false, "") == nil {
		t.Error("day 10 ready")
	}
	if CanBlock(r, true, " ") == nil {
		t.Error("early without reason")
	}
	if CanBlock(r, true, "web shell found, closing now") != nil {
		t.Error("early with reason refused")
	}
	r.Now = start.Add(36 * 24 * time.Hour)
	if len(r.Missing()) != 0 {
		t.Errorf("day 36, quiet since the start: %v", r.Missing())
	}
	r.LastWouldBlock = start.Add(30 * 24 * time.Hour)
	if m := r.Missing(); len(m) != 1 || !strings.HasPrefix(m[0], "quiet: 6 of 14") {
		t.Errorf("would-be refusal on day 30: %v", m)
	}
	r.LastWouldBlock = time.Time{}
	r.LastNew = start.Add(25 * 24 * time.Hour)
	if len(r.Missing()) != 1 {
		t.Error("new item on day 25 still counts against quiet")
	}
	r.LastNew = time.Time{}
	r.Routines = []Routine{{Name: "fechamento-mensal", Seen: false}, {Name: "backup", Seen: true}}
	if m := r.Missing(); len(m) != 1 || !strings.Contains(m[0], "fechamento-mensal") {
		t.Errorf("routine: %v", m)
	}
	if len((Readiness{}).Missing()) != 1 {
		t.Error("never observed")
	}
}

type memFiles map[string]string

func (m memFiles) ReadFile(n string) ([]byte, error) {
	if v, ok := m[n]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}
func (m memFiles) WriteFile(n string, b []byte) error { m[n] = string(b); return nil }
func (m memFiles) Remove(n string) error              { delete(m, n); return nil }

type rec struct {
	calls  []string
	failOn string
	loaded map[string]bool
}

func (r *rec) Run(argv []string) ([]byte, error) {
	c := strings.Join(argv, " ")
	r.calls = append(r.calls, c)
	if r.failOn != "" && strings.Contains(c, r.failOn) {
		return []byte("boom"), errors.New("exit 1")
	}
	if len(argv) > 4 && argv[3] == "tracingpolicy" {
		switch argv[4] {
		case "add":
			r.loaded[argv[5]] = true
		case "delete":
			for k := range r.loaded {
				if strings.HasSuffix(k, "/"+argv[5]+".yaml") {
					delete(r.loaded, k)
				}
			}
		}
	}
	return nil, nil
}

func testHost(now *time.Time) (Host, *rec, memFiles) {
	r := &rec{loaded: map[string]bool{}}
	f := memFiles{}
	return Host{Run: r, Files: f, Tools: Tools{Tetra: []string{"/usr/bin/tetra", "--server-address", "unix:///t.sock"}, NFT: "/usr/sbin/nft"},
		PolicyDir: "/etc/tetragon/tetragon.tp.d", StateDir: "/var/lib/t", Now: func() time.Time { return *now }}, r, f
}

var ebpf = Probe{Level: LevelEBPF, Override: map[string]bool{}}

// BK-SL10, BK-SL23, BK-SL24, BK-SL25, BK-SL26 (ST-751, ST-752)
func TestApplyObserveThenBlockAndRollback(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h, r, f := testHost(&now)
	p := groupProfiles()["php"]
	if _, _, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeBlock}); err == nil {
		t.Fatal("block without observation accepted")
	}
	set, st, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeObserve})
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode != ModeObserve || st.ObserveSince != "2026-01-01T00:00:00Z" || len(st.Policies) != len(set.Policies) || st.Ingress != "nft" {
		t.Fatalf("state %+v", st)
	}
	if len(r.loaded) != len(set.Policies) || !strings.Contains(f["/var/lib/t/shirudo-php.nft"], "log prefix") {
		t.Fatalf("loaded %v", r.loaded)
	}
	// Day 10: not ready; early without reason refused; with reason recorded.
	now = now.Add(10 * 24 * time.Hour)
	p.Ingress.Seen = []string{"172.30.0.2"}
	if _, _, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeBlock}); err == nil || !strings.Contains(err.Error(), "window") {
		t.Fatalf("day 10 block: %v", err)
	}
	if _, _, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeBlock, Early: true}); err == nil {
		t.Fatal("early without reason")
	}
	_, st, err = h.Apply(p, ebpf, ApplyOptions{Mode: ModeBlock, Early: true, Reason: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode != ModeBlock || !st.Early || st.Reason != "lab" || st.Previous != ModeObserve || st.ObserveSince != "2026-01-01T00:00:00Z" {
		t.Fatalf("block state %+v", st)
	}
	for n := range r.loaded {
		if strings.HasSuffix(n, "-observe.yaml") {
			t.Errorf("observation policy left loaded: %s", n)
		}
	}
	if !strings.Contains(f["/var/lib/t/shirudo-php.nft"], "counter drop") {
		t.Error("ingress not in block")
	}
	// One command back to observation.
	st, err = h.Rollback("php", ebpf, false)
	if err != nil || st.Mode != ModeObserve {
		t.Fatalf("rollback: %+v %v", st, err)
	}
	for n := range r.loaded {
		if strings.HasSuffix(n, "-block.yaml") {
			t.Errorf("block policy left after rollback: %s", n)
		}
	}
	// Ready after 35 days of quiet observation: no early.
	now = time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC)
	_, st, err = h.Apply(p, ebpf, ApplyOptions{Mode: ModeBlock})
	if err != nil || st.Early {
		t.Fatalf("ready block: %+v %v", st, err)
	}
	st, err = h.Rollback("php", ebpf, true)
	if err != nil || st.Mode != "" || len(r.loaded) != 0 {
		t.Fatalf("rollback --all: %+v %v %v", st, err, r.loaded)
	}
	if !strings.Contains(strings.Join(r.calls, "\n"), "/usr/sbin/nft delete table inet possessio_legado_in_php") {
		t.Error("ingress table not removed")
	}
	for k := range f {
		if strings.HasPrefix(k, "/etc/tetragon/") {
			t.Errorf("policy file left: %s", k)
		}
	}
}

// BK-SL25, BK-SL33, BK-SL35, BK-SL41 (ST-751, ST-755)
func TestApplyRefusesLockoutAndForeignFilesAndUndoesFailure(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h, r, f := testHost(&now)
	p := groupProfiles()["node"]
	if _, _, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeObserve}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeBlock, Early: true, Reason: "x"}); err == nil || !strings.Contains(err.Error(), "edge") {
		t.Fatalf("block with the edge never seen: %v", err)
	}
	if _, _, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeBlock, Early: true, Reason: "x", AcceptUnseenEdge: true}); err != nil {
		t.Fatalf("accept unseen edge: %v", err)
	}
	if _, err := h.Rollback("node", ebpf, true); err != nil {
		t.Fatal(err)
	}
	f["/etc/tetragon/tetragon.tp.d/possessio-legado-node-exec-observe.yaml"] = "apiVersion: cilium.io/v1alpha1\n"
	if _, _, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeObserve}); err == nil {
		t.Fatal("replaced a policy the tracer did not write")
	}
	delete(f, "/etc/tetragon/tetragon.tp.d/possessio-legado-node-exec-observe.yaml")
	r.failOn = "socket-observe.yaml"
	if _, _, err := h.Apply(p, ebpf, ApplyOptions{Mode: ModeObserve}); err == nil {
		t.Fatal("failed add accepted")
	}
	if len(r.loaded) != 0 {
		t.Errorf("a failed apply left policies loaded: %v", r.loaded)
	}
}

// BK-SL03, BK-SL31 (ST-756)
func TestApplyFallbackOnlyIngress(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h, r, _ := testHost(&now)
	h.Tools.NFT = ""
	h.Tools.IPTables = "/sbin/iptables"
	set, st, err := h.Apply(groupProfiles()["ruby"], Probe{Level: LevelFallback, Reasons: []string{"no_btf"}}, ApplyOptions{Mode: ModeObserve})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.loaded) != 0 || len(st.Policies) != 0 || st.Ingress != "iptables" || set == nil {
		t.Fatalf("fallback: %+v loaded %v", st, r.loaded)
	}
	if !strings.Contains(strings.Join(r.calls, "\n"), "-j LOG --log-prefix possessio-legado-in ") {
		t.Errorf("iptables observation: %v", r.calls)
	}
}

// BK-SL33: a pooled edge connection opened before observation counts as seen.
func TestLiveSources(t *testing.T) {
	tcp4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 020012AC:1F40 040012AC:B5E2 01 00000000:00000000 00:00000000 00000000   101        0 1 1 0000000000000000 20 4 30 10 -1
   1: 020012AC:1F40 030012AC:B5E3 06 00000000:00000000 00:00000000 00000000   101        0 1 1 0000000000000000 20 4 30 10 -1
   2: 020012AC:9C40 050012AC:0050 01 00000000:00000000 00:00000000 00000000   101        0 1 1 0000000000000000 20 4 30 10 -1
`
	tcp6 := `  sl  local_address                         remote_address                        st
   0: 0000000000000000FFFF0000020012AC:1F40 0000000000000000FFFF0000090012AC:C000 01 x
`
	got := strings.Join(LiveSources([]byte(tcp4), []byte(tcp6), []uint16{8000}), ",")
	if got != "172.18.0.4/32,172.18.0.9/32" {
		t.Errorf("live sources: %s", got)
	}
	in := &Ingress{Ports: []uint16{8000}, Edge: []string{"172.18.0.4/32"}}
	if CheckLockout(in, false) == nil {
		t.Error("nothing seen, no lockout error")
	}
	in.Seen = LiveSources([]byte(tcp4), nil, in.Ports)
	if CheckLockout(in, false) != nil {
		t.Error("established edge connection not counted")
	}
}

// BK-SL07: a program started by a shell is flagged, never learned (an
// attacker's `sh -c id` must not teach the profile /usr/bin/id).
func TestLearnFlagsChildOfShell(t *testing.T) {
	line := `{"process_kprobe":{"process":{"binary":"/usr/bin/dash","pid":9},"parent":{"binary":"/usr/sbin/nginx"},"function_name":"security_bprm_creds_for_exec","args":[{"linux_binprm_arg":{"path":"/usr/bin/id"}}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-legado-php-exec-observe"},"time":"2026-12-09T10:00:00Z"}
{"process_exec":{"process":{"binary":"/usr/bin/tetra","arguments":"tracingpolicy add possessio-legado-php-exec-observe.yaml"}},"time":"2026-12-09T10:00:00Z"}
`
	evs, skipped, err := ReadEvents(strings.NewReader(line), "php", time.Time{})
	if err != nil || len(evs) != 1 || skipped != 0 {
		t.Fatalf("events %d skipped %d err %v", len(evs), skipped, err)
	}
	p := groupProfiles()["php"]
	p.Exec = nil
	Learn(p, evs, time.Now())
	if len(p.Exec) != 0 || len(p.Flagged) != 1 || p.Flagged[0].Why != "child_of_shell" {
		t.Errorf("exec %v flagged %v", p.Exec, p.Flagged)
	}
}

// Early skips the waiting, never the observation: block with --early --reason
// and no recorded start of observation is refused.
func TestCanBlockEarlyNeedsObservation(t *testing.T) {
	err := CanBlock(Readiness{Now: time.Now()}, true, "web shell found, closing now")
	if err == nil || !strings.Contains(err.Error(), "observation never started") {
		t.Fatalf("early block without observation: %v", err)
	}
}
