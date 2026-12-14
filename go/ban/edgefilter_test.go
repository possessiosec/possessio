// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"regexp"
	"strings"
	"testing"
)

// The edge refusals go to Envoy's standard output and the journal (Docker's journald driver, tag possessio-edge);
// fail2ban's systemd backend hands the filter "<hostname> <SYSLOG_IDENTIFIER>[<_PID>]: <MESSAGE>". The access log
// on a file could not work under the edge AppArmor profile: Envoy opens it with O_CREAT and append never grants
// create (found on a clean amd64 install).

// envoyLines are real lines the edge Envoy wrote on that install (lab addresses: a Docker bridge and Cloudflare).
var envoyLines = []string{
	"2026-12-13T17:37:22Z possessio-edge refused ip=172.20.0.1 peer=172.20.0.1 code=403 by=possessio_waf rid=38c4bd7a-39a2-4c90-b711-9cd3b2dfe68d",
	"2026-12-13T18:19:54Z possessio-edge refused ip=172.71.238.226 peer=172.71.238.226 code=403 by=via_upstream rid=7bde795d-5206-48e6-871a-81cf245c2e1b",
	"2026-12-13T18:53:47Z possessio-edge refused ip=172.69.138.214 peer=172.69.138.214 code=403 by=possessio_waf rid=bc5f7485-d370-42f3-a29b-4c93bf688eaa",
}

// failregex turns the rendered filter into a Go expression: <ADDR> as fail2ban expands it, reduced to IPv4 and IPv6.
func failregex(t *testing.T) *regexp.Regexp {
	t.Helper()
	var fr string
	for _, l := range strings.Split(filterEdge, "\n") {
		if v, ok := strings.CutPrefix(l, "failregex = "); ok {
			fr = v
		}
	}
	if fr == "" {
		t.Fatal("filter without failregex")
	}
	addr := `(?P<addr>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)`
	return regexp.MustCompile(strings.ReplaceAll(fr, "<ADDR>", addr))
}

func TestEdgeFilterReadsJournalLines(t *testing.T) {
	re := failregex(t)
	want := map[string]string{envoyLines[0]: "172.20.0.1", envoyLines[2]: "172.69.138.214"}
	for _, l := range envoyLines {
		line := "lab-deploy possessio-edge[981]: " + l
		m := re.FindStringSubmatch(line)
		got := ""
		if m != nil {
			got = m[re.SubexpIndex("addr")]
		}
		if got != want[l] {
			t.Errorf("%s\n  matched %q, want %q (only by=possessio_waf counts, BK-BAN06)", line, got, want[l])
		}
	}
	// Without the hostname (fail2ban builds without _HOSTNAME in some journals) and with IPv6.
	for line, w := range map[string]string{
		"possessio-edge[981]: " + envoyLines[0]: "172.20.0.1",
		"lab-deploy possessio-edge[981]: 2026-12-13T18:00:00Z possessio-edge refused ip=2001:db8::7 peer=2001:db8::7 code=413 by=possessio_waf rid=x": "2001:db8::7",
	} {
		m := re.FindStringSubmatch(line)
		if m == nil || m[re.SubexpIndex("addr")] != w {
			t.Errorf("%s: want %s, got %v", line, w, m)
		}
	}
}

// ST-606: nothing but the line Envoy formats at the start of the message counts.
func TestEdgeFilterIgnoresOtherText(t *testing.T) {
	re := failregex(t)
	for _, line := range []string{
		// Envoy's own log (stderr, also excluded by PRIORITY=6) quoting a refusal line.
		"lab-deploy possessio-edge[981]: [2026-12-13 18:00:00.000][1][warning][misc] x 2026-12-13T18:00:00Z possessio-edge refused ip=198.51.100.9 peer=198.51.100.9 code=403 by=possessio_waf rid=x",
		// Another identifier.
		"lab-deploy dvwa[42]: 2026-12-13T18:00:00Z possessio-edge refused ip=198.51.100.9 peer=198.51.100.9 code=403 by=possessio_waf rid=x",
		// The gate refused: never a ban.
		"lab-deploy possessio-edge[981]: 2026-12-13T18:00:00Z possessio-edge refused ip=198.51.100.9 peer=198.51.100.9 code=403 by=ext_authz_denied rid=x",
		// 429 and anything after the request id.
		"lab-deploy possessio-edge[981]: 2026-12-13T18:00:00Z possessio-edge refused ip=198.51.100.9 peer=198.51.100.9 code=429 by=possessio_waf rid=x",
		"lab-deploy possessio-edge[981]: 2026-12-13T18:00:00Z possessio-edge refused ip=198.51.100.9 peer=198.51.100.9 code=403 by=possessio_waf rid=x ip=203.0.113.1",
		// The origin proof line.
		"lab-deploy possessio-edge[981]: 2026-12-13T18:00:00Z possessio-edge unproven peer=198.51.100.9 code=200",
	} {
		if re.MatchString(line) {
			t.Errorf("must not match: %s", line)
		}
	}
}

func TestEdgeFilterHasNoDatePattern(t *testing.T) {
	// The journal gives the time; a datepattern anchored at the line start would never find it after the prefix.
	if strings.Contains(filterEdge, "datepattern") {
		t.Error("journal filter must not carry a datepattern")
	}
}
