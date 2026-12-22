// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"context"
	"fmt"
	"strings"

	"github.com/corazawaf/coraza/v3"
	ctypes "github.com/corazawaf/coraza/v3/types"
	"google.golang.org/grpc/metadata"
)

// Platform rules (BK-WAF47 to BK-WAF49, BK-WAF51). The edge marks the stream of an application whose platform is known (the
// POSSESSIO_APP_<n>_PLATFORM of apps.env becomes gRPC metadata of the ext_proc stream on that application's virtual
// host); the client cannot set it, because it is not a request header. A marked application gets these refusals in
// enforce whatever the mode of the CRS engine, in an engine of their own, like an enforce virtual patch (BK-EX55):
// they only add refusals. An application without the mark, or with a platform the WAF does not know, gets nothing.
const (
	// PlatformMetadataKey is the gRPC metadata key the edge sets per virtual host (ExtProcPerRoute overrides).
	PlatformMetadataKey = "x-possessio-platform"
	// PlatformIISASPNet is IIS with classic ASP.NET (.NET Framework).
	PlatformIISASPNet = "iis-aspnet"
	// PlatformPHP is a legacy PHP (or CGI) application that may hand request values to a POSIX shell.
	PlatformPHP = "php"
)

const (
	// RuleVBBreakout: a character that ends a VB.NET string or line in the path. ASP.NET writes the page's physical
	// path into the generated source (#ExternalSource("...")); curly or fullwidth quotes and line separators there
	// close it and start code (NemesIIS, CVE-2026-142748). No ordinary path carries them.
	RuleVBBreakout = 18040
	// RuleLegacyDots: a path segment of two or more dots, with dots or spaces after them. Legacy path handling trims
	// trailing dots and spaces, so ".../" and "..%20/" climb a level as "../" does; the CRS only knows "../".
	RuleLegacyDots = 18041
	// RuleVBBreakoutU: the same characters in IIS's %uXXXX form, which the HTTP.sys of IIS decodes in the path.
	RuleVBBreakoutU = 18042
	// RuleShellChain: a request argument that ends the legacy's shell command and starts another (";id", "&&id",
	// "|w", "$(id)", backticks, a newline), the next word being a shell command. CRS paranoia 1 only knows commands
	// of four letters or more without evasion, so ";id" reached system() in the legacy battery (CWE-78).
	RuleShellChain = 18043
)

// shellCommands are the commands an attacker chains first: identity, listing, network and shells. English words
// that read as commands in ordinary text (more, less, head, tail, find, host) are left out.
var shellCommands = strings.Join([]string{"id", "whoami", "uname", "ls", "ps", "w", "who", "pwd", "env", "cat",
	"nc", "ncat", "netcat", "socat", "sh", "ba" + "sh", "dash", "zsh", "ksh", "csh", "busybox", "curl", "wget", "tftp",
	"ping", "sleep", "echo", "printf", "base64", "python[0-9.]*", "perl", "php", "ruby", "lua", "telnet", "nslookup",
	"dig", "ifconfig", "netstat", "hostname", "chmod", "rm", "mkfifo", "xterm", "crontab"}, "|")

// platformRules are the local rules of each platform. Paths only (REQUEST_FILENAME has no query), decoded up to three
// times, so %25-encoded and doubly encoded forms are seen. The characters are written as their UTF-8 bytes (U+2028,
// U+2029, U+201C, U+201D, U+0085, U+FF02, CR, LF): Coraza matches \xNN as a byte.
var platformRules = map[string][]string{
	PlatformIISASPNet: {
		`SecRule REQUEST_FILENAME "@rx \xe2\x80[\xa8\xa9\x9c\x9d]|\xc2\x85|\xef\xbc\x82|[\r\n]" "id:18040,phase:1,t:none,t:urlDecodeUni,t:urlDecodeUni,t:urlDecodeUni,deny,status:403,log,severity:CRITICAL"`,
		`SecRule REQUEST_FILENAME "@rx (?:^|[/\\])\.\.[. ]*(?:[/\\]|$)" "id:18041,phase:1,t:none,t:urlDecodeUni,t:urlDecodeUni,t:urlDecodeUni,deny,status:403,log,severity:CRITICAL"`,
		`SecRule REQUEST_FILENAME "@rx %u(?:202[89]|201[cd]|0085|ff02|000[ad])" "id:18042,phase:1,t:none,t:lowercase,t:urlDecode,multiMatch,deny,status:403,log,severity:CRITICAL"`,
	},
	// ARGS is already URL-decoded once; one more round catches a doubly encoded separator. The command must be
	// followed by the end of the value, a space or another shell metacharacter, so "cats & dogs" passes.
	PlatformPHP: {
		`SecRule ARGS "@rx (?:[;&|\n\x60]|\$\()(?:\s|\$\{?ifs\}?)*(?:/[a-z0-9_.-]+)*/?(?:` + shellCommands +
			`)(?:$|[\s;&|<>\x60)'\"])" "id:18043,phase:2,t:none,t:urlDecodeUni,t:lowercase,deny,status:403,log,severity:CRITICAL"`,
	},
}

// newPlatformEngines compiles one enforce engine per known platform.
func newPlatformEngines(c Config, log Logger) (map[string]coraza.WAF, error) {
	out := map[string]coraza.WAF{}
	for p, rules := range platformRules {
		p := p
		w, err := coraza.NewWAF(coraza.NewWAFConfig().
			WithDirectives(patchDirectives(c, ModeEnforce, rules)).
			WithErrorCallback(func(m ctypes.MatchedRule) {
				if id := m.Rule().ID(); id >= 18040 && id <= 18049 {
					log.Printf("%s", platformLine(p, m))
				}
			}))
		if err != nil {
			return nil, fmt.Errorf("waf: compile platform rules %s: %w", p, err)
		}
		out[p] = w
	}
	return out, nil
}

// platformLine has a prefix of its own, like possessio-vpatch, so readiness does not count it as a CRS match
// (BK-WAF31); fields as in redacted, with no request values (BK-WAF22).
func platformLine(p string, m ctypes.MatchedRule) string {
	return fmt.Sprintf("possessio-platform platform=%s mode=%s %s", p, ModeEnforce,
		strings.TrimPrefix(logLine(m.Rule().ID(), m.Rule().Severity().String(), true, m.TransactionID(), m.URI()),
			"possessio-waf "))
}

// streamPlatform reads the platform the edge set on the ext_proc stream: exactly one value, or none.
func streamPlatform(ctx context.Context) string { return streamValue(ctx, PlatformMetadataKey) }

// streamValue reads a key the edge set on the ext_proc stream: exactly one value, or none.
func streamValue(ctx context.Context, key string) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	v := md.Get(key)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}
