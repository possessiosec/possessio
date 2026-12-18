// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// HelperPath is where ban.sh installs possessio-cfban on the server (copied out of the signed console image).
const HelperPath = "/usr/local/libexec/possessio/possessio-cfban"

// ActionName is the fail2ban action of this integration.
const ActionName = "possessio-cloudflare"

// Jail names of the integration.
const (
	EdgeJail  = "possessio-edge"
	NginxJail = "possessio-modsecurity"
)

// File is one file ban.sh installs, relative to /.
type File struct {
	Path    string `json:"path"`
	Mode    string `json:"mode"`
	Content string `json:"content"`
}

const header = "# Gerado pelo Possessio a partir de /etc/possessio/ban.env (S-0052). Não edite aqui: prepare pela\n" +
	"# console e aplique com deploy/container/ban.sh apply; a versão anterior fica com .prev.\n"

// EdgeLogFormat is the line the edge Envoy writes for each request it refused (deploy/hardening/mtls). The client
// address is the one Envoy decided (direct peer, or the X-Forwarded-For entry its trusted proxies gave); "by" is
// Envoy's response code details, "possessio_waf" when the WAF refused.
const EdgeLogFormat = "%START_TIME(%Y-%m-%dT%H:%M:%SZ)% possessio-edge refused ip=%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT% " +
	"peer=%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT% code=%RESPONSE_CODE% by=%RESPONSE_CODE_DETAILS% rid=%REQ(X-REQUEST-ID)%\n"

// Files renders everything fail2ban (and the nginx in front of an application) needs. The token is not in any of
// them: the helper reads it from AuthFile when a ban runs.
func (s Settings) Files() []File {
	var out []File
	out = append(out, File{"/etc/fail2ban/filter.d/possessio-edge.conf", "0644", filterEdge})
	out = append(out, File{"/etc/fail2ban/filter.d/possessio-modsecurity.conf", "0644", filterModSecurity})
	out = append(out, File{"/etc/fail2ban/filter.d/possessio-trap.conf", "0644", filterTrap})
	out = append(out, File{"/etc/fail2ban/action.d/" + ActionName + ".conf", "0644", actionCloudflare})
	out = append(out, File{"/etc/fail2ban/jail.d/possessio.local", "0644", s.jails()})
	out = append(out, File{"/etc/fail2ban/jail.d/zzz-possessio-cloudflare.local", "0644", s.existingJails()})
	out = append(out, File{"/etc/possessio/nginx/realip.conf", "0644", s.NginxRealIP()})
	return out
}

// CloudflareJails are the jails that carry the Cloudflare action under these settings (none when it is off).
func (s Settings) CloudflareJails() []string {
	if !s.Cloudflare {
		return nil
	}
	var out []string
	if s.Edge {
		out = append(out, EdgeJail)
	}
	if s.Nginx {
		out = append(out, NginxJail)
	}
	if s.Trap {
		out = append(out, TrapJail)
	}
	return append(out, s.Jails...)
}

// IgnoreIP is fail2ban's ignoreip: loopback, private ranges, Cloudflare, nginx's trusted proxies and the ignore list.
func (s Settings) IgnoreIP() string {
	seen := map[netip.Prefix]bool{}
	var list []string
	add := func(ps []netip.Prefix) {
		for _, p := range ps {
			if !seen[p] {
				seen[p] = true
				list = append(list, p.String())
			}
		}
	}
	add(alwaysSpared)
	add(CloudflareRanges())
	add(s.NginxProxies)
	add(s.Ignore)
	return strings.Join(list, " ")
}

func (s Settings) actionLines(jail string, local string) string {
	var acts []string
	if s.Local {
		acts = append(acts, local)
	}
	if s.Cloudflare {
		acts = append(acts, ActionName+"[name="+jail+"]")
	}
	return strings.Join(acts, "\n         ")
}

func (s Settings) jails() string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("# Bans só do que o WAF recusou: um pedido recusado pelo gate (prova DPoP vencida, relógio errado)\n# nunca conta aqui.\n")
	// source is "backend  = ...\nlogpath  = ..." or "backend  = systemd\njournalmatch = ...".
	write := func(name, filter, source, local string) {
		fmt.Fprintf(&b, "\n[%s]\nenabled  = true\n%s\nfilter   = %s\nmaxretry = %d\nfindtime = %d\nbantime  = %d\nignoreip = %s\naction   = %s\n",
			name, source, filter, s.MaxRetry, s.FindTime, s.BanTime, s.IgnoreIP(), s.actionLines(name, local))
	}
	if s.Edge {
		// The edge port is published by Docker: the packets go through FORWARD, so the local ban goes in DOCKER-USER.
		write(EdgeJail, "possessio-edge", "backend  = systemd\njournalmatch = "+EdgeJournalMatch, `iptables-allports[name=possessio-edge, chain="DOCKER-USER", protocol=all]`)
	} else {
		fmt.Fprintf(&b, "\n[%s]\nenabled = false\n", EdgeJail)
	}
	if s.Nginx {
		write(NginxJail, "possessio-modsecurity", "backend  = auto\nlogpath  = "+s.NginxLog, "%(action_)s")
	} else {
		fmt.Fprintf(&b, "\n[%s]\nenabled = false\n", NginxJail)
	}
	if s.Trap {
		// Decoy subdomain (S-0066, BK-TRAP06): one request is enough, nobody legitimate reaches the name. Only the
		// Cloudflare challenge, for a short time: no local ban, because a shared address carries innocent people.
		// Same source as the edge jail: the Envoy line on standard output, in the journal under possessio-edge.
		fmt.Fprintf(&b, "\n[%s]\nenabled  = true\nbackend  = systemd\njournalmatch = %s\nfilter   = possessio-trap\nmaxretry = 1\nfindtime = 600\nbantime  = %d\nignoreip = %s\naction   = %s[name=%s]\n",
			TrapJail, EdgeJournalMatch, s.TrapBanTime, s.IgnoreIP(), ActionName, TrapJail)
	} else {
		fmt.Fprintf(&b, "\n[%s]\nenabled = false\n", TrapJail)
	}
	return b.String()
}

// existingJails adds the Cloudflare action to jails the server already had, without rewriting them: known/action
// keeps their own action. The zzz- prefix makes fail2ban read this file last.
func (s Settings) existingJails() string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("# Jails que já existiam neste servidor e ganham também o bloqueio na Cloudflare.\n")
	if !s.Cloudflare {
		return b.String()
	}
	j := append([]string{}, s.Jails...)
	sort.Strings(j)
	for _, name := range j {
		fmt.Fprintf(&b, "\n[%s]\naction = %%(known/action)s\n         %s[name=%s]\n", name, ActionName, name)
	}
	return b.String()
}

// NginxRealIP is the snippet the admin includes in the http block of the nginx in front of an application, so that
// nginx and ModSecurity log the client and not the proxy (BK-BAN13). nginx only takes the address from the header
// when the connection comes from a listed range; from anyone else the header is ignored.
func (s Settings) NginxRealIP() string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("# Inclua no bloco http { } do nginx que fica na frente da aplicação: include /etc/possessio/nginx/realip.conf;\n")
	switch s.NginxClientIP {
	case "direct":
		b.WriteString("# Clientes chegam direto: nada a configurar (o endereço da conexão já é o do cliente).\n")
		return b.String()
	case "cloudflare":
		b.WriteString("# Só a Cloudflare conta o endereço do cliente. Feche também as portas 80/443 da origem para as mesmas\n# faixas, senão quem for direto à origem contorna o bloqueio da Cloudflare.\n")
		for _, p := range CloudflareRanges() {
			fmt.Fprintf(&b, "set_real_ip_from %s;\n", p)
		}
	case "proxies":
		b.WriteString("# Só os proxies listados contam o endereço do cliente.\n")
		for _, p := range s.NginxProxies {
			fmt.Fprintf(&b, "set_real_ip_from %s;\n", p)
		}
	}
	if s.NginxHeader == "cf-connecting-ip" {
		b.WriteString("real_ip_header CF-Connecting-IP;\n")
	} else {
		// From the right, skip every listed proxy; the first address that is not one of them is the client.
		b.WriteString("real_ip_header X-Forwarded-For;\nreal_ip_recursive on;\n")
	}
	return b.String()
}

const filterEdge = header + `# Pedidos que o possessio-waf recusou na borda (403 ou 413, by=possessio_waf). A linha é escrita pelo Envoy
# com formato fixo na saída padrão; o driver journald do Docker a grava com a etiqueta possessio-edge e a jail lê o
# journal (backend systemd, journalmatch). O fail2ban monta "<host> possessio-edge[<pid>]: <linha>"; a hora vem do
# journal. O endereço é o que o Envoy decidiu (nunca um cabeçalho de quem não é proxy confiável).

[Definition]
failregex = ^(?:\S+ )?possessio-edge(?:\[\d+\])?: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ possessio-edge refused ip=<ADDR> peer=\S+ code=(?:403|413) by=possessio_waf rid=\S*$
ignoreregex =
`

// TrapLogFormat is the line the edge writes for each request to the decoy subdomain (deploy/container/apps.sh).
const TrapLogFormat = "%START_TIME(%Y-%m-%dT%H:%M:%SZ)% possessio-edge trap ip=%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT% " +
	"peer=%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT% code=%RESPONSE_CODE% rid=%REQ(X-REQUEST-ID)%\n"

const filterTrap = header + `# Pedidos ao subdomínio isca (S-0066). A linha é escrita pelo Envoy só para o host virtual da isca, com formato
# fixo, na saída padrão, como a das recusas: a jail lê o journal (etiqueta possessio-edge) e a hora vem dele. O
# endereço é o que o Envoy decidiu (com a Cloudflare na frente, a entrada do X-Forwarded-For que ela pôs).

[Definition]
failregex = ^(?:\S+ )?possessio-edge(?:\[\d+\])?: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ possessio-edge trap ip=<ADDR> peer=\S+ code=\d{3} rid=\S*$
ignoreregex =
`

const filterModSecurity = header + `# Recusas do ModSecurity v3 (conector do nginx) no error.log do nginx. O endereço é o que o conector escreve
# logo depois do número da conexão, antes de qualquer dado do pedido: um "[client x.x.x.x]" ou "client: x.x.x.x"
# que o atacante ponha na URL ou num cabeçalho fica depois e não casa. Por isso não há regra para o "client:" do
# fim da linha.

[Definition]
failregex = ^\s*\[error\] \d+#\d+: \*\d+ \[client <ADDR>\] ModSecurity: Access denied with code \d{3}
ignoreregex =
datepattern = {^LN-BEG}%%Y/%%m/%%d %%H:%%M:%%S
`

// The helper reads zone, mode and token on the server; nothing secret goes on its command line (BK-BAN02), and a
// failure exits non-zero so fail2ban logs it instead of losing it (BK-BAN08).
const actionCloudflare = header + `# Bloqueio na Cloudflare (IP Access rule da zona) no ban, e remoção no unban.

[Definition]
actionstart =
actionstop =
actioncheck =
actionban = <helper> ban --jail <name> <ip>
actionunban = <helper> unban --jail <name> <ip>

[Init]
helper = ` + HelperPath + `
timeout = 90
allowipv6 = auto
`
