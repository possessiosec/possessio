// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"unicode"

	"possessiosec.com/possessio/go/telemetry"
)

// ProductVersion entra nos cabeçalhos CEF e LEEF.
const ProductVersion = "0.2.0-dev"

// printASCII deixa só PRINTUSASCII (33..126) e corta em max; vazio vira NILVALUE (RFC 5424 §6.2).
func printASCII(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < max; i++ {
		if s[i] >= 33 && s[i] <= 126 {
			b.WriteByte(s[i])
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// sdValue escapa PARAM-VALUE: '"', '\' e ']' recebem '\' (RFC 5424 §6.3.3). Controles viram espaço.
func sdValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '"' || r == '\\' || r == ']':
			b.WriteByte('\\')
			b.WriteRune(r)
		case unicode.IsControl(r) || r == 0x2028 || r == 0x2029:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Format monta a mensagem RFC 5424 completa (sem moldura de transporte).
func Format(e telemetry.Event, d Destination, procID string) ([]byte, error) {
	if d.Facility < 0 || d.Facility > 23 {
		return nil, errors.New("syslog: facility")
	}
	sev := int(e.Severity)
	if sev < 0 || sev > 7 {
		sev = int(telemetry.Info)
	}
	host := d.Hostname
	if host == "" {
		host = e.Host
	}
	var b strings.Builder
	b.WriteByte('<')
	b.WriteString(strconv.Itoa(d.Facility*8 + sev))
	b.WriteString(">1 ")
	b.WriteString(e.TS.UTC().Format("2006-01-02T15:04:05.000000Z"))
	b.WriteByte(' ')
	b.WriteString(printASCII(host, 255))
	b.WriteByte(' ')
	b.WriteString(printASCII("possessio-"+e.Source, 48))
	b.WriteByte(' ')
	b.WriteString(printASCII(procID, 128))
	b.WriteByte(' ')
	b.WriteString(printASCII(e.Type, 32))
	b.WriteString(" [possessio@")
	b.WriteString(strconv.Itoa(d.PEN))
	for _, kv := range [][2]string{{"v", "1"}, {"id", e.ID}, {"tenant", e.Tenant}, {"source", e.Source}, {"type", e.Type}, {"reason", e.Reason}} {
		b.WriteByte(' ')
		b.WriteString(kv[0])
		b.WriteString(`="`)
		b.WriteString(sdValue(kv[1]))
		b.WriteByte('"')
	}
	b.WriteString("] ")
	if d.BOM {
		b.WriteString("\xef\xbb\xbf")
	}
	switch d.Format {
	case "json", "":
		b.Write(oneLine(e.JSON()))
	case "cef":
		b.WriteString(CEF(e))
	case "leef":
		b.WriteString(LEEF(e))
	case "ocsf": // OCSF 1.10.0 em JSON (BK-T90)
		b.Write(oneLine([]byte(OCSF(e))))
	default:
		return nil, errors.New("syslog: format")
	}
	return []byte(b.String()), nil
}

// oneLine garante que o JSON não tem quebra de linha crua (o Quote já escapa controles; isto é a segunda linha).
// Também escapa U+2028, U+2029 e U+0085, que o server.Quote deixa crus para manter os bytes já
// assinados estáveis (asserções e log encadeado) e que alguns receptores tratam como fim de linha. No JSON eles só aparecem dentro de strings, onde
// o escape \uXXXX é equivalente.
func oneLine(j []byte) []byte {
	if bytes.Contains(j, []byte("\u2028")) || bytes.Contains(j, []byte("\u2029")) || bytes.Contains(j, []byte("\u0085")) {
		j = bytes.ReplaceAll(j, []byte("\u2028"), []byte(`\u2028`))
		j = bytes.ReplaceAll(j, []byte("\u2029"), []byte(`\u2029`))
		j = bytes.ReplaceAll(j, []byte("\u0085"), []byte(`\u0085`))
	}
	for i, c := range j {
		if c == '\n' || c == '\r' {
			j[i] = ' '
		}
	}
	return j
}

// headerField escapa um campo de cabeçalho CEF ou LEEF: '\' e '|' com '\'; controles viram espaço.
func headerField(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\' || r == '|':
			b.WriteByte('\\')
			b.WriteRune(r)
		case unicode.IsControl(r) || r == 0x2028 || r == 0x2029:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// cefValue escapa valor de extensão CEF: '\' e '=' com '\', LF como \n, CR como \r; outros controles viram espaço.
func cefValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\' || r == '=':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case unicode.IsControl(r) || r == 0x2028 || r == 0x2029:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// cefSeverity leva 0..7 do syslog para 10..0 do CEF.
func cefSeverity(s telemetry.Severity) int {
	return [...]int{10, 9, 8, 7, 5, 3, 1, 0}[min(max(int(s), 0), 7)]
}

// camel faz possessio + CamelCase de uma chave snake_case: device_id vira possessioDeviceId.
func camel(k string) string {
	var b strings.Builder
	b.WriteString("possessio")
	up := true
	for _, r := range k {
		if r == '_' {
			up = true
			continue
		}
		if up {
			r = unicode.ToUpper(r)
			up = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// CEF é o corpo CEF:0 (ArcSight).
func CEF(e telemetry.Event) string {
	var b strings.Builder
	b.WriteString("CEF:0|Possessio|")
	b.WriteString(headerField("Possessio " + e.Source))
	b.WriteByte('|')
	b.WriteString(headerField(ProductVersion))
	b.WriteByte('|')
	b.WriteString(headerField(e.Type))
	b.WriteByte('|')
	b.WriteString(headerField(e.Reason))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(cefSeverity(e.Severity)))
	b.WriteByte('|')
	pairs := [][2]string{{"rt", strconv.FormatInt(e.TS.UnixMilli(), 10)}}
	if e.Host != "" {
		pairs = append(pairs, [2]string{"dvchost", e.Host})
	}
	pairs = append(pairs, [2]string{"outcome", e.Outcome}, [2]string{"cat", e.Type}, [2]string{"externalId", e.ID},
		[2]string{"possessioTenant", e.Tenant}, [2]string{"possessioSource", e.Source})
	if e.Component != "" {
		pairs = append(pairs, [2]string{"possessioComponent", e.Component})
	}
	for _, k := range e.AttrKeys() {
		pairs = append(pairs, [2]string{camel(k), telemetry.AttrString(e.Attrs[k])})
	}
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(p[0])
		b.WriteByte('=')
		b.WriteString(cefValue(p[1]))
	}
	return b.String()
}

// leefValue troca tab, CR, LF e outros controles por espaço: o tab é o delimitador declarado.
func leefValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// LEEF é o corpo LEEF 2.0 (QRadar), com tab declarado como x09.
func LEEF(e telemetry.Event) string {
	var b strings.Builder
	b.WriteString("LEEF:2.0|Possessio|")
	b.WriteString(headerField("Possessio " + e.Source))
	b.WriteByte('|')
	b.WriteString(headerField(ProductVersion))
	b.WriteByte('|')
	b.WriteString(headerField(e.Type))
	b.WriteString("|x09|")
	sev := cefSeverity(e.Severity)
	if sev < 1 {
		sev = 1
	}
	pairs := [][2]string{{"devTime", e.TS.UTC().Format("2006-01-02T15:04:05.000-0700")}, {"devTimeFormat", "yyyy-MM-dd'T'HH:mm:ss.SSSZ"},
		{"sev", strconv.Itoa(sev)}, {"cat", e.Type}, {"eventId", e.ID}, {"reason", e.Reason}, {"outcome", e.Outcome},
		{"tenant", e.Tenant}, {"source", e.Source}}
	if e.Host != "" {
		pairs = append(pairs, [2]string{"identHostName", e.Host})
	}
	if e.Component != "" {
		pairs = append(pairs, [2]string{"component", e.Component})
	}
	reserved := map[string]bool{}
	for _, p := range pairs {
		reserved[p[0]] = true
	}
	for _, k := range e.AttrKeys() {
		key := k
		if reserved[key] {
			key = camel(k)
		}
		pairs = append(pairs, [2]string{key, telemetry.AttrString(e.Attrs[k])})
	}
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('\t')
		}
		b.WriteString(p[0])
		b.WriteByte('=')
		b.WriteString(leefValue(p[1]))
	}
	return b.String()
}
