// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// O gate decide sobre o que o backend pode ler, não só sobre o que ele próprio interpretou. Em vez de uma lista
// de lugares onde um token pode estar, todo valor que o backend lê (todo cabeçalho fora Authorization e DPoP,
// todo cookie, toda a query, também depois de percent-decodificar) é varrido atrás de qualquer coisa com forma
// de JWT, onde quer que esteja dentro do valor (JSON, lista, texto). Token com cnf fora do Authorization é
// vinculado sem prova e nenhum modo o deixa passar (BK-X3); o sujeito de cada um entra na consulta ao cadastro
// nas rotas com aparelho. O parâmetro access_token na query, em qualquer grafia que um backend leia como ele, é
// recusado nas rotas de token (RFC 6750 §2.3 desaconselha; a rota do navegador legado fica com a aplicação).

// strayToken descreve o que foi achado fora do Authorization.
type strayToken struct {
	reason string   // "" quando nada força recusa por si
	subs   []string // sujeitos não verificados, só para perguntar ao cadastro
}

// maxScan limita o texto varrido por pedido; passar dele é recusa, não "nada achado".
const maxScan = 256 << 10

func strayTokens(rawPath string, headers map[string][]string) strayToken {
	var out strayToken
	sc := newScanner()
	// O caminho inteiro (segmentos, query e o que vier depois de #, que alguns servidores mantêm na query).
	sc.text(rawPath, 0)
	if _, q, ok := strings.Cut(rawPath, "?"); ok {
		sc.packedPairs(q)
		for _, part := range strings.FieldsFunc(q, func(r rune) bool { return r == '&' || r == ';' || r == '#' }) {
			name, _, _ := strings.Cut(part, "=")
			if accessTokenName(name) {
				out.reason = "token.QUERY"
			}
		}
	}
	for name, vals := range headers {
		switch name {
		case "authorization", "dpop":
			continue
		}
		for _, v := range vals {
			sc.text(v, 0)
			sc.packed(v)
			if name == "cookie" {
				sc.packedPairs(v)
			}
		}
		if name == "cookie" {
			for _, joined := range cookieChunks(vals) {
				sc.text(joined, 0)
			}
		}
	}
	switch {
	case sc.tooLarge:
		out.reason = "request.TOO_LARGE_TO_INSPECT"
	case sc.found:
		out.reason = "token.OUTSIDE_AUTHORIZATION"
	}
	out.subs = sc.subs
	return out
}

// cookieChunks junta cookies divididos em pedaços como os leitores fazem: pelo nome ("<nome>.0", "<nome>.1"...;
// "<nome>C1", "<nome>C2"...), em ordem de índice, qualquer que seja a ordem no cabeçalho; e todos os valores na
// ordem em que vieram.
func cookieChunks(vals []string) []string {
	type piece struct {
		idx int
		val string
	}
	groups := map[string][]piece{}
	var all strings.Builder
	for _, v := range vals {
		for _, part := range strings.Split(v, ";") {
			name, val, _ := strings.Cut(part, "=")
			name, val = strings.TrimSpace(name), strings.TrimSpace(val)
			// valor entre aspas: os leitores (npm cookie, Go net/http) tiram as aspas antes de juntar
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			all.WriteString(val)
			if m := chunkName.FindStringSubmatch(name); m != nil {
				if n, err := strconv.Atoi(m[2]); err == nil && n < 1000 {
					groups[m[1]] = append(groups[m[1]], piece{n, val})
				}
			}
		}
	}
	out := []string{all.String()}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		slices.SortStableFunc(g, func(a, b piece) int { return a.idx - b.idx })
		var b strings.Builder
		for _, p := range g {
			b.WriteString(p.val)
		}
		out = append(out, b.String())
	}
	return out
}

var chunkName = regexp.MustCompile(`^(.*?)(?:\.|C)([0-9]{1,3})$`)

// strayBody varre o corpo que a borda mandou como o resto do pedido (RFC 6750 §2.2: access_token em formulário;
// Spring, Laravel e Express leem o token do corpo).
func strayBody(body []byte, headers map[string][]string) (out strayToken, unknown bool) {
	// O backend lê o corpo depois de descomprimir (Express descomprime por padrão), ou ignora a codificação e lê o
	// corpo cru (PHP, Go net/http, Rack): o gate varre os dois. Codificação que o gate não abre, ou que não abre
	// inteira, é corpo não inspecionado (o cru ainda é varrido).
	sc := newScanner()
	// charset que o gate não lê (EBCDIC, por exemplo): Tomcat e ASP.NET decodificam o formulário com ele; o gate
	// não sabe o que o backend vai ler
	if !knownCharset(headers) {
		unknown = true
	}
	if encs := contentEncodings(headers); len(encs) > 0 {
		plain, complete := decodeBody(body, encs)
		unknown = unknown || !complete
		if plain != nil {
			sc.text(string(plain), 1) // o descomprimido gasta do orçamento de trabalho, não do recebido
			sc.packedBody(string(plain))
			out.merge(bodyNames(plain, headers))
		}
	}
	sc.text(string(body), 0)
	sc.packedBody(string(body))
	out.merge(bodyNames(body, headers))
	switch {
	case sc.tooLarge:
		out.reason = "request.TOO_LARGE_TO_INSPECT"
	case sc.found:
		out.reason = "token.OUTSIDE_AUTHORIZATION"
	}
	out.subs = append(out.subs, sc.subs...)
	return out, unknown
}

// packedBody aplica packed aos valores de formulário e aos textos JSON do corpo.
func (s *scanner) packedBody(t string) {
	s.packedPairs(t)
	for _, m := range jsonText.FindAllStringSubmatch(jsonUnescape(t), 1024) {
		s.packed(m[1])
	}
}

var jsonText = regexp.MustCompile(`"([^"]{24,})"`)

// knownCharset: o content-type não declara charset, ou declara um que o gate lê (o texto ASCII de um token aparece
// igual, ou depois das passagens de UTF-16/32 e UTF-7).
func knownCharset(headers map[string][]string) bool {
	for _, v := range headers["content-type"] {
		for _, p := range strings.Split(v, ";")[1:] {
			k, val, _ := strings.Cut(p, "=")
			if !strings.EqualFold(strings.TrimSpace(k), "charset") {
				continue
			}
			switch strings.ToLower(strings.Trim(strings.TrimSpace(val), `"`)) {
			case "utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin1", "iso-8859-15", "windows-1252", "cp1252",
				"utf-16", "utf-16le", "utf-16be", "utf-32", "utf-32le", "utf-32be", "utf-7":
			default:
				return false
			}
		}
	}
	return true
}

// contentEncodings lista as codificações declaradas, na ordem aplicada ("identity" fora).
func contentEncodings(headers map[string][]string) []string {
	var out []string
	for _, v := range headers["content-encoding"] {
		for _, e := range strings.Split(v, ",") {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" && e != "identity" {
				out = append(out, e)
			}
		}
	}
	return out
}

// decodeBody desfaz as codificações (a última aplicada primeiro) até maxScan bytes; complete diz se abriu tudo.
// deflate em HTTP é zlib (RFC 9110 §8.4.1.2); alguns clientes mandam deflate cru, e o gate aceita os dois.
func decodeBody(body []byte, encs []string) (plain []byte, complete bool) {
	if len(encs) > 4 {
		return nil, false
	}
	cur := body
	for i := len(encs) - 1; i >= 0; i-- {
		var rd io.Reader
		switch encs[i] {
		case "gzip", "x-gzip":
			z, err := gzip.NewReader(bytes.NewReader(cur))
			if err != nil {
				return nil, false
			}
			rd = z
		case "deflate":
			if z, err := zlib.NewReader(bytes.NewReader(cur)); err == nil {
				rd = z
			} else {
				rd = flate.NewReader(bytes.NewReader(cur))
			}
		default:
			return nil, false
		}
		next, err := io.ReadAll(io.LimitReader(rd, maxScan+1))
		if len(next) > maxScan {
			return next[:maxScan], false // o resto não é visto: parcial, como corpo cortado pela borda
		}
		if err != nil {
			if len(next) == 0 {
				return nil, false
			}
			return next, false
		}
		cur = next
	}
	return cur, true
}

// bodyNames procura nomes de campo lidos como access_token no formulário, no multipart e nas chaves JSON.
func bodyNames(body []byte, headers map[string][]string) strayToken {
	var out strayToken
	ct := strings.ToLower(strings.Join(headers["content-type"], ","))
	names := []string{}
	mt, _, _ := strings.Cut(ct, ";")
	switch mt = strings.TrimSpace(mt); {
	case strings.Contains(ct, "x-www-form-urlencoded"), mt == "":
		for _, part := range strings.FieldsFunc(string(body), func(r rune) bool { return r == '&' || r == ';' }) {
			name, _, _ := strings.Cut(part, "=")
			names = append(names, name)
		}
	case strings.Contains(ct, "multipart/"):
		for _, m := range multipartName.FindAllStringSubmatch(string(body), 64) {
			names = append(names, m[1])
		}
	}
	// chaves JSON em qualquer lugar do corpo (com escapes desfeitos), como os leitores de req.body
	for _, m := range jsonKey.FindAllStringSubmatch(jsonUnescape(string(body)), 1024) {
		names = append(names, m[1])
	}
	for _, n := range names {
		if accessTokenName(n) {
			out.reason = "token.QUERY"
		}
	}
	return out
}

var (
	multipartName = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*?\bname="([^"]{0,128})"`)
	jsonKey       = regexp.MustCompile(`"([^"]{1,64})"\s*:`)
)

// bodyCanCarryToken: o pedido declara corpo, e o tipo não é um dos binários conhecidos. Formulário, JSON,
// multipart, tipo ausente, sem tipo de mídia (";charset=...", que Rack lê como formulário) ou desconhecido podem
// levar um token que o backend lê.
func bodyCanCarryToken(h map[string][]string, someBody bool) bool {
	declared := someBody || len(h["transfer-encoding"]) > 0 // HTTP/2 não manda content-length
	for _, v := range h["content-length"] {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err != nil || n != 0 {
			declared = true // ilegível também é "pode ter corpo"
		}
	}
	if !declared {
		return false
	}
	cts := h["content-type"]
	if len(cts) != 1 {
		return true
	}
	mt, _, _ := strings.Cut(strings.ToLower(cts[0]), ";")
	mt = strings.TrimSpace(mt)
	for _, p := range []string{"image/", "audio/", "video/", "font/"} {
		if strings.HasPrefix(mt, p) {
			return false
		}
	}
	switch mt {
	case "application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/jose",
		"application/jwt":
		return false
	}
	return true
}

// methodOverrides lista os métodos pedidos por override no cabeçalho, na query e no corpo visto (formulário,
// multipart, JSON). Conta todo campo cujo nome um backend lê como _method: percent-decodificado e com as trocas do
// PHP ("." , " " e "[" viram "_"). ambiguous: há um campo assim no corpo e o valor não se lê.
func methodOverrides(req *CheckRequest) (out []string, ambiguous bool) {
	for _, h := range []string{"x-http-method-override", "x-http-method", "x-method-override"} {
		for _, v := range req.Headers[h] {
			out = append(out, strings.TrimSpace(v))
		}
	}
	form := func(q string) (names int) {
		for _, part := range strings.FieldsFunc(q, func(r rune) bool { return r == '&' || r == ';' }) {
			name, val, _ := strings.Cut(part, "=")
			if methodName(name) {
				out = append(out, lenientUnescape(strings.ReplaceAll(val, "+", " ")))
				names++
			}
		}
		return names
	}
	if _, q, ok := strings.Cut(req.RawPath, "?"); ok {
		form(q)
	}
	if len(req.Body) == 0 {
		return out, false
	}
	bodies := []string{string(req.Body)}
	if encs := contentEncodings(req.Headers); len(encs) > 0 {
		if plain, _ := decodeBody(req.Body, encs); plain != nil {
			bodies = append(bodies, string(plain))
		}
	}
	for _, text := range bodies {
		form(text)
		for _, m := range multipartField.FindAllStringSubmatch(text, 256) {
			if methodName(m[1]) {
				v := multipartValue(text, m[0])
				if v == nil {
					ambiguous = true
					continue
				}
				out = append(out, strings.TrimSpace(*v))
			}
		}
		un := jsonUnescape(text)
		for _, m := range jsonKey.FindAllStringSubmatchIndex(un, 1024) {
			if !methodName(un[m[2]:m[3]]) {
				continue
			}
			if v := jsonStringValue.FindStringSubmatch(un[m[1]:]); v != nil {
				out = append(out, v[1])
			} else {
				ambiguous = true
			}
		}
	}
	return out, ambiguous
}

// methodName: o nome é lido como _method por algum backend.
func methodName(name string) bool {
	n := name
	for range 3 {
		n = lenientUnescape(n)
	}
	n = strings.Map(func(r rune) rune {
		if r == '.' || r == ' ' || r == '[' {
			return '_'
		}
		return r
	}, strings.TrimSpace(n))
	return strings.EqualFold(n, "_method")
}

// multipartValue lê o valor da parte que começa em header (até a linha em branco e a próxima quebra).
func multipartValue(text, header string) *string {
	i := strings.Index(text, header)
	if i < 0 {
		return nil
	}
	rest := text[i+len(header):]
	k := strings.Index(rest, "\r\n\r\n")
	sep := 4
	if n := strings.Index(rest, "\n\n"); n >= 0 && (k < 0 || n < k) {
		k, sep = n, 2
	}
	if k < 0 {
		return nil
	}
	v := rest[k+sep:]
	if e := strings.IndexAny(v, "\r\n"); e >= 0 {
		v = v[:e]
	} else if len(v) > 64 {
		return nil
	}
	return &v
}

var (
	multipartField  = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*?\bname="?([^";\r\n]{0,128})"?[^\r\n]*`)
	jsonStringValue = regexp.MustCompile(`^\s*"([^"]{0,32})"`)
)

// merge junta o achado de outra parte do pedido; recusa forte (token vinculado, grande demais) vence token.QUERY.
func (s *strayToken) merge(o strayToken) {
	if o.reason != "" && (s.reason == "" || s.reason == "token.QUERY") {
		s.reason = o.reason
	}
	s.subs = append(s.subs, o.subs...)
}

// accessTokenName diz se um nome de parâmetro é lido como access_token por algum backend: percent-decodificado,
// sem caixa, com ".", " ", "+", "[" e "-" no lugar do "_" (PHP), e cortado no primeiro "[" ou NUL.
func accessTokenName(name string) bool {
	n := name
	for range 3 {
		n = lenientUnescape(n)
	}
	n = strings.ToLower(n)
	if i := strings.IndexAny(n, "\x00"); i >= 0 {
		n = n[:i]
	}
	n = strings.TrimSuffix(n, "[]")
	var b strings.Builder
	for _, r := range n {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r == '_' || r == '.' || r == ' ' || r == '+' || r == '[' || r == '-':
			b.WriteRune('_')
		}
	}
	return strings.Trim(b.String(), "_") == "access_token"
}

// identitySpelling recusa um cabeçalho de identidade escrito com outra grafia ("_" no lugar de "-"). A forma
// canônica vinda de fora é só removida, como sempre; a grafia estranha é a ambiguidade que um backend CGI ou WSGI
// lê como a canônica, e por isso é recusada em todos os modos.
func identitySpelling(headers map[string][]string, reserved []string) bool {
	set := map[string]bool{}
	for _, h := range reserved {
		set[h] = true
	}
	for h := range headers {
		l := strings.ToLower(h)
		n := strings.ReplaceAll(l, "_", "-")
		if n == l {
			continue
		}
		if set[n] || strings.HasPrefix(n, "x-possessio-") || n == xfccHeader {
			return true
		}
	}
	return false
}

// lowerHeaders junta as chaves com caixa diferente numa só, em minúsculas, na ordem em que vieram: o gate.Check
// público não pode depender de o adaptador já ter baixado a caixa.
func lowerHeaders(h map[string][]string) map[string][]string {
	clean := true
	for k := range h {
		if k != strings.ToLower(k) {
			clean = false
			break
		}
	}
	if clean {
		return h
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		l := strings.ToLower(k)
		out[l] = append(out[l], v...)
	}
	return out
}

type jwtScan struct {
	found bool // um JWT com cnf, ou grande demais para ler o cnf
	subs  []string
}

// scanner procura tokens em todo texto que um backend pode ler, também depois das decodificações que backends
// fazem: percent-decodificação de cada par (um %zz inválido não esconde o resto), escapes de string JSON e base64
// (Basic, cookies empacotados). Passar do orçamento é recusa, não "nada achado".
type scanner struct {
	seenJWT  map[string]bool
	seenText map[string]bool
	budget   int // texto recebido (camada 0)
	work     int // texto decodificado e cabeçalhos testados (camadas seguintes): limita o custo, não o pedido
	found    bool
	tooLarge bool
	subs     []string
}

func newScanner() *scanner {
	return &scanner{seenJWT: map[string]bool{}, seenText: map[string]bool{}, budget: maxScan, work: maxWork}
}

// maxWork limita o trabalho das decodificações por pedido (cada camada pode repetir o texto): passar dele é recusa.
const maxWork = 32 * maxScan

const maxDecodeDepth = 4

// b64StdRune: letra, dígito, "+" ou "/" em ASCII, o alfabeto do base64 padrão sem preenchimento; compara a runa
// direto, sem convertê-la em byte.
func b64StdRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/'
}

func isB64(c byte) bool { return alnum(c) || c == '-' || c == '_' || c == '+' || c == '/' || c == '=' }

func (s *scanner) text(t string, depth int) {
	if t == "" || s.seenText[t] {
		return
	}
	s.seenText[t] = true
	if depth == 0 {
		s.budget -= len(t)
	} else {
		s.work -= len(t)
	}
	if s.budget < 0 || s.work < 0 {
		s.tooLarge = true
		return
	}
	s.scanJWTs(t)
	if depth >= maxDecodeDepth {
		return
	}
	// UTF-16/32: o texto com os bytes zero tirados (o backend transcodifica)
	if strings.IndexByte(t, 0) >= 0 {
		s.text(strings.ReplaceAll(t, "\x00", ""), depth+1)
	}
	if strings.IndexByte(t, '%') >= 0 {
		if d := lenientUnescape(t); d != t {
			s.text(d, depth+1)
		}
	}
	if strings.IndexByte(t, '\\') >= 0 {
		if d := jsonUnescape(t); d != t {
			s.text(d, depth+1)
		}
	}
	// UTF-7 ("+AC4-" é "."; o "-" final é opcional antes de um caractere fora do base64, RFC 2152): body-parser e
	// iconv-lite aceitam charset=utf-7 no JSON
	if strings.IndexByte(t, '+') >= 0 {
		if d := utf7Decode(t); d != t {
			s.text(d, depth+1)
		}
	}
	// Base64 empacotando outra coisa (Basic, cookies "base64-<...>", "nome=<...>"): cada sequência longa sem ponto,
	// partida nos "=" do meio e decodificada nos quatro alinhamentos, para nenhum prefixo esconder o resto.
	for i := 0; i < len(t); {
		if !isB64(t[i]) {
			i++
			continue
		}
		j := i
		for j < len(t) && isB64(t[j]) {
			j++
		}
		if j-i >= minPacked && (j >= len(t) || t[j] != '.') && (i == 0 || t[i-1] != '.') {
			for _, run := range strings.Split(t[i:j], "=") {
				for off := 0; off < 4 && len(run)-off >= minPacked; off++ {
					if d, ok := decodeB64Text(run[off:]); ok {
						s.text(d, depth+1)
					}
				}
			}
		}
		i = j
	}
}

// minPacked é a menor sequência base64 que vale decodificar: nenhum JWT cabe em menos.
const minPacked = 24

// packed lê o valor inteiro como os decodificadores tolerantes (PHP base64_decode, Node Buffer.from): todo caractere
// fora do alfabeto é pulado, onde quer que esteja. Sem isto, um "." ou "!" no meio esconde o token do gate e não do
// backend. O PHP também pula "-" e "_", que o Node lê como "+" e "/": valem as duas leituras. Valor sem caractere
// estranho já é visto por text.
func (s *scanner) packed(v string) {
	v = lenientUnescape(v)
	if !strings.ContainsFunc(v, func(r rune) bool { return !b64StdRune(r) }) {
		return // nada a pular: text já lê o valor como está
	}
	url, std := make([]byte, 0, len(v)), make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		if c := v[i]; isB64(c) && c != '=' {
			url = append(url, c)
			if c != '-' && c != '_' {
				std = append(std, c)
			}
		}
	}
	if len(url) != len(v) && len(url) >= minPacked {
		if d, ok := decodeB64Text(string(url)); ok {
			s.text(d, 1)
		}
	}
	if len(std) != len(url) && len(std) >= minPacked {
		if d, ok := decodeB64Text(string(std)); ok {
			s.text(d, 1)
		}
	}
}

// packedPairs aplica packed ao valor de cada par "nome=valor" de uma query, de um formulário ou de um cookie.
func (s *scanner) packedPairs(t string) {
	for _, part := range strings.FieldsFunc(t, func(r rune) bool { return r == '&' || r == ';' }) {
		if _, val, ok := strings.Cut(part, "="); ok {
			s.packed(val)
		}
	}
}

// decodeB64Text decodifica base64 (padrão ou URL) como texto: byte que não é UTF-8 válido ou controle (fora NUL,
// que a passagem UTF-16 trata) vira espaço, para um "usuário" Latin-1 no Basic não esconder o resto. O caractere
// que sobra no fim é ignorado, como fazem PHP e Node, e os dois alfabetos podem vir misturados.
func decodeB64Text(run string) (string, bool) {
	seg := urlToStd.Replace(strings.TrimRight(run, "="))
	if len(seg)%4 == 1 {
		seg = seg[:len(seg)-1]
	}
	b, err := base64.RawStdEncoding.DecodeString(seg)
	if err != nil || !hasText(b) {
		return "", false
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' && r != 0 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(string(b), " ")), true
}

// urlToStd leva o alfabeto URL ao padrão; montado uma vez (montar um Replacer por chamada dominava o custo).
var urlToStd = strings.NewReplacer("-", "+", "_", "/")

// hasText: há um trecho de texto em que um token caberia. Um arquivo binário em base64, ou um alinhamento errado, não
// tem nenhum, e não vale as passagens seguintes.
func hasText(b []byte) bool {
	n := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f || c == 0 || c == '\t' || c == '\n' || c == '\r' {
			if n++; n >= minPacked {
				return true
			}
		} else {
			n = 0
		}
	}
	return false
}

// utf7Decode desfaz os trechos "+<base64>-" de UTF-7 (RFC 2152; "+-" é "+") e deixa o resto como está.
func utf7Decode(t string) string {
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		if t[i] != '+' {
			b.WriteByte(t[i])
			continue
		}
		j := i + 1
		for j < len(t) && (alnum(t[j]) || t[j] == '+' || t[j] == '/') {
			j++
		}
		if j == i+1 {
			if j < len(t) && t[j] == '-' {
				b.WriteByte('+')
				i = j
				continue
			}
			b.WriteByte('+')
			continue
		}
		seg := t[i+1 : j]
		if len(seg)%4 == 1 {
			seg = seg[:len(seg)-1]
		}
		raw, err := base64.RawStdEncoding.DecodeString(seg)
		if err != nil || len(raw) < 2 {
			b.WriteByte('+')
			continue
		}
		units := make([]uint16, len(raw)/2)
		ascii := false
		for k := range units {
			units[k] = uint16(raw[2*k])<<8 | uint16(raw[2*k+1])
			ascii = ascii || units[k] < 0x80
		}
		if !ascii { // nada de um token aqui: é um "+" comum, como os de um base64
			b.WriteByte('+')
			continue
		}
		b.WriteString(string(utf16.Decode(units)))
		i = j - 1
		if j < len(t) && t[j] == '-' {
			i = j
		}
	}
	return b.String()
}

// lenientUnescape decodifica cada %XX válido e deixa o resto como está, como fazem os leitores de query e cookie
// que decodificam par a par.
func lenientUnescape(t string) string {
	if !strings.Contains(t, "%") {
		return t
	}
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		if t[i] == '%' && i+2 < len(t) && isHex(t[i+1]) && isHex(t[i+2]) {
			b.WriteByte(unhex(t[i+1])<<4 | unhex(t[i+2]))
			i += 2
			continue
		}
		b.WriteByte(t[i])
	}
	return b.String()
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// jsonUnescape desfaz os escapes de string JSON (\uXXXX, \/, \" ...) onde quer que estejam no texto.
func jsonUnescape(t string) string {
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		if t[i] != '\\' || i+1 >= len(t) {
			b.WriteByte(t[i])
			continue
		}
		switch c := t[i+1]; c {
		case 'u':
			if i+5 < len(t) {
				if n, err := strconv.ParseUint(t[i+2:i+6], 16, 16); err == nil && n <= 0xFFFF { // quatro dígitos hex: cabe em rune (gosec G115)
					b.WriteRune(rune(n))
					i += 5
					continue
				}
			}
			b.WriteByte(t[i])
		case '/', '"', '\\':
			b.WriteByte(c)
			i++
		default:
			b.WriteByte(t[i])
		}
	}
	return b.String()
}

// scanJWTs acha todo JWT no texto, onde quer que comece: para cada par de pontos, as posições da sequência antes
// do primeiro ponto que podem começar um cabeçalho JSON ("ey" ou "ew": '{' seguido de aspas, espaço ou quebra),
// da mais à esquerda e depois da direita para a esquerda, não só a mais à esquerda (um "v1.0/" antes do token não o
// esconde) e sem limite de tentativas que um cabeçalho longo (x5c) esgote. Cada tentativa gasta do orçamento de
// trabalho. Com cnf, ou cnf ilegível, é vinculado; o sub de qualquer um só vai ao cadastro.
func (s *scanner) scanJWTs(text string) {
	for i := 0; i < len(text) && !s.tooLarge; i++ {
		if text[i] != '.' {
			continue
		}
		p := i + 1
		for p < len(text) && isB64(text[p]) {
			p++
		}
		if p == i+1 || p >= len(text) || text[p] != '.' {
			continue
		}
		q := p + 1
		for q < len(text) && isB64(text[q]) {
			q++
		}
		h := i - 1
		for h >= 0 && isB64(text[h]) {
			h--
		}
		starts := []int{}
		if h+1 < i {
			starts = append(starts, h+1)
		}
		for st := i - 2; st > h+1; st-- {
			if text[st] == 'e' && (text[st+1] == 'y' || text[st+1] == 'w') {
				starts = append(starts, st)
			}
		}
		for _, st := range starts {
			if text[st] != 'e' {
				continue
			}
			s.work -= i - st
			if s.work < 0 {
				s.tooLarge = true
				return
			}
			if !jsonHeader(text[st:i]) {
				continue
			}
			cand := text[st:q]
			if s.seenJWT[cand] {
				break
			}
			s.seenJWT[cand] = true
			if cnfAmbiguous(cand) {
				s.found = true
			}
			if claims := unverifiedClaims(cand); claims != nil {
				if _, ok := claims["cnf"]; ok {
					s.found = true
				}
				switch sub := claims["sub"].(type) {
				case string:
					if sub != "" {
						s.subs = append(s.subs, sub)
					}
				case nil:
				case bool:
					s.subs = append(s.subs, strconv.FormatBool(sub))
				case map[string]any, []any:
					// sub objeto ou lista: não dá para saber como o backend o lê; não sei não vale como não
					s.found = true
				default:
					// sub número: o backend pode lê-lo como texto; pergunta ao cadastro assim
					if t := subText(sub); t != "" {
						s.subs = append(s.subs, t)
					}
				}
			}
			break
		}
	}
}

// jsonHeader: o trecho é base64 de um objeto JSON (cabeçalho de JWT).
func jsonHeader(seg string) bool {
	seg = strings.TrimRight(seg, "=")
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(seg); err == nil {
			t := strings.TrimSpace(string(b))
			return strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}")
		}
	}
	return false
}

// scanDecoded aplica o scanner a um texto só.
func scanDecoded(text string) jwtScan {
	sc := newScanner()
	sc.text(text, 0)
	if _, cred, ok := strings.Cut(text, " "); ok { // "Basic <credencial>"
		sc.packed(cred)
	}
	return jwtScan{found: sc.found || sc.tooLarge, subs: sc.subs}
}

// legacyBrowserAuthorization: na rota do navegador legado (reonboard), um Authorization único que o gate não lê
// como token ("Bearer 1|abc", vazio) é da aplicação e segue com ela, desde que nada nele possa ser um token
// vinculado (nenhum JWT com cnf, nem grande demais para ler) e que não venha prova DPoP nem esquema DPoP.
// Fora dessa rota, ilegível continua recusado em todos os modos.
func legacyBrowserAuthorization(require string, proof credentialState, values []string) bool {
	if require != "reonboard" || proof != credentialAbsent || len(values) != 1 || len(values[0]) > maxTokenLength {
		return false
	}
	scheme, _, _ := strings.Cut(strings.TrimSpace(values[0]), " ")
	if strings.EqualFold(scheme, "dpop") {
		return false
	}
	return !scanDecoded(values[0]).found
}
