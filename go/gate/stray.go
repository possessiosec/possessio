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
	"math/bits"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"possessiosec.com/possessio/go/bodylimit"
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
	toks   []string // o token de onde veio cada um de subs, na mesma posição (a assinatura decide se ele vai ao cadastro)
	work   int      // bytes que a varredura tirou do saldo do pedido: recebido, decodificado e testado
	steps  int      // iterações dos laços de varredura e decodificação: cresce linear com o pedido (escala, não teto)
}

// maxScan limita o texto varrido por pedido; passar dele é recusa, não "nada achado".
const maxScan = 256 << 10

func strayTokens(rawPath string, headers map[string][]string) strayToken {
	return strayTokensIn(rawPath, headers, newWorkBudget())
}

// strayTokensIn varre caminho e cabeçalhos gastando do orçamento do pedido.
func strayTokensIn(rawPath string, headers map[string][]string, work *workBudget) strayToken {
	var out strayToken
	sc := newScanner(work)
	// O caminho inteiro (segmentos, query e o que vier depois de #, que alguns servidores mantêm na query).
	sc.text(rawPath, 0)
	if _, q, ok := strings.Cut(rawPath, "?"); ok {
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
	out.subs, out.toks = sc.subs, sc.toks
	out.work = sc.spent()
	out.steps = sc.steps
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
func strayBody(body []byte, headers map[string][]string) (strayToken, bool) {
	return strayBodyIn(body, headers, newWorkBudget())
}

// strayBodyIn varre o corpo gastando do orçamento do pedido (o mesmo dos cabeçalhos).
func strayBodyIn(body []byte, headers map[string][]string, work *workBudget) (out strayToken, unknown bool) {
	// O backend lê o corpo depois de descomprimir (Express descomprime por padrão), ou ignora a codificação e lê o
	// corpo cru (PHP, Go net/http, Rack): o gate varre os dois. Codificação que o gate não abre, ou que não abre
	// inteira, é corpo não inspecionado (o cru ainda é varrido).
	sc := newScanner(work)
	// BK-UL04: o teto de texto recebido do corpo cresce com o saldo do pedido, uma parte de maxScan por bodylimit.BudgetUnit
	// começado: o corpo inteiro de uma aplicação com limite acima de maxScan é lido, nunca recusado por tamanho.
	sc.budget = max(1, work.scale) * maxScan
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
			out.merge(bodyNames(plain, headers))
		}
	}
	sc.text(string(body), 0)
	out.merge(bodyNames(body, headers))
	switch {
	case sc.tooLarge:
		out.reason = "request.TOO_LARGE_TO_INSPECT"
	case sc.found:
		out.reason = "token.OUTSIDE_AUTHORIZATION"
	}
	out.subs, out.toks = append(out.subs, sc.subs...), append(out.toks, sc.toks...)
	out.work += sc.spent()
	out.steps += sc.steps
	return out, unknown
}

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
		for _, m := range dispositions(string(body), 130, multipartName) {
			names = append(names, m[1])
		}
	}
	// chaves JSON em qualquer lugar do corpo (com escapes desfeitos), como os leitores de req.body
	for _, m := range jsonKey.FindAllStringSubmatch(jsonUnescape(string(body)), -1) {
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
		for _, m := range dispositions(text, 0, multipartField) {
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
		for _, m := range jsonKey.FindAllStringSubmatchIndex(un, -1) {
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
	if strings.IndexByte(name, '%') < 0 && len(strings.TrimSpace(name)) != len("_method") {
		return false
	}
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

// dispositions aplica re a cada Content-Disposition do texto, todos: um limite de quantos olhar esconderia o campo que
// vem depois dele. O nome do cabeçalho é achado pelo dois-pontos, e a expressão só vê a linha dele (mais tail bytes):
// sem um começo literal, ela percorreria o corpo inteiro devagar.
func dispositions(text string, tail int, re *regexp.Regexp) (out [][]string) {
	const name = "content-disposition"
	for i := 0; i < len(text); i++ {
		k := strings.IndexByte(text[i:], ':')
		if k < 0 {
			return out
		}
		i += k
		if i < len(name) || !strings.EqualFold(text[i-len(name):i], name) {
			continue
		}
		end := len(text)
		if e := strings.IndexAny(text[i:], "\r\n"); e >= 0 {
			end = i + e
		}
		if m := re.FindStringSubmatch(text[i-len(name) : min(end+tail, len(text))]); m != nil {
			out = append(out, m)
		}
		i = end
	}
	return out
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
	s.subs, s.toks = append(s.subs, o.subs...), append(s.toks, o.toks...)
	s.work += o.work
	s.steps += o.steps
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
		if set[n] || strings.HasPrefix(n, "x-possessio-") || n == xfccHeader || n == "client-cert" || n == "client-cert-chain" {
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
	toks  []string // o token de cada um de subs
}

// scanner procura tokens em todo texto que um backend pode ler, também depois das decodificações que backends
// fazem: percent-decodificação de cada par (um %zz inválido não esconde o resto), escapes de string JSON e base64
// (Basic, cookies empacotados). Passar do orçamento é recusa, não "nada achado".
type scanner struct {
	seenJWT  map[string]bool
	seenText map[string]bool
	budget   int         // texto recebido (camada 0)
	work     *workBudget // saldo de trabalho do pedido inteiro, dividido com os outros scanners do mesmo pedido
	used     int         // trabalho que este scanner tirou do saldo: recv, read e o decodificado e testado
	recv     int         // texto recebido (camada 0)
	booked   int         // passos já tirados do saldo do pedido
	steps    int         // iterações dos laços (também os dos decodificadores): o teste de escala exige que cresça linear
	found    bool
	tooLarge bool
	subs     []string
	toks     []string // o token de cada um de subs
}

// spent é o trabalho que este scanner tirou do saldo do pedido: o recebido e o decodificado e testado.
func (s *scanner) spent() int { return s.used }

// charge tira n do saldo do pedido.
func (s *scanner) charge(n int) {
	s.work.left -= n
	s.used += n
}

func newScanner(work *workBudget) *scanner {
	return &scanner{seenJWT: map[string]bool{}, seenText: map[string]bool{}, budget: maxScan, work: work}
}

// workBudget é o trabalho de decodificação e de busca que um pedido inteiro pode gastar: caminho, cabeçalhos e corpo
// tiram do mesmo saldo. Passar dele é recusa (request.TOO_LARGE_TO_INSPECT), nunca passagem sem inspeção.
type workBudget struct {
	left  int // bytes recebidos, decodificados e testados
	steps int // iterações dos laços: o que custa CPU sem aparecer nos bytes
	// scale é bodylimit.Budget do corpo (BK-UL04): o pedido começou com scale vezes maxRequestWork e maxRequestSteps.
	// Zero vale 1, o saldo de sempre.
	scale int

	slow       chan struct{} // vagas das buscas caras; nil = sem fila
	held, busy bool
}

// Uma busca que passa de slowSteps (perto de 1 ms; um pedido comum fica muito abaixo) só continua com uma vaga, e há uma
// vaga para cada dois processadores, ao menos uma. Sem isso, pedidos montados para custar caro ocupam todos os
// processadores e os comuns esperam atrás deles até o prazo da borda (0,25 s). Quem não consegue vaga em slowWait é
// recusado com 503 (unavailable.BUSY): o que não foi lido não passa.
const (
	slowSteps = 128 << 10
	slowWait  = 100 * time.Millisecond
)

func slowLane() chan struct{} { return make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)) }

// enter pega a vaga quando a busca fica cara; false: não houve vaga a tempo.
func (w *workBudget) enter() bool {
	if w.slow == nil || w.held || w.totalSteps()-w.steps <= slowSteps {
		return true
	}
	t := time.NewTimer(slowWait)
	defer t.Stop()
	select {
	case w.slow <- struct{}{}:
		w.held = true
	case <-t.C:
		w.busy = true
	}
	return w.held
}

// leave devolve a vaga.
func (w *workBudget) leave() {
	if w.held {
		<-w.slow
		w.held = false
	}
}

func newWorkBudget() *workBudget { return newWorkBudgetFor(0) }

// newWorkBudgetFor é o saldo de um pedido com corpo de n bytes (BK-UL04): o saldo de sempre até bodylimit.BudgetUnit, e
// mais um saldo inteiro por BudgetUnit começado, até bodylimit.Max. Segue os bytes que chegaram, não o limite da rota:
// o custo por byte recebido nunca passa do que um corpo de 64 KiB pode custar hoje.
func newWorkBudgetFor(n int) *workBudget {
	f := bodylimit.Budget(n)
	return &workBudget{left: f * maxRequestWork, steps: f * maxRequestSteps, scale: f}
}

// totalWork e totalSteps são os saldos com que o pedido começou.
func (w *workBudget) totalWork() int  { return max(1, w.scale) * maxRequestWork }
func (w *workBudget) totalSteps() int { return max(1, w.scale) * maxRequestSteps }

// over tira do saldo do pedido os passos dados desde a última conta e diz se a busca para: um dos dois saldos acabou, ou não há vaga.
func (s *scanner) over() bool {
	s.work.steps -= s.steps - s.booked
	s.booked = s.steps
	return s.work.left < 0 || s.work.steps < 0 || s.work.busy || !s.work.enter()
}

// maxRequestWork é o saldo de um pedido: o recebido de caminho, cabeçalhos e corpo e o decodificado e testado. O maior
// corpo legítimo do corpus (costBodies, 256 KB de texto em base64) gasta 467.992 bytes, folga de 1,7x; abaixo de 700 KiB
// a folga cai sob 1,5x, e acima só encarece o pedido montado para gastar tudo.
const maxRequestWork = 768 << 10

// maxRequestSteps é o saldo de passos do pedido, a conta que acompanha a CPU (2 a 3 ns por passo). Os bytes sozinhos não
// bastam: uma forma que relê o mesmo trecho gasta CPU sem gastar bytes. O maior corpo legítimo do corpus, de 256 KB, dá
// 2,0 milhões de passos (folga de 1,5x); os 64 KiB que a borda entrega dão um quarto disso.
const maxRequestSteps = 3 << 20

// maxDecodeDepth: camadas desfeitas por texto. Comprimido, UTF-16 e JSON gastam três antes de qualquer codificação da
// aplicação. Quem contém o custo é o saldo do pedido.
const maxDecodeDepth = 6

func isB64(c byte) bool { return alnum(c) || c == '-' || c == '_' || c == '+' || c == '/' || c == '=' }

func (s *scanner) text(t string, depth int) {
	if t == "" || s.tooLarge || s.seenText[t] {
		return
	}
	s.seenText[t] = true
	s.steps += len(t) // hash do seenText e as buscas de byte abaixo
	if depth == 0 {
		s.budget -= len(t)
		s.recv += len(t)
	}
	s.charge(len(t)) // o recebido também custa: tira do saldo do pedido, além do teto por parte
	if s.budget < 0 || s.over() {
		s.tooLarge = true
		return
	}
	s.scanJWTs(t)
	if depth >= maxDecodeDepth {
		return
	}
	// As decodificações de texto valem para cada trecho de bytes de texto (textRuns): a forma codificada de um token é
	// toda ASCII. Num corpo binário cada decodificação mudava uns poucos bytes e gerava uma cópia inteira do corpo, e as
	// cópias se multiplicavam (16 cópias de 64 KiB num binário aleatório, 230 passos por byte). O texto inteiro continua
	// varrido nesta camada e no base64 tolerante (loose), que pula o que não é do alfabeto.
	for _, seg := range textRuns(t) {
		s.derive(seg, depth)
	}
	s.loose(t, depth+1)
}

// derive aplica a seg as decodificações que backends fazem antes de ler um valor.
func (s *scanner) derive(t string, depth int) {
	// UTF-16/32: o texto com os bytes zero tirados (o backend transcodifica)
	if strings.IndexByte(t, 0) >= 0 {
		s.text(strings.ReplaceAll(t, "\x00", ""), depth+1)
	}
	if strings.IndexByte(t, '%') >= 0 {
		if d := lenientUnescapeN(t, &s.steps); d != t {
			s.text(d, depth+1)
		}
		// No formulário e na query o "+" é espaço e o sinal de mais é "%2B": desfeitos juntos, os dois se confundem.
		if strings.IndexByte(t, '+') >= 0 && (strings.Contains(t, "%2B") || strings.Contains(t, "%2b")) {
			s.text(lenientUnescapeN(strings.ReplaceAll(t, "+", " "), &s.steps), depth+1)
		}
	}
	if strings.IndexByte(t, '\\') >= 0 {
		if d := jsonUnescapeN(t, &s.steps); d != t {
			s.text(d, depth+1)
		}
	}
	// UTF-7 ("+AC4-" é "."; o "-" final é opcional antes de um caractere fora do base64, RFC 2152): body-parser e
	// iconv-lite aceitam charset=utf-7 no JSON
	if strings.IndexByte(t, '+') >= 0 {
		if d := utf7DecodeN(t, &s.steps); d != t {
			s.text(d, depth+1)
		}
	}
}

// minEncodedToken é o menor trecho de texto que, decodificado, ainda pode ser um JWT que importa: o menor com cnf
// ("e30.eyJjbmYiOjF9.") tem 17 bytes, e nenhuma das decodificações de derive aumenta o texto.
const minEncodedToken = 16

// textRuns divide t nos trechos de bytes de texto (textByte: ASCII imprimível, espaço em branco e NUL), os que
// têm ao menos minEncodedToken bytes. Texto sem byte fora disso volta inteiro, qualquer que seja o tamanho: o
// comportamento de antes para todo corpo de texto. Um byte alto ou de controle no meio de um token codificado
// (percent, escape JSON, UTF-16, UTF-7) já o quebra para o backend, que não o tira antes de ler o valor. A passada
// é uma das buscas de byte que o len(t) cobrado no começo de text já conta.
func textRuns(t string) []string {
	i := 0
	for i < len(t) && textByte[t[i]] {
		i++
	}
	if i == len(t) {
		return []string{t}
	}
	var out []string
	start := 0
	for ; i <= len(t); i++ {
		if i < len(t) && textByte[t[i]] {
			continue
		}
		if i-start >= minEncodedToken {
			out = append(out, t[start:i])
		}
		start = i + 1
	}
	return out
}

// minPacked é a menor sequência base64 que vale decodificar: nenhum JWT cabe em menos.
const minPacked = 24

// loose lê o texto inteiro como os decodificadores tolerantes de base64 (PHP base64_decode, Node Buffer.from, Python
// b64decode): todo caractere fora do alfabeto é pulado, onde quer que esteja. O que sobra é decodificado nos quatro
// alinhamentos, então não importa onde o valor começa nem o que vem antes dele: segmento do caminho, nome ou valor de
// um par, cookie em pedaços, texto de um JSON, corpo cru. Há mais de uma leitura quando o texto tem "-" ou "_" (o PHP
// os pula, o Node os lê como "+" e "/") ou "+" (na query e no formulário é um espaço, que todos pulam).
func (s *scanner) loose(t string, depth int) {
	url, plus := strings.ContainsAny(t, "-_"), strings.IndexByte(t, '+') >= 0
	// valores de 6 bits, com três de enchimento na frente: cada alinhamento completa o primeiro grupo em vez de descartar
	// o começo, que pode ser a primeira letra do token; 63 põe bytes altos, lidos como espaço
	// Faixa antes da soma: um texto maior que o saldo do pedido já foi recusado pela conta de text; se chegar aqui, é
	// recusa também, e o tamanho do buffer fica abaixo do saldo do pedido mais 3.
	if len(t) > s.work.totalWork() {
		s.tooLarge = true
		return
	}
	run := append(make([]byte, 0, len(t)+3), 63, 63, 63)
	for v := range 4 {
		skipURL, skipPlus := v&1 != 0, v&2 != 0
		if skipURL && !url || skipPlus && !plus {
			continue
		}
		run = run[:3]
		s.steps += 2 * len(t) // este laço e os de looseText sobre os quatro alinhamentos
		for i := range len(t) {
			c := t[i]
			if b := sixBits[c]; b < 64 && (!skipURL || c != '-' && c != '_') && (!skipPlus || c != '+') {
				run = append(run, b)
			}
		}
		for off := 0; off < 4 && len(run)-off >= minPacked && !s.tooLarge; off++ {
			looseText(run[off:], func(d string) {
				s.steps += len(d)
				s.text(d, depth)
			})
		}
	}
}

// sixBits é o valor de cada caractere nos dois alfabetos base64; 255 é um caractere que os decodificadores pulam.
var sixBits = func() (t [256]byte) {
	for i := range t {
		t[i] = 255
	}
	for i, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") {
		t[c] = byte(i & 63)
	}
	t['-'], t['_'] = 62, 63
	return t
}()

// looseText decodifica os valores de 6 bits e entrega os trechos em que um token caberia, em ordem. Um trecho abre
// quando 7 dos últimos 16 grupos de 3 bytes são texto e fecha quando sobram no máximo dois: binário e alinhamento errado
// (um grupo em dezoito parece texto) não chegam às camadas seguintes, e bytes estranhos no meio de um valor de dentro
// não o escondem. Byte alto ou controle (fora NUL, que a passagem UTF-16 trata) vira espaço, para um "usuário" Latin-1
// no Basic não esconder o resto; os caracteres que sobram no fim são ignorados, como fazem PHP e Node.
func looseText(v []byte, emit func(string)) {
	var seen uint16 // um bit por grupo, o mais novo embaixo
	start, open := 0, false
	i := 0
	for ; i+4 <= len(v); i += 4 {
		seen <<= 1
		if v[i]&32|v[i+1]&8|v[i+2]&2 == 0 && textByte[v[i]<<2|v[i+1]>>4] && textByte[v[i+1]<<4|v[i+2]>>2] && textByte[v[i+2]<<6|v[i+3]] {
			seen |= 1
		}
		switch n := bits.OnesCount16(seen); {
		case !open && n >= 7:
			open, start = true, max(start, i-4*bits.Len16(seen)) // do primeiro grupo de texto, com um de margem
		case open && n <= 2:
			emit(decodeSix(v[start : i+4-4*(bits.TrailingZeros16(seen)-1)])) // até o último, com um de margem
			open, start, seen = false, i+4, 0
		}
	}
	if open {
		emit(decodeSix(v[start:]))
	}
}

// textByte: o byte é texto ASCII, espaço em branco ou NUL.
var textByte = func() (t [256]bool) {
	for c := range t {
		t[c] = c >= 0x20 && c < 0x7f || c == 0 || c == '\t' || c == '\n' || c == '\r'
	}
	return t
}()

func decodeSix(v []byte) string {
	out := make([]byte, 0, len(v)/4*3+2)
	add := func(c byte) {
		if !textByte[c] {
			c = ' '
		}
		out = append(out, c)
	}
	for ; len(v) >= 2; v = v[min(4, len(v)):] {
		add(v[0]<<2 | v[1]>>4)
		if len(v) > 2 {
			add(v[1]<<4 | v[2]>>2)
		}
		if len(v) > 3 {
			add(v[2]<<6 | v[3])
		}
	}
	return string(out)
}

// utf7Decode desfaz os trechos "+<base64>-" de UTF-7 (RFC 2152; "+-" é "+") e deixa o resto como está.
func utf7Decode(t string) string {
	var n int
	return utf7DecodeN(t, &n)
}

// utf7DecodeN é utf7Decode contando os passos em *n.
func utf7DecodeN(t string, n *int) string {
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		*n++
		if t[i] != '+' {
			b.WriteByte(t[i])
			continue
		}
		j := i + 1
		for j < len(t) && (alnum(t[j]) || t[j] == '+' || t[j] == '/') {
			j++
			*n++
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
		*n += len(seg) + len(raw) // DecodeString e utf16.Decode
		units := make([]uint16, len(raw)/2)
		ascii := false
		for k := range units {
			*n++
			units[k] = uint16(raw[2*k])<<8 | uint16(raw[2*k+1])
			ascii = ascii || units[k] < 0x80
		}
		if !ascii { // nada de um token aqui: é um "+" comum, como os de um base64
			// O trecho inteiro é um só para quem decodifica: recomeçar no próximo "+" de dentro dele custava o quadrado.
			b.WriteString(t[i:j])
			i = j - 1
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
	var n int
	return lenientUnescapeN(t, &n)
}

// lenientUnescapeN é lenientUnescape contando os passos em *n.
func lenientUnescapeN(t string, n *int) string {
	*n += len(t) // a busca do "%"
	if !strings.Contains(t, "%") {
		return t
	}
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		*n++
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
	var n int
	return jsonUnescapeN(t, &n)
}

// jsonUnescapeN é jsonUnescape contando os passos em *n.
func jsonUnescapeN(t string, steps *int) string {
	if strings.IndexByte(t, '\\') < 0 {
		*steps += len(t)
		return t
	}
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		*steps++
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
					*steps += 5
					continue
				}
			}
			b.WriteByte(t[i])
		case '/', '"', '\\':
			b.WriteByte(c)
			i++
			*steps++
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
		s.steps++
		if text[i] != '.' {
			continue
		}
		p := i + 1
		for p < len(text) && isB64(text[p]) {
			p++
			s.steps++
		}
		if p == i+1 || p >= len(text) || text[p] != '.' {
			continue
		}
		q := p + 1
		for q < len(text) && isB64(text[q]) {
			q++
			s.steps++
		}
		h := i - 1
		for h >= 0 && isB64(text[h]) {
			h--
			s.steps++
		}
		starts := []int{}
		if h+1 < i {
			starts = append(starts, h+1)
		}
		for st := i - 2; st > h+1; st-- {
			s.steps++
			if text[st] == 'e' && (text[st+1] == 'y' || text[st+1] == 'w') {
				starts = append(starts, st)
			}
		}
		for _, st := range starts {
			s.steps++
			if text[st] != 'e' {
				continue
			}
			s.charge(i - st)
			if s.work.left < 0 {
				s.tooLarge = true
				return
			}
			s.steps += i - st // a decodificação do cabeçalho
			if !jsonHeader(text[st:i]) {
				continue
			}
			cand := text[st:q]
			if s.seenJWT[cand] {
				break
			}
			s.seenJWT[cand] = true
			s.steps += 2 * len(cand) // cnfAmbiguous e unverifiedClaims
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
						s.addSub(sub, cand)
					}
				case nil:
				case bool:
					s.addSub(strconv.FormatBool(sub), cand)
				case map[string]any, []any:
					// sub objeto ou lista: não dá para saber como o backend o lê; não sei não vale como não
					s.found = true
				default:
					// sub número: o backend pode lê-lo como texto; pergunta ao cadastro assim
					if t := subText(sub); t != "" {
						s.addSub(t, cand)
					}
				}
			}
			break
		}
	}
}

// addSub guarda um sujeito achado e o token de onde ele veio.
func (s *scanner) addSub(sub, tok string) {
	s.subs = append(s.subs, sub)
	s.toks = append(s.toks, tok)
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
	sc := newScanner(newWorkBudget())
	sc.text(text, 0)
	return jwtScan{found: sc.found || sc.tooLarge, subs: sc.subs, toks: sc.toks}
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
