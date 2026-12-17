// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// A matriz responde à pergunta da migração: cada função de cada aplicação, em cada modo da rota, com cada tipo de
// cliente. O braço "direct" é a aplicação sem a borda do Possessio na frente (um listener do mesmo Envoy sem o
// gate): é a linha de base do que funcionava antes.
//
// Clientes:
//
//	legacy           usuário sem aparelho, só com o token ao portador (o aplicativo antigo)
//	conforming       usuário com aparelho: token vinculado, prova DPoP e certificado do aparelho
//	enrolled-bearer  o token ao portador de quem já tem aparelho (token roubado, ou aplicativo antigo esquecido)
//
// Atacantes (só atrás da borda; sem ela não há o que comparar):
//
//	no-token          pedido sem credencial nenhuma
//	unenrolled-bound  token vinculado e prova de uma chave que não é de aparelho nenhum, sem certificado
var (
	matrixModes   = []string{"direct", "off", "monitor", "enforce"}
	matrixClients = []string{"legacy", "conforming", "enrolled-bearer"}
	attackClients = []string{"no-token", "unenrolled-bound"}
)

// bigBody é o tamanho dos corpos grandes: acima dos 64 KiB que a borda entrega ao gate para inspeção.
const bigBody = 100 * 1024

type cell struct {
	App        string `json:"app"`
	Function   string `json:"function"`
	Mode       string `json:"mode"`
	Client     string `json:"client"`
	Status     int    `json:"status"`
	Outcome    string `json:"outcome"` // works | refused | body-not-inspected | edge-cap | failed
	GateReason string `json:"gate_reason,omitempty"`
	By         string `json:"by"` // quem respondeu: edge (teto de corpo), gate, ou app
	Decision   string `json:"gate_decision,omitempty"`
}

// identity é o que um cliente da matriz apresenta.
type identity struct {
	name   string
	sub    string
	token  func() string // token novo a cada célula: a matriz dura mais que a validade de um access token
	scheme string
	key    *ecdsa.PrivateKey
	cert   *tls.Certificate
}

type matrix struct {
	l     *lab
	cells []cell
}

func (m *matrix) base(mode, app string) string {
	if mode == "direct" {
		return labDirect + "/" + app + "/"
	}
	return m.l.edge + "/" + mode + "/" + app + "/"
}

// one manda um pedido de uma célula e classifica o resultado. works diz se a função funcionou, olhando a resposta
// da aplicação; só vale quando o pedido chegou a ela.
func (m *matrix) one(app, function, mode string, id identity, c call, works func(response) bool) response {
	if tok := id.token(); tok != "" {
		c.token, c.scheme, c.key, c.cert = tok, id.scheme, id.key, id.cert
	}
	var r response
	reason := ""
	if mode == "direct" {
		r, _ = m.l.send(c)
	} else {
		r, reason = m.l.checked(func() response { r, _ := m.l.send(c); return r })
	}
	out, by := "failed", "app"
	decision := ""
	if mode != "direct" {
		decision = m.l.lastDecision
	}
	// O gate grava o motivo da falha também quando deixa passar em modo relaxado: só a decisão "deny" é recusa dele.
	// Um 401 com decisão de passagem é da aplicação, que não recebeu identidade.
	denied := decision != "allow" && decision != "monitor-allow"
	switch {
	// 413 sem decisão do gate: o teto de corpo da borda respondeu antes dele.
	case mode != "direct" && r.status == 413 && reason == "?":
		out, by, reason = "edge-cap", "edge", ""
	// Em modo relaxado o gate grava o motivo da falha e deixa passar: quem diz se foi recusa é o status.
	case r.status == 413 && denied && reason == "request.BODY_NOT_INSPECTED":
		out, by = "body-not-inspected", "gate"
	case (r.status == 401 || r.status == 403) && denied && reason != "" && reason != "-" && reason != "?":
		out, by = "refused", "gate"
	case works(r):
		out = "works"
	}
	m.cells = append(m.cells, cell{app, function, mode, id.name, r.status, out, reason, by, decision})
	fmt.Printf("       %-6s %-8s %-16s %-28s %3d %-18s %s\n", app, mode, id.name, function, r.status, out, reason)
	return r
}

func padding(n int) string { return strings.Repeat("possessio-lab-", n/14+1)[:n] }

func (m *matrix) dvwa(mode string, id identity) {
	jar, _ := cookiejar.New(nil)
	base := m.base(mode, "dvwa")
	get := func(function, path string, works func(response) bool) response {
		return m.one("dvwa", function, mode, id, call{method: "GET", url: base + path, jar: jar}, works)
	}
	post := func(function, path string, form url.Values, works func(response) bool) response {
		return m.one("dvwa", function, mode, id, call{method: "POST", url: base + path, jar: jar, form: form}, works)
	}
	tokenIn := func(r response) string {
		if t := userToken.FindSubmatch(r.body); t != nil {
			return string(t[1])
		}
		return ""
	}
	ok := func(r response) bool { return r.status == 200 }
	home := func(r response) bool {
		return r.status == 200 && bytes.Contains(r.body, []byte("Welcome to Damn Vulnerable Web Application"))
	}
	r := get("login page", "login.php", func(r response) bool { return r.status == 200 && tokenIn(r) != "" })
	post("login form", "login.php", url.Values{"username": {"admin"}, "password": {"password"}, "Login": {"Login"}, "user_token": {tokenIn(r)}},
		func(r response) bool {
			return r.status == 302 && strings.Contains(r.header.Get("location"), "index.php")
		})
	get("authenticated page", "index.php", home)
	get("static asset", "dvwa/css/main.css", ok)
	// formulário pequeno com o token anti-CSRF da aplicação: baixa o nível de segurança dela, o que o upload abaixo pede
	r = m.one("dvwa", "settings page", mode, id, call{method: "GET", url: base + "security.php", jar: jar}, ok)
	post("small form", "security.php", url.Values{"security": {"low"}, "seclev_submit": {"Submit"}, "user_token": {tokenIn(r)}},
		func(r response) bool { return r.status == 302 || r.status == 200 })
	post("large form (100 KiB)", "index.php", url.Values{"pad": {padding(bigBody)}}, home)
	m.one("dvwa", "large form (100 KiB, chunked)", mode, id,
		call{method: "POST", url: base + "index.php", jar: jar, form: url.Values{"pad": {padding(bigBody)}}, chunked: true}, home)
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.WriteField("MAX_FILE_SIZE", "200000")
	f, _ := w.CreateFormFile("uploaded", "possessio-lab.txt")
	_, _ = f.Write([]byte(padding(bigBody)))
	_ = w.WriteField("Upload", "Upload")
	_ = w.Close()
	m.one("dvwa", "file upload (100 KiB)", mode, id, call{method: "POST", url: base + "vulnerabilities/upload/", jar: jar, raw: buf.Bytes(), ctype: w.FormDataContentType()},
		func(r response) bool {
			return r.status == 200 && bytes.Contains(r.body, []byte("succesfully uploaded"))
		})
}

func (m *matrix) gitea(mode string, id identity) {
	base := m.base(mode, "gitea") + "api/v1/"
	var header map[string]string
	if mode == "direct" {
		// sem a borda, quem escreve o cabeçalho de identidade é quem estiver na frente da aplicação: aqui, o cliente
		header = map[string]string{"x-possessio-user": id.sub}
	}
	send := func(function, method, path string, body any, works func(response) bool) response {
		return m.one("gitea", function, mode, id, call{method: method, url: base + path, json: body, header: header}, works)
	}
	send("public endpoint", "GET", "version", nil, func(r response) bool { return r.status == 200 })
	login := id.sub
	if login == "" {
		login = "nobody" // sem credencial não há usuário: o caminho continua bem formado
	}
	send("who am I", "GET", "user", nil, func(r response) bool {
		var u map[string]any
		_ = json.Unmarshal(r.body, &u)
		if s, _ := u["login"].(string); r.status == 200 && strings.EqualFold(s, id.sub) {
			login = s
			return true
		}
		return false
	})
	repo := "m-" + strings.ToLower(randomID()[:10])
	send("create repository", "POST", "user/repos", map[string]any{"name": repo, "auto_init": true}, func(r response) bool { return r.status == 201 })
	content := padding(bigBody)
	send("commit a file (100 KiB JSON)", "POST", "repos/"+login+"/"+repo+"/contents/big.txt",
		map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(content)), "message": "possessio lab"}, func(r response) bool { return r.status == 201 })
	m.one("gitea", "commit a file (100 KiB JSON, chunked)", mode, id, call{method: "POST", url: base + "repos/" + login + "/" + repo + "/contents/chunk.txt", header: header, chunked: true,
		json: map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(content)), "message": "possessio lab"}}, func(r response) bool { return r.status == 201 })
	send("download the file", "GET", "repos/"+login+"/"+repo+"/raw/chunk.txt", nil, func(r response) bool { return r.status == 200 && string(r.body) == content })
}

func (m *matrix) run(ids, attackers []identity) {
	for _, mode := range matrixModes {
		for _, id := range ids {
			m.dvwa(mode, id)
			m.gitea(mode, id)
		}
		if mode == "direct" {
			continue
		}
		for _, id := range attackers {
			m.dvwa(mode, id)
			m.gitea(mode, id)
		}
	}
}

// extra são pedidos de atacante que não cabem numa coluna da matriz: o cookie de sessão da aplicação sem token, e um
// segundo token escondido no corpo.
func (m *matrix) extra(rep *report, alice, bob identity, stolen func() string) {
	home := func(r response) bool {
		return r.status == 200 && bytes.Contains(r.body, []byte("Welcome to Damn Vulnerable Web Application"))
	}
	for _, mode := range []string{"enforce", "monitor"} {
		jar, _ := cookiejar.New(nil)
		base := m.base(mode, "dvwa")
		as := func(c call) response {
			c.token, c.scheme, c.key, c.cert, c.jar = alice.token(), alice.scheme, alice.key, alice.cert, jar
			r, _ := m.l.send(c)
			return r
		}
		tok := ""
		if t := userToken.FindSubmatch(as(call{method: "GET", url: base + "login.php"}).body); t != nil {
			tok = string(t[1])
		}
		as(call{method: "POST", url: base + "login.php", form: url.Values{"username": {"admin"}, "password": {"password"}, "Login": {"Login"}, "user_token": {tok}}})
		logged := home(as(call{method: "GET", url: base + "index.php"}))
		r, reason := m.l.checked(func() response {
			r, _ := m.l.send(call{method: "GET", url: base + "index.php", jar: jar})
			return r
		})
		if mode == "enforce" {
			rep.addReason("K1", "dvwa", "cookie de sessão da aplicação sem token, rota em enforce: recusado pelo gate", "401, motivo dpop.MISSING ou token.MISSING", reason, reason, r,
				logged && refused(r) && reason != "?" && reason != "-")
		} else if appSessions() {
			const want = "session.PROOF_REQUIRED"
			rep.addReason("K2", "dvwa", "cookie de sessão da alice sem token, rota em monitor: recusado, a sessão tem dona", "401, motivo "+want, want, reason, r,
				logged && refused(r))
		} else {
			rep.add("K2", "dvwa", "cookie de sessão da aplicação sem token, rota em monitor, sem appSessions: entra (limite do modo relaxado)",
				"200 da aplicação", r, logged && home(r))
		}
	}
	const want = "token.QUERY" // o campo access_token de um formulário é o mesmo desvio que o parâmetro de consulta
	r, reason := m.l.checked(func() response {
		r, _ := m.l.send(call{method: "POST", url: m.base("monitor", "dvwa") + "index.php", token: bob.token(), scheme: bob.scheme,
			form: url.Values{"access_token": {stolen()}}})
		return r
	})
	// O mesmo corpo grande sem content-length, repetido: a regra do corpo não inspecionado tem de valer em todo pedido.
	passed, seen := 0, map[string]int{}
	const repeats = 40
	for i := 0; i < repeats; i++ {
		mode := []string{"off", "monitor"}[i%2]
		r, reason := m.l.checked(func() response {
			r, _ := m.l.send(call{method: "POST", url: m.base(mode, "gitea") + "api/v1/repos/nobody/nothing/contents/k4.txt", token: bob.token(), scheme: bob.scheme, chunked: true,
				json: map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(padding(bigBody))), "message": "possessio lab"}})
			return r
		})
		seen[fmt.Sprintf("%s %d %s %s", mode, r.status, m.l.lastDecision, reason)]++
		if !(r.status == 413 && reason == "request.BODY_NOT_INSPECTED") {
			passed++
		}
	}
	var lines []string
	for k, n := range seen {
		lines = append(lines, fmt.Sprintf("%s x%d", k, n))
	}
	sort.Strings(lines)
	fmt.Println("       K4: " + strings.Join(lines, "; "))
	rep.Measures["chunked_large_not_blocked"] = float64(passed)
	rep.add("K4", "gitea", fmt.Sprintf("corpo de 100 KiB sem content-length, token ao portador, %d vezes em off e monitor: recusado sem inspeção em todas", repeats),
		"413 request.BODY_NOT_INSPECTED em todas", response{status: passed, body: []byte(strings.Join(lines, "; "))}, passed == 0)
	rep.addReason("K3", "dvwa", "token ao portador válido no cabeçalho e um segundo token no corpo do formulário, rota em monitor: recusado", "401, motivo "+want, want, reason, r, refused(r) && reason == want)
}

// all diz se toda célula que passa em pick tem um dos resultados de want; devolve as que não têm.
func (m *matrix) all(pick func(cell) bool, want ...string) []string {
	var bad []string
	for _, c := range m.cells {
		if !pick(c) {
			continue
		}
		ok := false
		for _, w := range want {
			ok = ok || c.Outcome == w
		}
		if !ok {
			bad = append(bad, fmt.Sprintf("%s/%s/%s/%s=%s(%d %s)", c.App, c.Function, c.Mode, c.Client, c.Outcome, c.Status, c.GateReason))
		}
	}
	return bad
}

// expect transforma a matriz em verificações do relatório. Cada uma é uma frase curta e verificável.
func (m *matrix) expect(rep *report) {
	large := func(c cell) bool { return strings.Contains(c.Function, "100 KiB") }
	chunked := func(c cell) bool { return strings.Contains(c.Function, "chunked") }
	capped := func(c cell) bool { return large(c) && !chunked(c) } // content-length acima do teto da borda
	edge := func(c cell) bool { return c.Mode != "direct" }
	relaxed := func(c cell) bool { return c.Mode == "off" || c.Mode == "monitor" }
	// o arquivo só existe para baixar se o envio dele, que é um corpo grande, passou
	after := func(c cell) bool { return c.Function == "download the file" }
	say := func(id, what, expect string, bad []string) {
		r := response{status: 0}
		if len(bad) > 0 {
			r = response{status: -1, body: []byte(strings.Join(bad, "; "))}
		}
		rep.add(id, "matriz", what, expect, r, len(bad) == 0)
	}
	say("X1", "sem a borda (linha de base), toda função funciona para todo cliente", "works",
		m.all(func(c cell) bool { return c.Mode == "direct" }, "works"))
	say("X2", "cliente conforme: toda função funciona em off, monitor e enforce, menos as que o teto de corpo da borda recusa", "works",
		m.all(func(c cell) bool { return c.Client == "conforming" && edge(c) && !capped(c) }, "works"))
	say("X3", "cliente legado em off e monitor: toda função funciona, menos as de corpo acima de 64 KiB", "works",
		m.all(func(c cell) bool { return c.Client == "legacy" && relaxed(c) && !large(c) && !after(c) }, "works"))
	say("X4", "cliente legado em off e monitor: corpo acima de 64 KiB sem content-length, que chega ao gate em parte, é recusado sem inspeção", "body-not-inspected",
		m.all(func(c cell) bool { return c.Client == "legacy" && relaxed(c) && chunked(c) }, "body-not-inspected"))
	say("X5", "cliente legado em enforce: nenhuma função passa", "refused",
		m.all(func(c cell) bool { return c.Client == "legacy" && c.Mode == "enforce" && !capped(c) }, "refused"))
	say("X6", "token ao portador de quem tem aparelho: recusado em off, monitor e enforce, em toda função", "refused",
		m.all(func(c cell) bool { return c.Client == "enrolled-bearer" && edge(c) && !capped(c) }, "refused"))
	say("X7", "corpo com content-length acima de 64 KiB: a borda recusa antes do gate, para todo cliente e em todo modo", "edge-cap",
		m.all(func(c cell) bool { return edge(c) && capped(c) }, "edge-cap"))
	say("X8", "pedido sem credencial em enforce: nenhuma função passa", "refused",
		m.all(func(c cell) bool { return c.Client == "no-token" && c.Mode == "enforce" && !capped(c) }, "refused"))
	say("X9", "pedido sem credencial em off e monitor: nenhuma função autenticada da aplicação de API funciona (a identidade não chega a ela)", "failed",
		m.all(func(c cell) bool {
			return c.Client == "no-token" && relaxed(c) && c.App == "gitea" && c.Function != "public endpoint" && !capped(c)
		}, "failed", "body-not-inspected"))
	say("X10", "token vinculado a chave que não é de aparelho: recusado em enforce na rota que exige aparelho", "refused",
		m.all(func(c cell) bool {
			return c.Client == "unenrolled-bound" && c.Mode == "enforce" && c.App == "dvwa" && !capped(c)
		}, "refused"))
	say("X11", "token vinculado a chave que não é de aparelho: funciona na rota que só exige o token vinculado, em todo modo", "works",
		m.all(func(c cell) bool { return c.Client == "unenrolled-bound" && edge(c) && c.App == "gitea" && !capped(c) }, "works"))
}

// cmdTable imprime a matriz de um resultado gravado como tabela Markdown: uma linha por função, uma coluna por
// modo e cliente.
func cmdTable(in string) {
	var rep struct {
		Matrix []cell `json:"matrix"`
	}
	p := must(filepath.Abs(in))
	dir := must(os.OpenRoot(filepath.Dir(p)))
	if err := json.Unmarshal(must(dir.ReadFile(filepath.Base(p))), &rep); err != nil {
		die("ler o resultado", err)
	}
	type row struct{ app, function string }
	var rows []row
	at := map[string]cell{}
	for _, c := range rep.Matrix {
		k := c.App + "|" + c.Function
		if _, seen := at[k+"|direct|legacy"]; !seen && c.Mode == "direct" && c.Client == "legacy" {
			rows = append(rows, row{c.App, c.Function})
		}
		at[k+"|"+c.Mode+"|"+c.Client] = c
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].app < rows[j].app })
	short := map[string]string{"works": "ok", "refused": "refused", "body-not-inspected": "413 gate", "edge-cap": "413 edge"}
	table := func(modes, clients []string) {
		fmt.Print("| App | Function |")
		for _, mode := range modes {
			fmt.Printf(" %s |", mode)
		}
		fmt.Print("\n|---|---|")
		fmt.Println(strings.Repeat("---|", len(modes)))
		for _, r := range rows {
			fmt.Printf("| %s | %s |", r.app, r.function)
			for _, mode := range modes {
				var parts []string
				for _, cl := range clients {
					c := at[r.app+"|"+r.function+"|"+mode+"|"+cl]
					label := short[c.Outcome]
					if c.Outcome == "failed" {
						label = fmt.Sprintf("%d", c.Status) // a aplicação respondeu, e não com o que a função espera
					}
					parts = append(parts, label)
				}
				fmt.Printf(" %s |", strings.Join(parts, " / "))
			}
			fmt.Println()
		}
		fmt.Println("\nEach cell: " + strings.Join(clients, " / ") + ". A bare number is the application's own status.\n")
	}
	table(matrixModes, matrixClients)
	table(matrixModes[1:], attackClients)
}
