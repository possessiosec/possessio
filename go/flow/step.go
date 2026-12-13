// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package flow aprende, do tráfego permitido, por onde uma sessão costuma passar antes de chegar a cada
// passo, e devolve um sinal de risco quando um pedido chega sem esse caminho. Nunca recusa nada: o sinal
// só aperta o que outros componentes já fazem (prova fresca, desvio, paranoia do WAF).
package flow

import (
	"sort"
	"strings"
	"time"
)

// Event é o que a borda vê de um pedido. Só nomes de parâmetros, nunca valores.
type Event struct {
	Time      time.Time
	Origin    string
	Session   string // identificador opaco da sessão (hash); vazio se o pedido veio sem sessão
	Method    string
	Path      string
	Params    []string // nomes dos parâmetros de query e de corpo
	Status    int
	FetchDest string // Sec-Fetch-Dest
	FetchSite string // Sec-Fetch-Site
	Flagged   bool   // outro componente (WAF, gate) recusou ou teria recusado este pedido
}

// Classes de cliente. Cada classe tem o próprio grafo: um integrador não percorre as páginas de um navegador.
const (
	ClassBrowser = "browser"
	ClassOther   = "other"
)

// Class separa quem manda os cabeçalhos de navegação de quem não manda. Não é prova de nada (o cabeçalho
// pode ser forjado); serve só para não misturar caminhos de naturezas diferentes.
func Class(e Event) string {
	if e.FetchDest != "" {
		return ClassBrowser
	}
	return ClassOther
}

var assetExt = map[string]bool{"css": true, "js": true, "png": true, "jpg": true, "jpeg": true, "gif": true,
	"ico": true, "svg": true, "webp": true, "woff": true, "woff2": true, "ttf": true, "map": true}

var assetDest = map[string]bool{"style": true, "script": true, "image": true, "font": true, "audio": true, "video": true, "manifest": true}

// IsAsset diz se o pedido é recurso estático de página. Recursos não entram no grafo.
func IsAsset(e Event) bool {
	if e.Method != "GET" && e.Method != "HEAD" {
		return false
	}
	if len(e.Params) > 0 {
		return false
	}
	if assetDest[e.FetchDest] {
		return true
	}
	if i := strings.LastIndexByte(e.Path, '.'); i >= 0 && !strings.Contains(e.Path[i:], "/") {
		return assetExt[strings.ToLower(e.Path[i+1:])]
	}
	return false
}

// Step é a classe do pedido: método, caminho com identificadores apagados e os nomes dos parâmetros.
// "GET /conta/#/extrato" é ver; "POST /conta/#/transferir ?destino,valor" é agir.
func Step(e Event) string {
	var b strings.Builder
	b.WriteString(e.Method)
	b.WriteByte(' ')
	b.WriteString(normPath(e.Path))
	if len(e.Params) > 0 {
		p := append([]string(nil), e.Params...)
		sort.Strings(p)
		b.WriteString(" ?")
		for i, k := range p {
			if i > 0 && k == p[i-1] {
				continue
			}
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k)
		}
	}
	return b.String()
}

// IsAction diz se o passo faz alguma coisa (tem parâmetros ou não é leitura). Só ações ganham regra.
func IsAction(e Event) bool {
	return len(e.Params) > 0 || (e.Method != "GET" && e.Method != "HEAD")
}

// normPath troca sequências de dígitos por # e sequências hexadecimais longas por {hex}, para que
// /pedido/1234 e /pedido/9876 sejam o mesmo passo.
func normPath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if len(s) >= 16 && isHex(s) {
			segs[i] = "{hex}"
			continue
		}
		var b strings.Builder
		run := false
		for _, c := range s {
			if c >= '0' && c <= '9' {
				if !run {
					b.WriteByte('#')
					run = true
				}
				continue
			}
			run = false
			b.WriteRune(c)
		}
		segs[i] = b.String()
	}
	return strings.Join(segs, "/")
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '-') {
			return false
		}
	}
	return true
}
