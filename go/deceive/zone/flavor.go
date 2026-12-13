// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"possessiosec.com/possessio/go/deceive/schema"
)

// Sabor da instalação (BK-Z84..Z88): o labirinto e o catálogo falso não podem ser iguais em toda implantação. Cada
// instalação tem a própria chave de engano (gerada na instalação, guardada com os outros segredos) e o próprio
// vocabulário, colhido da aplicação protegida: o esquema (OpenAPI ou aprendido), as rotas vistas, os títulos e textos
// das páginas e o que a varredura enxerga. Desse vocabulário sai o setor (financeiro, saúde, varejo, ERP, educação,
// seguros, genérico) e o idioma (português ou inglês); o dicionário offline do setor completa o vocabulário. Da chave
// sai o perfil: nomes dos esquemas do banco, convenção de nomes de tabela, tamanho do catálogo. O texto do labirinto
// mistura os modelos de frase com uma cadeia de Markov de palavras montada sobre os textos da própria aplicação. Tudo
// determinístico, sem modelo de linguagem.
//
// Nada real entra: só nomes (nunca valores), só palavras de letras, nenhuma palavra sensível (lista fixa), nenhuma
// palavra que na aplicação só aparece com inicial maiúscula (nome próprio: pessoa, empresa, marca) e, dos textos das
// páginas, só palavras vistas em pelo menos duas páginas diferentes.

// HarvestInput é o que a instalação colheu da aplicação protegida.
type HarvestInput struct {
	Schema *schema.LearnedSchema // OpenAPI ou esquema aprendido em monitor
	Paths  []string              // rotas vistas (varredura, sensor), sem query
	Texts  []string              // títulos e textos das páginas (varredura)
	Langs  []string              // idiomas marcados na instalação (POSSESSIO_DECEIVE_LANGS); vazio = os 13
}

type lexicon struct {
	lang                                   string
	adj, verb, nouns, docTypes, teams, ord []string
	statuses, sentences, schemas, suffixes []string
	fieldSuffixes, stop                    []string
	l                                      map[string]string // rótulos fixos da página
	title                                  func(adj, topic, noun, doc string, form int) string
	summary                                func(adj, topic, noun, verb string) string
	summaryHeading                         func(adj, topic, noun string) string
	ref                                    func(topic, doc string) string // citação sem link, no lugar de %L
	cite                                   string                         // prefixo da citação com link
}

var lexEN = &lexicon{lang: "en", adj: mazeAdj, verb: mazeVerb, nouns: mazeNouns, docTypes: docTypes, teams: teams, ord: ord,
	statuses: statuses, sentences: sentences, schemas: catSchemas, suffixes: catSuffixes,
	fieldSuffixes: []string{"code", "status", "date", "amount", "type", "ref", "flag", "note", "at", "by"},
	stop: []string{"the", "and", "for", "with", "from", "this", "that", "your", "you", "are", "was", "were", "will", "can", "not", "all", "our",
		"has", "have", "into", "about", "more", "here", "there", "when", "which", "their", "they", "them", "its", "also", "page", "home"},
	l: map[string]string{"kb": "Knowledge base", "owner": "Owner", "status": "Status", "reviewed": "Reviewed", "related": "Related documents",
		"see": "See also", "scope": "Scope", "nf": "Not found", "nfText": "The page you requested is not available.",
		"ref": "Reference", "kind": "Kind", "date": "Date", "langTag": "en"},
	title: func(a, t, n, d string, form int) string {
		switch form {
		case 0:
			return a + " " + t + " " + d
		case 1:
			return t + " " + n + " " + d
		}
		return t + " " + d + ": " + a + " " + n
	},
	summary:        func(a, t, n, v string) string { return a + " " + t + " " + n + " and how it is " + v + "." },
	summaryHeading: func(a, t, n string) string { return a + " " + t + " " + n },
	ref:            func(t, d string) string { return "the " + t + " " + d },
	cite:           "the ",
}

var lexPT = &lexicon{lang: "pt",
	adj:      []string{"mensal", "trimestral", "pendente", "arquivado", "revisado", "regular", "agendado", "anterior", "atualizado", "padrão", "interno", "regional"},
	verb:     []string{"registrado", "revisado", "liquidado", "lançado", "atualizado", "confirmado", "conciliado", "cadastrado", "encerrado", "anotado", "aprovado", "arquivado"},
	nouns:    []string{"extrato", "saldo", "transferência", "agência", "conta", "limite", "cartão", "contrato", "fatura", "registro", "resumo", "aviso", "agenda", "pagamento", "razão", "lote", "relatório", "pedido", "cliente", "liquidação"},
	docTypes: []string{"guia", "procedimento", "política", "visão geral", "referência", "roteiro", "notas", "checklist", "revisão", "manual"},
	teams:    []string{"operações", "retaguarda", "conformidade", "central de serviços", "conciliação", "riscos", "plataforma", "suporte"},
	ord:      []string{"primeiro", "segundo", "terceiro", "quinto", "décimo", "último"},
	statuses: []string{"Ativo", "Em revisão", "Substituído", "Rascunho", "Aprovado", "Arquivado"},
	sentences: []string{
		"O %n de %t %a é %v ao fim de cada ciclo %a.",
		"Cada %n de %t mantém o %n %a até ser %v pela equipe de %m.",
		"Quando um %n de %t é %v, o %n relacionado é %v no %o dia útil.",
		"A equipe de %m confere o %n de %t %a e o %n correspondente.",
		"Nenhuma mudança é %v no %n de %t durante a janela %a.",
		"Um %n %a que difere do %n de %t é %v para segunda revisão.",
		"Os registros antigos de %t ficam com o %n %a do mesmo período.",
		"O %n de %t segue as regras do %n %a descritas no documento %L.",
		"Exceções ao %n de %t são tratadas no documento %L antes do corte %a.",
		"No %o passo, compare o %n de %t com o %n %a.",
		"Esta seção do %d de %t foi revista depois da revisão %a do %n.",
		"Dúvidas sobre o %n de %t vão para a equipe de %m, como descrito no documento %L.",
	},
	schemas:       []string{"nucleo", "app", "legado", "stg", "rel", "auditoria", "integ", "bkp_2023", "cobranca", "cadastro"},
	suffixes:      []string{"", "", "", "_hist", "_bkp", "_tmp", "_v2", "_map", "_log", "_stage", "_old", "_snap"},
	fieldSuffixes: []string{"cod", "status", "data", "valor", "tipo", "ref", "flag", "obs", "em", "por"},
	stop: []string{"que", "para", "com", "uma", "não", "por", "mais", "como", "dos", "das", "nos", "nas", "seu", "sua", "seus", "suas", "pelo",
		"pela", "este", "esta", "esse", "essa", "isso", "aqui", "você", "vocês", "nosso", "nossa", "são", "ser", "está", "pode", "também", "página", "início"},
	l: map[string]string{"kb": "Base de conhecimento", "owner": "Responsável", "status": "Situação", "reviewed": "Revisado em",
		"related": "Documentos relacionados", "see": "Veja também", "scope": "Escopo", "nf": "Página não encontrada",
		"nfText": "A página solicitada não está disponível.", "ref": "Referência", "kind": "Tipo", "date": "Data", "langTag": "pt-BR"},
	title: func(a, t, n, d string, form int) string {
		switch form {
		case 0:
			return d + " de " + t + " " + a
		case 1:
			return d + " de " + n + " de " + t
		}
		return d + " de " + t + ": " + n + " " + a
	},
	summary:        func(a, t, n, v string) string { return n + " " + a + " de " + t + " e como ele é " + v + "." },
	summaryHeading: func(a, t, n string) string { return n + " de " + t + " " + a },
	ref:            func(t, d string) string { return d + " de " + t },
	cite:           "",
}

// Dicionários offline por setor: nomes de recurso comuns, nos dois idiomas. A detecção conta quantos deles aparecem
// no vocabulário colhido.
var sectors = map[string][2][]string{
	"finance": {
		{"account", "balance", "loan", "installment", "payment", "transfer", "statement", "card", "credit", "debit", "interest", "fee", "contract", "agreement", "payroll", "invoice", "ledger", "settlement", "branch", "limit", "collateral", "portfolio", "billing", "charge"},
		{"conta", "saldo", "empréstimo", "parcela", "pagamento", "transferência", "extrato", "cartão", "crédito", "débito", "juros", "tarifa", "contrato", "convênio", "consignado", "fatura", "razão", "liquidação", "agência", "limite", "garantia", "carteira", "cobrança", "boleto"}},
	"health": {
		{"patient", "appointment", "exam", "prescription", "doctor", "clinic", "procedure", "diagnosis", "admission", "discharge", "insurance", "claim", "lab", "result", "medication", "dose", "ward", "bed", "referral", "visit", "record", "allergy", "triage", "schedule"},
		{"paciente", "consulta", "exame", "receita", "médico", "clínica", "procedimento", "diagnóstico", "internação", "alta", "convênio", "guia", "laboratório", "resultado", "medicamento", "dose", "leito", "encaminhamento", "atendimento", "prontuário", "alergia", "triagem", "agenda", "especialidade"}},
	"retail": {
		{"product", "order", "cart", "checkout", "catalog", "category", "price", "discount", "coupon", "stock", "inventory", "shipment", "delivery", "return", "store", "customer", "review", "wishlist", "sku", "supplier", "promotion", "basket", "receipt", "loyalty"},
		{"produto", "pedido", "carrinho", "checkout", "catálogo", "categoria", "preço", "desconto", "cupom", "estoque", "inventário", "remessa", "entrega", "devolução", "loja", "cliente", "avaliação", "favorito", "sku", "fornecedor", "promoção", "cesta", "recibo", "fidelidade"}},
	"erp": {
		{"supplier", "purchase", "requisition", "warehouse", "shipment", "material", "cost", "center", "budget", "employee", "payroll", "asset", "depreciation", "tax", "invoice", "ledger", "journal", "vendor", "receipt", "manufacturing", "batch", "route", "freight", "contract"},
		{"fornecedor", "compra", "requisição", "armazém", "remessa", "material", "custo", "centro", "orçamento", "funcionário", "folha", "ativo", "depreciação", "imposto", "nota", "razão", "lançamento", "vendedor", "recebimento", "fabricação", "lote", "rota", "frete", "contrato"}},
	"education": {
		{"student", "course", "class", "enrollment", "grade", "teacher", "semester", "exam", "assignment", "attendance", "curriculum", "subject", "campus", "transcript", "tuition", "scholarship", "schedule", "lesson", "module", "diploma", "library", "faculty", "program", "term"},
		{"aluno", "curso", "turma", "matrícula", "nota", "professor", "semestre", "prova", "atividade", "frequência", "currículo", "disciplina", "campus", "histórico", "mensalidade", "bolsa", "horário", "aula", "módulo", "certificado", "biblioteca", "docente", "programa", "período"}},
	"insurance": {
		{"policy", "claim", "premium", "coverage", "insured", "beneficiary", "broker", "quote", "endorsement", "renewal", "deductible", "vehicle", "property", "risk", "underwriting", "proposal", "installment", "sinister", "assistance", "plan", "rider", "agent", "policyholder", "term"},
		{"apólice", "sinistro", "prêmio", "cobertura", "segurado", "beneficiário", "corretor", "cotação", "endosso", "renovação", "franquia", "veículo", "imóvel", "risco", "subscrição", "proposta", "parcela", "assistência", "plano", "adicional", "agente", "certificado", "vigência", "vistoria"}},
}

// Palavras que nunca entram na isca, mesmo vindas da aplicação: credenciais, documentos pessoais, ambientes e
// infraestrutura. Comparação sem acento.
var sensitive = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`password passwd pwd secret token apikey credential credentials private privkey ssh cert certificate
		key keys salt hash otp pin cvv cvc ssn cpf cnpj rg passport salary salario senha segredo chave credencial privado
		admin administrator root sudo debug test teste staging homolog prod production producao localhost internal interno
		server servidor host hostname database banco jdbc mysql postgres oracle redis vault kms bearer session sessao cookie
		auth oauth jwt login logout`) {
		sensitive[w] = true
	}
}

var reLetters = regexp.MustCompile(`^[a-zà-ÿ]{3,20}$`)

// fold tira acentos de letras latinas comuns (para comparar com as listas).
func fold(w string) string {
	return strings.NewReplacer("á", "a", "à", "a", "â", "a", "ã", "a", "é", "e", "ê", "e", "í", "i", "ó", "o", "ô", "o", "õ", "o",
		"ú", "u", "ü", "u", "ç", "c").Replace(w)
}

func acceptable(w string) bool {
	return reLetters.MatchString(w) && !sensitive[fold(w)] && !stopWords[w] && IsSafe(w)
}

// Flavor é o sabor montado de uma instalação.
type Flavor struct {
	Sector   string // setor detectado
	Lang     string // idioma das páginas do labirinto: "en" ou "pt"
	NameLang string // idioma dos nomes do banco (BK-Z89), um dos 13
	nl       *nameLang
	Words    []string // vocabulário colhido da aplicação, já filtrado, mais frequente primeiro
	Topics   []string // vocabulário final: o da aplicação mais o do setor, ordem estável
	lx       *lexicon
	chain    *markov
	profile  profile
	g        *grower
}

type profile struct {
	schemas  []string
	style    int // 0 snake, 1 prefixo tb_, 2 MAIÚSCULAS, 3 camelCase
	tables   int // tamanho do catálogo
	suffixes []string
}

// NewFlavor monta o sabor da instalação a partir da chave de engano e do que foi colhido da aplicação.
func NewFlavor(key []byte, in HarvestInput) *Flavor {
	counts := map[string]int{}
	pages := map[string]map[int]bool{}
	lowerSeen := map[string]bool{}
	add := func(w string, n int) {
		w = strings.ToLower(w)
		if acceptable(w) {
			counts[w] += n
		}
	}
	if in.Schema != nil {
		for _, e := range in.Schema.Endpoints {
			for _, s := range schema.Segments(e.PathTemplate) {
				if !strings.HasPrefix(s, "{") {
					for _, w := range splitWords(s) {
						add(singular(w), 5)
					}
				}
			}
			collectNames(e.Body, func(w string) { add(singular(w), 3) }, 0)
		}
	}
	for _, p := range in.Paths {
		p, _, _ = strings.Cut(p, "?")
		for _, s := range strings.Split(p, "/") {
			for _, w := range splitWords(s) {
				add(singular(w), 2)
			}
		}
	}
	var sentencesSeen [][]string
	for i, t := range in.Texts {
		words := textWords(t)
		sentencesSeen = append(sentencesSeen, words...)
		for _, sent := range words {
			for _, w := range sent {
				lw := strings.ToLower(w)
				if !unicode.IsUpper([]rune(w)[0]) {
					lowerSeen[lw] = true
				}
				if pages[lw] == nil {
					pages[lw] = map[int]bool{}
				}
				pages[lw][i] = true
			}
		}
	}
	for w, ps := range pages {
		// nome próprio (só com inicial maiúscula) ou palavra de uma página só: fora
		if !lowerSeen[w] || len(ps) < 2 {
			continue
		}
		add(singular(w), len(ps))
	}
	f := &Flavor{}
	f.Lang = detectLang(counts, in.Texts)
	folded := map[string]bool{}
	for w := range counts {
		folded[fold(w)] = true
	}
	have := func(w string) bool { return folded[w] }
	// idioma dos nomes: o dicionário com mais palavras vistas na aplicação (empate fica com o anterior da lista)
	cands := candidates(in.Langs)
	f.nl = cands[0]
	if contains(in.Langs, f.Lang) || len(in.Langs) == 0 {
		f.nl = nameLangOf(f.Lang)
	}
	best := 1
	for _, nl := range cands {
		score := 0
		for _, s := range sectorNames {
			score += nl.hits(s, have)
		}
		if score > best {
			f.nl, best = nl, score
		}
	}
	f.NameLang = f.nl.code
	switch f.NameLang {
	case "pt":
		f.Lang = "pt"
	case "en":
	default:
		f.Lang = "en" // páginas do labirinto só em português ou inglês
	}
	f.lx = lexEN
	if f.Lang == "pt" {
		f.lx = lexPT
	}
	pageNl := nameLangOf(f.Lang)
	f.Sector = "generic"
	best = 1
	for _, name := range sectorNames {
		score := f.nl.hits(name, have)
		if pageNl != f.nl {
			score += pageNl.hits(name, have)
		}
		if score > best {
			f.Sector, best = name, score
		}
	}
	type wc struct {
		w string
		n int
	}
	var ranked []wc
	for w, n := range counts {
		ranked = append(ranked, wc{w, n})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].n != ranked[j].n {
			return ranked[i].n > ranked[j].n
		}
		return ranked[i].w < ranked[j].w
	})
	for _, x := range ranked {
		if len(f.Words) < 400 {
			f.Words = append(f.Words, x.w)
		}
	}
	topics := map[string]bool{}
	for _, w := range f.Words[:min(len(f.Words), 160)] {
		topics[w] = true
	}
	if f.Sector != "generic" {
		if f.NameLang == "pt" || f.NameLang == "en" {
			li := 0
			if f.NameLang == "pt" {
				li = 1
			}
			for _, w := range sectors[f.Sector][li] {
				if acceptable(w) {
					topics[singular(w)] = true
				}
			}
		} else {
			for _, w := range f.nl.sectors[f.Sector] {
				topics[strings.ReplaceAll(w, "_", " ")] = true
			}
		}
	}
	filler := f.lx.nouns
	if f.NameLang != "pt" && f.NameLang != "en" {
		filler = f.nl.pool("")
	}
	for _, w := range filler {
		if len(topics) >= 24 {
			break
		}
		topics[strings.ReplaceAll(w, "_", " ")] = true
	}
	for w := range topics {
		f.Topics = append(f.Topics, w)
	}
	sort.Strings(f.Topics)
	allowed := map[string]bool{}
	for _, w := range f.Topics {
		allowed[w] = true
	}
	for _, w := range f.lx.stop {
		allowed[w] = true
	}
	f.chain = buildMarkov(sentencesSeen, func(w string) bool {
		lw := strings.ToLower(w)
		if unicode.IsUpper([]rune(w)[0]) {
			return false
		}
		return allowed[lw] || allowed[singular(lw)] || (len(pages[lw]) >= 2 && acceptable(lw))
	})
	f.profile = newProfile(key, f)
	f.initGrow()
	return f
}

func singular(w string) string {
	if len(w) > 4 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") {
		return strings.TrimSuffix(w, "s")
	}
	return w
}

var reSentenceSplit = regexp.MustCompile(`[.!?;:\n]+`)
var reWordTok = regexp.MustCompile(`[A-Za-zÀ-ÿ]+`)

var reNoise = regexp.MustCompile(`\S+@\S+|[a-zA-Z][a-zA-Z0-9+.-]*:\/\/\S+|www\.\S+|\S*[0-9]\S*`)

func contains(list []string, w string) bool {
	for _, x := range list {
		if x == w {
			return true
		}
	}
	return false
}

// textWords quebra o texto em frases de palavras (só letras). Antes, tira e-mail, endereço e todo pedaço com dígito:
// é ali que mora dado de verdade (contato, documento, número de conta).
// textWords quebra o texto em frases de palavras (só letras).
func textWords(t string) [][]string {
	t = reNoise.ReplaceAllString(t, " ")
	var out [][]string
	for _, s := range reSentenceSplit.Split(t, -1) {
		ws := reWordTok.FindAllString(s, 64)
		if len(ws) > 0 {
			out = append(out, ws)
		}
	}
	return out
}

func detectLang(counts map[string]int, texts []string) string {
	pt, en := 0, 0
	for _, t := range texts {
		for _, sent := range textWords(strings.ToLower(t)) {
			for _, w := range sent {
				switch w {
				case "de", "da", "do", "que", "para", "com", "não", "uma", "os", "as", "em", "seu", "sua":
					pt++
				case "the", "of", "and", "to", "for", "with", "your", "is", "are", "on":
					en++
				}
			}
		}
	}
	for w := range counts {
		if strings.ContainsAny(w, "çãõáéíóúâêô") {
			pt++
		}
		for _, d := range sectors {
			if contains(d[1], w) && !contains(d[0], w) {
				pt++
			} else if contains(d[0], w) && !contains(d[1], w) {
				en++
			}
		}
	}
	if pt > en {
		return "pt"
	}
	return "en"
}

// newProfile tira da chave o perfil do catálogo: duas instalações com a mesma aplicação recebem bancos com
// esquemas, convenção de nomes e tamanho diferentes.
func newProfile(key []byte, f *Flavor) profile {
	r := seeded(hex.EncodeToString(mac(key, []byte("catalog-profile\x00"+f.Sector+"\x00"+f.NameLang))))
	pool := append([]string(nil), f.nl.schemas...)
	for i := len(pool) - 1; i > 0; i-- {
		j := r.intn(i + 1)
		pool[i], pool[j] = pool[j], pool[i]
	}
	n := 5 + r.intn(len(pool)-4)
	suf := []string{"", "", ""}
	for _, s := range f.lx.suffixes {
		if s != "" && r.float64() < 0.55 {
			suf = append(suf, s)
		}
	}
	return profile{schemas: pool[:n], style: r.intn(4), tables: 400 + r.intn(501), suffixes: suf}
}

// tableName aplica a convenção da instalação.
func (p profile) tableName(parts []string) string {
	switch p.style {
	case 1:
		return "tb_" + strings.Join(parts, "_")
	case 2:
		return strings.ToUpper(strings.Join(parts, "_"))
	case 3:
		var b strings.Builder
		for i, x := range parts {
			if i == 0 {
				b.WriteString(x)
			} else {
				b.WriteString(capitalize(x))
			}
		}
		return b.String()
	}
	return strings.Join(parts, "_")
}

// identifier tira acentos e espaços de um nome para virar identificador de banco.
func identifier(w string) string {
	return strings.ReplaceAll(fold(w), " ", "_")
}

// ---------------------------------------------------------------- Markov

// markov é uma cadeia de palavras de ordem 1 sobre os textos da própria aplicação, só com palavras permitidas.
type markov struct {
	next   map[string][]string
	starts []string
	size   int
}

func buildMarkov(sents [][]string, ok func(string) bool) *markov {
	m := &markov{next: map[string][]string{}}
	for _, s := range sents {
		prev := ""
		for _, w := range s {
			if !ok(w) {
				prev = ""
				continue
			}
			lw := strings.ToLower(w)
			if prev == "" {
				m.starts = append(m.starts, lw)
			} else if len(m.next[prev]) < 64 {
				m.next[prev] = append(m.next[prev], lw)
				m.size++
			}
			prev = lw
		}
	}
	sort.Strings(m.starts)
	for k := range m.next {
		sort.Strings(m.next[k])
	}
	return m
}

// sentence anda na cadeia; devolve "" quando a cadeia é pequena demais para soar natural.
func (m *markov) sentence(r *rng) string {
	if m == nil || m.size < 120 || len(m.starts) == 0 {
		return ""
	}
	w := m.starts[r.intn(len(m.starts))]
	out := []string{w}
	for len(out) < 6+r.intn(14) {
		nx := m.next[w]
		if len(nx) == 0 {
			break
		}
		w = nx[r.intn(len(nx))]
		out = append(out, w)
	}
	if len(out) < 5 {
		return ""
	}
	s := capitalize(strings.Join(out, " ")) + "."
	if !IsSafe(s) {
		return ""
	}
	return s
}
