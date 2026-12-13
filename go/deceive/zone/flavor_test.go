// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"strings"
	"testing"
	"time"
)

// Uma clínica em português: rotas, textos de páginas com dados reais de propósito (nome de pessoa, e-mail, CPF,
// marca, palavra de uma página só) e rotas sensíveis.
func clinicInput() HarvestInput {
	return HarvestInput{
		Paths: []string{"/pacientes/123/consultas", "/exames/resultados", "/prontuarios/9/alergias", "/agenda/especialidades",
			"/internacoes/leitos", "/admin/password-reset", "/receitas/medicamentos?dose=2"},
		Texts: []string{
			"Agende sua consulta com o médico da especialidade. A consulta pode ser remarcada pela agenda. Fale com Maria Souza.",
			"O resultado do exame fica no prontuário do paciente. Medplus cuida da sua saúde. Contato: joao.silva@exemplo.com.br",
			"A triagem define o atendimento e o leito da internação. CPF 123.456.789-00 do titular. A zanzibar é aqui.",
			"Cada paciente tem prontuário, exame e consulta. A agenda mostra o médico e o resultado do exame. Medplus.",
			"A receita traz o medicamento e a dose. O paciente vê o resultado e a consulta no prontuário.",
		},
	}
}

// Nas páginas há números falsos de propósito (referências, datas), então os dígitos do CPF só são checados nos nomes.
var leaks = []string{"maria", "souza", "joao", "silva", "exemplo", "medplus", "zanzibar", "password", "admin", "cpf", "senha"}

var digitLeaks = []string{"123", "456", "789", "@"}

func noLeak(t *testing.T, where, s string) {
	t.Helper()
	low := strings.ToLower(s)
	for _, w := range leaks {
		if strings.Contains(low, w) {
			t.Fatalf("%s leaks %q: %.300s", where, w, s)
		}
	}
}

func tableNames(tb []catTable) []string {
	var out []string
	for _, x := range tb {
		out = append(out, x.schema+"."+x.name)
	}
	return out
}

func flavoredTactics(f *Flavor) *Tactics {
	tc := DefaultTacticConfig()
	t := NewTactics(tc, DefaultReservedRanges(), mint)
	t.SetFlavor(f)
	return t
}

// TestInstallsWithTheSameAppGetDifferentCatalogs (BK-Z84, ST-689): a chave de cada instalação muda esquemas,
// convenção de nomes, tamanho e tabelas; a mesma chave refaz exatamente o mesmo catálogo.
func TestInstallsWithTheSameAppGetDifferentCatalogs(t *testing.T) {
	k1 := []byte("install-one-secret-key-0123456789")
	k2 := []byte("install-two-secret-key-0123456789")
	a, a2, b := NewFlavor(k1, clinicInput()), NewFlavor(k1, clinicInput()), NewFlavor(k2, clinicInput())
	ta, ta2, tb := flavoredTactics(a), flavoredTactics(a2), flavoredTactics(b)
	la, _, _ := ta.tables("s")
	la2, _, _ := ta2.tables("s")
	lb, _, _ := tb.tables("s")
	if strings.Join(tableNames(la), ",") != strings.Join(tableNames(la2), ",") {
		t.Fatal("same key, different catalog")
	}
	same := 0
	inB := map[string]bool{}
	for _, n := range tableNames(lb) {
		inB[n] = true
	}
	for _, n := range tableNames(la) {
		if inB[n] {
			same++
		}
	}
	if same*10 > len(la) {
		t.Fatalf("two installs share %d of %d tables", same, len(la))
	}
	if a.profile.tables == b.profile.tables && a.profile.style == b.profile.style &&
		strings.Join(a.profile.schemas, ",") == strings.Join(b.profile.schemas, ",") {
		t.Fatal("profiles are equal")
	}
	// e as duas falam o assunto da aplicação
	if a.Sector != "health" || b.Sector != "health" {
		t.Fatalf("sectors %s %s", a.Sector, b.Sector)
	}
}

// TestHarvestPicksSectorLanguageAndAppWords (BK-Z85, ST-690): rotas e textos de uma clínica em português dão o
// setor saúde, o idioma português e as palavras da própria aplicação no labirinto e no catálogo.
func TestHarvestPicksSectorLanguageAndAppWords(t *testing.T) {
	f := NewFlavor(key, clinicInput())
	if f.Sector != "health" || f.Lang != "pt" {
		t.Fatalf("sector %s lang %s", f.Sector, f.Lang)
	}
	for _, w := range []string{"paciente", "consulta", "exame", "prontuario", "agenda"} {
		if !contains(f.Topics, w) {
			t.Fatalf("topic %s missing: %v", w, f.Topics)
		}
	}
	m := NewMazeFlavored(key, DefaultMazeConfig(), f, &fixedClock{t0})
	p := m.Serve("sess", m.EntryPath("sess"), true, 1600)
	body := string(p.Response.Body)
	if !strings.Contains(body, `lang="pt-BR"`) || !strings.Contains(body, "Responsável") {
		t.Fatalf("page not in portuguese: %.400s", body)
	}
	// um setor de varejo em inglês vira outro sabor
	g := NewFlavor(key, HarvestInput{Paths: []string{"/products/1", "/cart/items", "/orders/7/shipment", "/coupons", "/checkout"}})
	if g.Sector != "retail" || g.Lang != "en" {
		t.Fatalf("retail: %s %s", g.Sector, g.Lang)
	}
	// sem nada colhido, sai o sabor neutro, mas ainda diferente por chave
	if n := NewFlavor(key, HarvestInput{}); n.Sector != "generic" || len(n.Topics) < 20 {
		t.Fatalf("empty harvest: %s %d", n.Sector, len(n.Topics))
	}
}

// TestNothingRealLeaksIntoTheBait (BK-Z86, ST-691): nome de pessoa, marca, e-mail, CPF, palavra sensível e palavra
// de uma página só não aparecem em nenhum lugar da isca: temas, páginas do labirinto, frases de Markov e catálogo.
func TestNothingRealLeaksIntoTheBait(t *testing.T) {
	f := NewFlavor(key, clinicInput())
	noLeak(t, "topics", strings.Join(f.Topics, " "))
	noLeak(t, "words", strings.Join(f.Words, " "))
	for _, d := range digitLeaks {
		if strings.Contains(strings.Join(f.Topics, " ")+strings.Join(f.Words, " "), d) {
			t.Fatalf("names keep %q", d)
		}
	}
	m := NewMazeFlavored(key, DefaultMazeConfig(), f, &fixedClock{t0})
	path := m.EntryPath("sess")
	for i := range 40 {
		p := m.Serve("sess", path, true, 2400)
		body := string(p.Response.Body)
		noLeak(t, "maze page", body)
		hs := hrefs(body)
		if len(hs) == 0 {
			t.Fatalf("page %d has no links", i)
		}
		path = hs[len(hs)/2]
	}
	r := seeded("markov")
	for range 200 {
		s := f.chain.sentence(r)
		noLeak(t, "markov", s)
		if s != "" && !IsSafe(s) {
			t.Fatalf("unsafe sentence %q", s)
		}
	}
	tt := flavoredTactics(f)
	tables, ff, baseN := tt.tables("sess")
	for i := range tables {
		noLeak(t, "table", tables[i].name+" "+tables[i].comment)
		if i%25 == 0 {
			for _, c := range tt.columns("sess", tables, ff, baseN, i) {
				noLeak(t, "column", c.name)
			}
		}
	}
}

// TestTrafficGrowsTheCatalogOnlyAtTheEnd (BK-Z87, BK-Z88, ST-692): chamadas reais com 200 de várias origens não
// apontadas ensinam palavras novas (por acertos ou por tempo); o catálogo ganha tabelas só no fim e o que já existia
// fica igual. Origem apontada, status diferente de 200 e valor de um usuário só não ensinam nada. O log basta.
func TestTrafficGrowsTheCatalogOnlyAtTheEnd(t *testing.T) {
	f := NewFlavor(key, clinicInput())
	tt := flavoredTactics(f)
	before, ff, baseN := tt.tables("sess")
	colsBefore := tt.columns("sess", before, ff, baseN, 11)

	now := t0
	// atacante apontado martelando palavras: nada entra
	for range 50 {
		f.Observe("6.6.6.6", "/carteirinhas/beneficios", 200, false, now)
	}
	// valor de um usuário só (nome na rota), mesmo com 200 e muitos acertos: nada entra
	for range 50 {
		f.Observe("10.0.0.9", "/perfil/fulano", 200, true, now)
	}
	// 404 não ensina
	for i := range 9 {
		f.Observe("10.0.0."+string(rune('a'+i)), "/vacinas", 404, true, now)
	}
	if g := f.Grown(); len(g) != 0 {
		t.Fatalf("grew from untrusted traffic: %v", g)
	}
	// por acertos: 5 acertos de 3 origens
	for i := range 5 {
		f.Observe("10.0.1."+string(rune('a'+i%3)), "/carteirinhas/beneficios?plano=x", 200, true, now)
	}
	if g := f.Grown(); !contains(g, "carteirinha") || !contains(g, "beneficio") || !contains(g, "plano") || contains(g, "x") {
		t.Fatalf("by hits: %v", g)
	}
	// por tempo: 1 acerto de cada origem, depois de uma hora
	line := `%s - - [07/Dec/2026:10:00:00 +0000] "GET /vacinas/campanhas HTTP/1.1" 200 512 "-" "Mozilla/5.0"`
	for _, ip := range []string{"10.0.2.1", "10.0.2.2", "10.0.2.3"} {
		f.ObserveLog(strings.Replace(line, "%s", ip, 1), func(string) bool { return false }, now)
	}
	f.ObserveLog(strings.Replace(strings.Replace(line, "%s", "10.0.2.4", 1), "vacinas/campanhas", "remessas", 1), func(s string) bool { return s == "10.0.2.4" }, now)
	if contains(f.Grown(), "vacina") {
		t.Fatal("grew before the hour")
	}
	f.Tick(now.Add(61 * time.Minute))
	g := f.Grown()
	if !contains(g, "vacina") || !contains(g, "campanha") || contains(g, "remessa") || contains(g, "fulano") {
		t.Fatalf("by time: %v", g)
	}

	after, ff2, baseN2 := tt.tables("sess")
	if baseN2 != baseN || len(after) != len(before)+len(g)*DefaultGrowConfig().PerWord {
		t.Fatalf("tables %d -> %d for %d words", len(before), len(after), len(g))
	}
	if strings.Join(tableNames(after[:len(before)]), ",") != strings.Join(tableNames(before), ",") {
		t.Fatal("existing tables changed")
	}
	colsAfter := tt.columns("sess", after, ff2, baseN2, 11)
	if len(colsAfter) != len(colsBefore) {
		t.Fatal("columns of an old table changed")
	}
	for i := range colsAfter {
		if colsAfter[i] != colsBefore[i] {
			t.Fatal("columns of an old table changed")
		}
	}
	found := false
	for _, x := range after[len(before):] {
		if strings.Contains(strings.ToLower(x.name), "vacina") {
			found = true
		}
	}
	if !found {
		t.Fatal("grown word gave no table")
	}

	// reiniciar com a lista persistida refaz o mesmo catálogo
	r := NewFlavor(key, clinicInput())
	r.Restore(g)
	again, _, _ := flavoredTactics(r).tables("sess")
	if strings.Join(tableNames(again), ",") != strings.Join(tableNames(after), ",") {
		t.Fatal("restore changed the catalog")
	}

	// sob ataque, só com o log: as linhas 200 de origens não apontadas montam o vocabulário
	logLines := []string{
		strings.Replace(line, "%s", "10.1.0.1", 1),
		`10.1.0.2 - - [07/Dec/2026:10:00:01 +0000] "GET /exames/resultados HTTP/1.1" 200 90 "-" "x"`,
		`10.1.0.3 - - [07/Dec/2026:10:00:02 +0000] "POST /consultas HTTP/1.1" 201 90 "-" "x"`,
		`6.6.6.6 - - [07/Dec/2026:10:00:03 +0000] "GET /pacientes/admin HTTP/1.1" 200 90 "-" "x"`,
	}
	paths := ParseAccessLog(logLines, func(s string) bool { return s == "6.6.6.6" })
	if len(paths) != 2 || paths[1] != "/exames/resultados" {
		t.Fatalf("log paths %v", paths)
	}
}
