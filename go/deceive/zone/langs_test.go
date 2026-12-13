// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"strings"
	"testing"
)

// TestEveryNameLanguageHasFullSectorDictionaries (BK-Z89, ST-693): 13 idiomas, 6 setores, 24 palavras cada, todas
// identificadores sem acento e sem palavra sensível; esquemas e sufixos de coluna presentes.
func TestEveryNameLanguageHasFullSectorDictionaries(t *testing.T) {
	if len(nameLangs) != 13 {
		t.Fatalf("%d languages", len(nameLangs))
	}
	seen := map[string]bool{}
	for _, nl := range nameLangs {
		if seen[nl.code] {
			t.Fatalf("duplicate %s", nl.code)
		}
		seen[nl.code] = true
		if len(nl.schemas) < 6 || len(nl.fieldSuffixes) < 8 {
			t.Fatalf("%s: schemas %d fields %d", nl.code, len(nl.schemas), len(nl.fieldSuffixes))
		}
		for _, s := range sectorNames {
			if n := len(nl.sectors[s]); n != 24 {
				t.Errorf("%s/%s has %d words", nl.code, s, n)
			}
			for _, w := range nl.sectors[s] {
				if !nameOK(w) {
					t.Errorf("%s/%s: %q", nl.code, s, w)
				}
			}
		}
	}
}

// TestNameLanguageAndSectorComeFromTheApp (BK-Z89, ST-693): rotas e campos em cada idioma escolhem o idioma dos
// nomes e o setor; o catálogo sai nesse idioma, com os esquemas e sufixos dele.
func TestNameLanguageAndSectorComeFromTheApp(t *testing.T) {
	cases := []struct {
		lang, sector string
		paths        []string
	}{
		{"es", "health", []string{"/pacientes/1/citas", "/recetas", "/medicos/agenda", "/examenes/resultados"}},
		{"zh", "retail", []string{"/api/shangpin/list", "/api/dingdan/create", "/api/gouwuche", "/api/kucun/query", "/api/youhuiquan"}},
		{"fr", "finance", []string{"/comptes/2/solde", "/virements", "/cartes/plafond", "/releves"}},
		{"ru", "erp", []string{"/postavshchik", "/zakupka/zayavka", "/sklad/otgruzka", "/sotrudnik"}},
		{"id", "education", []string{"/siswa/9/nilai", "/kelas/jadwal", "/ujian", "/guru"}},
		{"de", "insurance", []string{"/schaden/meldung", "/praemie", "/versicherter/1", "/makler"}},
		{"ja", "health", []string{"/kanja/1/yoyaku", "/kensa/kekka", "/karute", "/shohosen"}},
		{"tr", "retail", []string{"/urun/1", "/siparis", "/sepet", "/musteri/iade"}},
		{"vi", "retail", []string{"/san-pham/1", "/don-hang", "/gio-hang", "/khach-hang"}},
		{"it", "finance", []string{"/conto/1/saldo", "/bonifico", "/estratto", "/fattura"}},
		{"pl", "health", []string{"/pacjent/1/wizyta", "/recepta", "/lekarz", "/skierowanie"}},
		{"pt", "finance", []string{"/contas/1/extrato", "/transferencias", "/cartoes/limite", "/emprestimos/parcelas"}},
		{"en", "retail", []string{"/products/1", "/cart/items", "/orders/7/shipment", "/coupons"}},
	}
	for _, c := range cases {
		f := NewFlavor(key, HarvestInput{Paths: c.paths})
		if f.NameLang != c.lang || f.Sector != c.sector {
			t.Errorf("%s: got %s/%s", c.lang, f.NameLang, f.Sector)
			continue
		}
		if f.Lang != "pt" && f.Lang != "en" {
			t.Errorf("%s: page language %s", c.lang, f.Lang)
		}
		tables, ff, baseN := flavoredTactics(f).tables("s")
		nl := nameLangOf(c.lang)
		hit := 0
		for _, tb := range tables {
			if !contains(nl.schemas, tb.schema) {
				t.Fatalf("%s: schema %s not from the language", c.lang, tb.schema)
			}
			for _, w := range nl.pool(c.sector) {
				if strings.Contains(strings.ToLower(tb.name), strings.ReplaceAll(w, "_", "")) || strings.Contains(strings.ToLower(tb.name), w) {
					hit++
					break
				}
			}
		}
		if hit*2 < len(tables) {
			t.Errorf("%s: only %d of %d tables use the language", c.lang, hit, len(tables))
		}
		cols := flavoredTactics(f).columns("s", tables, ff, baseN, 3)
		suffixed := false
		for _, col := range cols {
			for _, s := range nl.fieldSuffixes {
				if strings.HasSuffix(col.name, "_"+s) {
					suffixed = true
				}
			}
		}
		if !suffixed && len(cols) > 8 {
			t.Errorf("%s: no column suffix from the language: %v", c.lang, cols)
		}
	}
	// sem pista de idioma, os nomes ficam no idioma das páginas
	if f := NewFlavor(key, HarvestInput{}); f.NameLang != "en" {
		t.Fatalf("empty harvest names in %s", f.NameLang)
	}
}

// TestSensitiveWordsInOtherLanguagesStayOut (BK-Z86, BK-Z89): senha e documento pessoal nos outros idiomas também
// ficam de fora.
func TestSensitiveWordsInOtherLanguagesStayOut(t *testing.T) {
	f := NewFlavor(key, HarvestInput{Paths: []string{"/clientes/contrasena", "/clientes/dni", "/kullanici/sifre", "/yonghu/mima",
		"/pengguna/kata-sandi", "/uzytkownik/haslo", "/pacientes/curp", "/pacientes/citas", "/recetas"}})
	all := strings.Join(f.Topics, " ") + " " + strings.Join(f.Words, " ")
	for _, w := range []string{"contrasena", "dni", "sifre", "mima", "haslo", "curp"} {
		if contains(f.Topics, w) || contains(f.Words, w) {
			t.Fatalf("%s kept: %s", w, all)
		}
	}
}

// TestInstallerLanguagesLimitTheDetection (BK-Z89, ST-693): os idiomas marcados na instalação são os únicos
// candidatos; sem pista, vale o primeiro marcado; "auto" ou vazio volta aos 13.
func TestInstallerLanguagesLimitTheDetection(t *testing.T) {
	zh := []string{"/api/shangpin/list", "/api/dingdan/create", "/api/gouwuche", "/api/kucun/query"}
	if f := NewFlavor(key, HarvestInput{Paths: zh, Langs: ParseLangs("pt, es")}); f.NameLang != "pt" {
		t.Fatalf("unmarked language won: %s", f.NameLang)
	}
	es := []string{"/pacientes/1/citas", "/recetas", "/medicos/agenda"}
	if f := NewFlavor(key, HarvestInput{Paths: es, Langs: ParseLangs("pt,es")}); f.NameLang != "es" {
		t.Fatalf("marked es not detected: %s", f.NameLang)
	}
	if f := NewFlavor(key, HarvestInput{Paths: []string{"/products"}, Langs: ParseLangs("es")}); f.NameLang != "es" {
		t.Fatalf("single marked language not used: %s", f.NameLang)
	}
	if f := NewFlavor(key, HarvestInput{Paths: zh, Langs: ParseLangs("auto")}); f.NameLang != "zh" {
		t.Fatalf("auto: %s", f.NameLang)
	}
	if f := NewFlavor(key, HarvestInput{Paths: zh, Langs: ParseLangs("xx")}); f.NameLang != "zh" {
		t.Fatalf("unknown code: %s", f.NameLang)
	}
}
