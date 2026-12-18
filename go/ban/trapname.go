// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/deceive/schema"
	"possessiosec.com/possessio/go/deceive/zone"
)

// Suggested decoy names (S-0066, BK-TRAP21): a decoy only works when it looks like a host the company forgot. The
// suggestion first recognises the niche and the language of the protected applications, with the same detector the
// deception zone uses for its fake base (zone.NewFlavor: OpenAPI, routes, page titles and texts, application names),
// plus the lang attribute of the pages, and then picks names that a team in that niche and language would really
// leave behind (a sellers' panel for a shop, a brokers' portal for an insurer, an old internet banking for a bank),
// mixed with the application's own words ("pedidos-antigo"). Every name passes ValidTrapHost (no giveaway word) and
// is never an application host or a name the zone already has.

// TrapClues is what was recognised from the protected applications.
type TrapClues struct {
	AppNames  []string // POSSESSIO_APP_n_NAME
	AppHosts  []string // POSSESSIO_APP_n_HOST (never suggested)
	Paths     []string // routes seen on the pages (links, redirects), without query
	Texts     []string // titles, headings and descriptions of the pages
	PageLangs []string // lang attribute of each page that had one ("pt-BR", "en")
	Schema    *schema.LearnedSchema
	Langs     []string // POSSESSIO_DECEIVE_LANGS (empty = all)
}

// TrapSuggestion is the result: the niche and language recognised and the names, best first.
type TrapSuggestion struct {
	Sector string   // finance, health, retail, erp, education, insurance or generic
	Lang   string   // pt, es or en: the language of the names
	Why    string   // where the language came from: "page" or "words"
	Hosts  []string // full names under the domain
}

// Names per niche and language. Only the look of real forgotten hosts: legacy versions, partner portals, back
// offices. None carries a giveaway word (checked in tests).
var trapNames = map[string]map[string][]string{
	"finance": {
		"pt": {"ib-antigo", "correspondente", "portal-convenios", "credito-legado", "cobranca-v1", "gerente", "retaguarda", "extrato-v1"},
		"en": {"online-banking-old", "partner-portal", "loans-legacy", "statements-v1", "backoffice", "treasury", "collections"},
		"es": {"banco-antiguo", "portal-convenios", "creditos-v1", "cobranzas", "backoffice", "tesoreria"},
	},
	"health": {
		"pt": {"prontuario", "portal-medico", "laudos", "agenda-antiga", "convenios", "resultados-v1", "faturamento-tiss"},
		"en": {"ehr-legacy", "provider-portal", "lab-results", "patient-portal-old", "claims", "scheduling-v1"},
		"es": {"historia-clinica", "portal-medico", "resultados-v1", "turnos-antiguo", "convenios"},
	},
	"retail": {
		"pt": {"painel-lojista", "seller", "pedidos-antigo", "estoque", "loja-v1", "marketplace-admin", "fornecedores"},
		"en": {"seller-central", "merchant", "orders-legacy", "inventory", "shop-v1", "vendors", "fulfillment"},
		"es": {"panel-vendedor", "pedidos-antiguo", "inventario", "tienda-v1", "proveedores"},
	},
	"erp": {
		"pt": {"erp-legado", "compras", "financeiro", "rh-portal", "nfe-legado", "fornecedores", "contabil"},
		"en": {"erp-legacy", "procurement", "finance", "hr-portal", "vendors", "payroll-old", "ledger"},
		"es": {"erp-antiguo", "compras", "finanzas", "rrhh", "facturacion", "proveedores"},
	},
	"education": {
		"pt": {"secretaria", "portal-professor", "notas-antigo", "ava-v1", "matriculas", "financeiro-aluno"},
		"en": {"registrar", "faculty-portal", "grades-legacy", "lms-v1", "enrollment", "admissions"},
		"es": {"secretaria", "portal-docente", "notas-antiguo", "aula-virtual-v1", "inscripciones"},
	},
	"insurance": {
		"pt": {"portal-corretor", "sinistros", "cotacao-antiga", "apolices-v1", "vistoria", "subscricao"},
		"en": {"broker-portal", "claims-legacy", "quotes-v1", "policies", "underwriting", "agents"},
		"es": {"portal-corredor", "siniestros", "cotizador-v1", "polizas", "suscripcion"},
	},
	"generic": {
		"pt": {"painel", "admin", "homologacao", "api-antiga", "portal-v1", "suporte", "intranet"},
		"en": {"admin", "staging", "api-old", "portal-v1", "backoffice", "intranet", "support"},
		"es": {"panel", "admin", "pruebas", "api-antigua", "portal-v1", "intranet", "soporte"},
	},
}

// Suffixes that turn an application word into a "forgotten" host, per language.
var trapSuffix = map[string][]string{"pt": {"-antigo", "-v1", "-legado"}, "en": {"-legacy", "-old", "-v1"}, "es": {"-antiguo", "-v1"}}

// nameLang maps a page lang attribute or the detector's language to the language of the names.
func nameLang(l string) string {
	l = strings.ToLower(l)
	switch {
	case strings.HasPrefix(l, "pt"):
		return "pt"
	case strings.HasPrefix(l, "es"):
		return "es"
	}
	return "en"
}

// SuggestTrapNames recognises niche and language and returns up to n decoy names under domain. taken reports a name
// the zone already has (nil: no check); an error there stops the suggestion, since a real record must never be
// offered as bait.
func SuggestTrapNames(c TrapClues, domain string, n int, taken func(host string) (bool, error)) (TrapSuggestion, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if !hostnameRe.MatchString(domain) || !strings.Contains(domain, ".") {
		return TrapSuggestion{}, errors.New("ban: suggest needs the domain of the zone (example.com)")
	}
	if n <= 0 {
		n = 5
	}
	paths := append([]string{}, c.Paths...)
	for _, a := range c.AppNames {
		paths = append(paths, "/"+a) // the application names count as routes
	}
	f := zone.NewFlavor(nil, zone.HarvestInput{Schema: c.Schema, Paths: paths, Texts: c.Texts, Langs: c.Langs})
	s := TrapSuggestion{Sector: f.Sector, Lang: nameLang(f.NameLang), Why: "words"}
	if f.NameLang != "pt" && f.NameLang != "es" && f.NameLang != "en" {
		s.Lang = nameLang(f.Lang)
	}
	// BK-TRAP21: the lang attribute of the pages wins over the words when most pages agree.
	votes := map[string]int{}
	for _, l := range c.PageLangs {
		if strings.TrimSpace(l) != "" {
			votes[nameLang(l)]++
		}
	}
	best := 0
	for _, l := range []string{"pt", "es", "en"} {
		if votes[l] > best && 2*votes[l] > len(c.PageLangs) {
			s.Lang, s.Why, best = l, "page", votes[l]
		}
	}
	if _, ok := trapNames[s.Sector]; !ok {
		s.Sector = "generic"
	}
	// candidates: the niche first, then the application's own words with a "forgotten" suffix, then generic
	var labels []string
	labels = append(labels, rotate(trapNames[s.Sector][s.Lang], domain+"|"+s.Sector)...)
	used := 0
	for _, w := range f.Words {
		if used == 2 {
			break
		}
		w = asciiLabel(w)
		if len(w) < 4 || len(w) > 20 {
			continue
		}
		suf := trapSuffix[s.Lang]
		labels = append(labels, w+suf[seed(domain+"|"+w)%uint64(len(suf))])
		used++
	}
	if s.Sector != "generic" {
		labels = append(labels, rotate(trapNames["generic"][s.Lang], domain+"|generic")...)
	}
	apps := map[string]bool{}
	for _, h := range c.AppHosts {
		apps[strings.ToLower(strings.TrimSuffix(h, "."))] = true
	}
	seen := map[string]bool{}
	for _, l := range labels {
		if len(s.Hosts) == n {
			break
		}
		h := l + "." + domain
		if seen[h] || apps[h] || ValidTrapHost(h) != nil {
			continue
		}
		seen[h] = true
		if taken != nil {
			t, err := taken(h)
			if err != nil {
				return TrapSuggestion{}, err
			}
			if t {
				continue
			}
		}
		s.Hosts = append(s.Hosts, h)
	}
	if len(s.Hosts) == 0 {
		return s, errors.New("ban: no free decoy name; write one by hand")
	}
	return s, nil
}

// GuessDomain takes the registrable part of the first application host: the last two labels, or three when the
// second-level label is short under a two-letter country code (example.com.br).
func GuessDomain(hosts []string) string {
	for _, h := range hosts {
		l := strings.Split(strings.TrimSuffix(h, "."), ".")
		if len(l) < 2 {
			continue
		}
		k := 2
		if len(l) >= 3 && len(l[len(l)-1]) == 2 && len(l[len(l)-2]) <= 3 {
			k = 3
		}
		return strings.Join(l[len(l)-k:], ".")
	}
	return ""
}

// asciiLabel folds accents and keeps a DNS label ("matrícula" → "matricula"); "" when something else is left.
func asciiLabel(w string) string {
	w = strings.NewReplacer("á", "a", "à", "a", "â", "a", "ã", "a", "é", "e", "ê", "e", "í", "i", "ó", "o", "ô", "o", "õ", "o",
		"ú", "u", "ü", "u", "ç", "c", "ñ", "n").Replace(strings.ToLower(w))
	for _, r := range w {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return ""
		}
	}
	return w
}

func seed(s string) uint64 {
	h := sha256.Sum256([]byte(s))
	return binary.BigEndian.Uint64(h[:8])
}

// rotate gives each domain its own order of the same list, so two customers in the same niche do not get the same
// first name (BK-TRAP21), and the same domain always gets the same order.
func rotate(list []string, key string) []string {
	out := append([]string{}, list...)
	sort.SliceStable(out, func(i, j int) bool { return seed(key+"|"+out[i]) < seed(key+"|"+out[j]) })
	return out
}
