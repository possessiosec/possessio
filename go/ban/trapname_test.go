// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"errors"
	"strings"
	"testing"
)

// BK-TRAP21 (ST-974): the suggested name follows the niche and the language of the application.
func TestSuggestTrapNiche(t *testing.T) {
	cases := []struct {
		name   string
		clues  TrapClues
		sector string
		lang   string
		why    string
		want   []string // labels from the niche list that may come first
	}{
		{"shop in Portuguese", TrapClues{AppNames: []string{"loja"}, PageLangs: []string{"pt-BR", "pt-BR"},
			Paths: []string{"/produtos", "/carrinho", "/pedidos/123", "/categoria/roupas", "/checkout", "/cupom"},
			Texts: []string{"Seu carrinho de produtos com desconto", "Acompanhe seu pedido e a entrega do produto"}},
			"retail", "pt", "page", trapNames["retail"]["pt"]},
		{"insurer in English", TrapClues{AppNames: []string{"portal"},
			Paths: []string{"/policies", "/claims/new", "/quote", "/coverage", "/renewal", "/broker"},
			Texts: []string{"Manage your policy and claim online", "Get a quote for your coverage and policy"}},
			"insurance", "en", "words", trapNames["insurance"]["en"]},
		{"clinic in Spanish by lang", TrapClues{PageLangs: []string{"es-AR"}, Paths: []string{"/patient", "/appointment", "/exam", "/lab", "/prescription"}},
			"health", "es", "page", trapNames["health"]["es"]},
		{"nothing known", TrapClues{}, "generic", "en", "words", trapNames["generic"]["en"]},
	}
	for _, c := range cases {
		s, err := SuggestTrapNames(c.clues, "example.com.br", 5, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if s.Sector != c.sector || s.Lang != c.lang || s.Why != c.why {
			t.Fatalf("%s: got %s/%s/%s", c.name, s.Sector, s.Lang, s.Why)
		}
		if len(s.Hosts) != 5 {
			t.Fatalf("%s: %v", c.name, s.Hosts)
		}
		first := strings.TrimSuffix(s.Hosts[0], ".example.com.br")
		ok := false
		for _, w := range c.want {
			ok = ok || w == first
		}
		if !ok {
			t.Fatalf("%s: first %q not from the niche list", c.name, s.Hosts[0])
		}
		for _, h := range s.Hosts {
			if ValidTrapHost(h) != nil || !strings.HasSuffix(h, ".example.com.br") {
				t.Fatalf("%s: bad %q", c.name, h)
			}
		}
	}
}

// BK-TRAP21 (ST-975): no listed name gives the bait away, the application's own words come with a "forgotten"
// suffix, and different domains get a different order.
func TestSuggestTrapLists(t *testing.T) {
	for sec, byLang := range trapNames {
		for l, names := range byLang {
			for _, n := range names {
				if err := ValidTrapHost(n + ".example.com"); err != nil {
					t.Fatalf("%s/%s %q: %v", sec, l, n, err)
				}
			}
		}
	}
	clues := TrapClues{PageLangs: []string{"pt-BR"}, Paths: []string{"/pedidos", "/pedidos/1", "/produtos", "/carrinho", "/estoque"}}
	s, err := SuggestTrapNames(clues, "loja.com.br", 12, nil)
	if err != nil {
		t.Fatal(err)
	}
	own := false
	for _, h := range s.Hosts {
		own = own || strings.HasPrefix(h, "pedido-") || strings.HasPrefix(h, "produto-")
	}
	if !own {
		t.Fatalf("no name from the application's words: %v", s.Hosts)
	}
	differ := false
	for _, d := range []string{"a.com", "b.com", "c.com", "d.com"} {
		o, _ := SuggestTrapNames(clues, d, 1, nil)
		differ = differ || strings.TrimSuffix(o.Hosts[0], "."+d) != strings.TrimSuffix(s.Hosts[0], ".loja.com.br")
	}
	if !differ {
		t.Fatal("every domain gets the same first name")
	}
}

// BK-TRAP21 (ST-976): an application host or a name the zone already has is never offered; a failed lookup stops.
func TestSuggestTrapSkipsTaken(t *testing.T) {
	all, _ := SuggestTrapNames(TrapClues{}, "example.com", 3, nil)
	clues := TrapClues{AppHosts: []string{all.Hosts[0]}}
	s, err := SuggestTrapNames(clues, "example.com", 3, func(h string) (bool, error) { return h == all.Hosts[1], nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range s.Hosts {
		if h == all.Hosts[0] || h == all.Hosts[1] {
			t.Fatalf("offered %q: %v", h, s.Hosts)
		}
	}
	if _, err := SuggestTrapNames(TrapClues{}, "example.com", 3, func(string) (bool, error) { return false, errors.New("down") }); err == nil {
		t.Fatal("lookup failure ignored")
	}
	if _, err := SuggestTrapNames(TrapClues{}, "localhost", 3, nil); err == nil {
		t.Fatal("bad domain accepted")
	}
	if _, err := SuggestTrapNames(TrapClues{}, "example.com", 3, func(string) (bool, error) { return true, nil }); err == nil {
		t.Fatal("no free name without error")
	}
}
