// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"flag"
	"os"
	"testing"
)

var updateDefault = flag.Bool("update-default", false, "regrava deploy/container/advisor-openai.json")

// BK-LLM44: o arquivo que o instalador aplica é a mesma escolha padrão da console, só formas e com tetos.
func TestDefaultOpenAIFileMatchesForm(t *testing.T) {
	const path = "../../deploy/container/advisor-openai.json"
	want, warnings, err := DefaultOpenAIForm("pt-BR").Render()
	if err != nil {
		t.Fatal(err)
	}
	if *updateDefault {
		if err := os.WriteFile(path, want, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("advisor-openai.json difere do formulário padrão:\n%s", got)
	}
	c, err := ParseConfig(got)
	if err != nil {
		t.Fatal(err)
	}
	if c.Provider.BaseURL != OpenAIBaseURL || c.Provider.APIKeyRef != "secret:"+SecretAPIKey || c.Budget.MoneyPerMonth <= 0 || c.Price.OutputPerMTok <= 0 {
		t.Fatalf("%+v", c)
	}
	on := 0
	for name, f := range c.Features {
		if !f.Enabled {
			continue
		}
		on++
		if f.Data != DataShape || f.TokensPerDay <= 0 {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if on != 2 {
		t.Fatalf("%d funcionalidades ligadas", on)
	}
	for _, w := range warnings {
		if w == "external_redacted" || w == "no_money_cap" || w == "price_needed" {
			t.Errorf("aviso %s no padrão", w)
		}
	}
}
