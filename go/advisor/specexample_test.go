// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"os"
	"regexp"
	"testing"
)

// O exemplo de configuração da spec precisa ser aceito tal como está (BK-LLM11, BK-LLM13).
func TestSpecConfigExampleParses(t *testing.T) {
	spec, err := os.OpenRoot("../../spec/suite")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = spec.Close() }()
	for _, p := range []string{"llm-advisor.md", "llm-advisor.pt-BR.md"} {
		b, err := spec.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile("(?s)```json\n(.*?)```").FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s: sem exemplo json", p)
		}
		c, err := ParseConfig(m[1])
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if c.Features[FeatRoutes].Data != DataShape {
			t.Fatalf("%s: nível de dado inesperado", p)
		}
	}
}
