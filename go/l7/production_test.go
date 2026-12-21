// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"strings"
	"testing"
)

// A borda de produção em Compose (deploy/hardening/mtls/envoy-production.yaml, modelo do apps.sh) carrega os mesmos
// blocos hcm e early-routes da referência, só com outra indentação, e as mesmas opções de caminho e de corpo para o
// gate (BK-L7-64, ST-745). No laboratório das falhas de 2026 a referência recusou o que a produção deixava passar:
// Host fora da lista, corpo declarado acima do limite do WAF, cabeçalho com sublinhado.
const productionEdge = "deploy/hardening/mtls/envoy-production.yaml"

// dedent tira a indentação comum das linhas não vazias.
func dedent(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	min := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if n := len(l) - len(strings.TrimLeft(l, " ")); min < 0 || n < min {
			min = n
		}
	}
	for i, l := range lines {
		if len(l) >= min && min > 0 {
			lines[i] = l[min:]
		}
	}
	return strings.Join(lines, "\n")
}

// blockIn devolve o conteúdo do primeiro bloco marcado com o nome dado.
func blockIn(t *testing.T, text, name string) string {
	t.Helper()
	b := strings.Index(text, "# possessio-l7:begin "+name+"\n")
	e := strings.Index(text, "# possessio-l7:end "+name)
	if b < 0 || e < b {
		t.Fatalf("bloco %s ausente", name)
	}
	body := text[b+len("# possessio-l7:begin "+name+"\n") : e]
	return body[:strings.LastIndex(body, "\n")+1]
}

func TestProductionEdgeCarriesTheReferenceBlocks(t *testing.T) {
	prod := read(t, productionEdge)
	blocks, err := Render(Reference(Normal), Reference(Paranoia))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hcm", "early-routes"} {
		if got, want := dedent(blockIn(t, prod, name)), dedent(blocks[name]); got != want {
			t.Errorf("bloco %s da produção difere do perfil:\n%s\n--- esperado ---\n%s", name, got, want)
		}
	}
	for _, line := range []string{
		"normalize_path: true",
		"merge_slashes: false",
		"path_with_escaped_slashes_action: KEEP_UNCHANGED",
		"with_request_body: { max_request_bytes: 65536, allow_partial_message: true, pack_as_bytes: true }",
	} {
		if !strings.Contains(prod, line) {
			t.Errorf("produção sem %q", line)
		}
	}
	if strings.Contains(prod, `domains: ["*"]`) {
		t.Error(`produção aceita qualquer Host (domains: ["*"])`)
	}
}

// The installed edge carries every block (token buckets, breakers, overload manager, posture runtime layer), at its own
// depth, exactly as possessio-l7 renders them: hand edits fail here (possessio-l7 render -write fixes them).
func TestProductionEdgeCarriesEveryRenderedBlock(t *testing.T) {
	prod := read(t, productionEdge)
	present := RenderedBlocks(prod)
	for _, name := range BlockNames {
		if !contains(present, name) {
			t.Errorf("block %s missing from %s", name, productionEdge)
		}
	}
	blocks, err := Render(Reference(Normal), Reference(Paranoia))
	if err != nil {
		t.Fatal(err)
	}
	out, err := ReplaceBlocks(prod, blocks)
	if err != nil {
		t.Fatal(err)
	}
	if out != prod {
		t.Errorf("%s: possessio-l7 blocks differ from the rendered profiles: run possessio-l7 render -write", productionEdge)
	}
}

// A block rendered at the reference depth moves to the depth of its marker and back.
func TestReplaceBlocksFollowsTheMarkerDepth(t *testing.T) {
	blocks, err := Render(Reference(Normal), Reference(Paranoia))
	if err != nil {
		t.Fatal(err)
	}
	deep := "a:\n        # possessio-l7:begin listener\n        # possessio-l7:end listener\n"
	out, err := ReplaceBlocks(deep, map[string]string{"listener": blocks["listener"]})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "\n        per_connection_buffer_limit_bytes: 65536\n") {
		t.Fatalf("not at the marker depth:\n%s", out)
	}
	if again, _ := ReplaceBlocks(out, map[string]string{"listener": blocks["listener"]}); again != out {
		t.Fatal("rendering twice changed the file")
	}
}
