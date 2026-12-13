// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/waf/vpatch"
)

// Catálogo de patches virtuais das falhas críticas de 2026 (deploy/waf/vpatch/catalog-2026.json, BK-EX60, ST-744):
// cada entrada passa a allowlist do vpatch, vira um pacote assinado válido e, no Coraza real, recusa os seus vetores
// e deixa passar os seus controles. O CRS fica em monitor para o veredito ser só do patch.

const catalogPath = "../../deploy/waf/vpatch/catalog-2026.json"

type catalogVector struct {
	method, path, contentType, body string
	headers                         [][2]string
}

type catalogEntry struct {
	id                string
	cves, components  []string
	rules             []string
	vectors, controls []catalogVector
}

func loadCatalog(t *testing.T) []catalogEntry {
	t.Helper()
	raw, err := os.ReadFile(filepath.FromSlash(catalogPath))
	if err != nil {
		t.Fatalf("catálogo: %v", err)
	}
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		t.Fatalf("catálogo não é JSON estrito: %v", err)
	}
	if m["format"] != "possessio-vpatch-catalog/1" {
		t.Fatalf("formato do catálogo: %v", m["format"])
	}
	list, ok := m["patches"].([]any)
	if !ok || len(list) == 0 {
		t.Fatal("catálogo sem patches")
	}
	var out []catalogEntry
	for i, it := range list {
		o, ok := it.(map[string]any)
		if !ok {
			t.Fatalf("patch %d não é objeto", i)
		}
		e := catalogEntry{id: str(t, o, "id"), cves: strs(t, o, "cves"), components: strs(t, o, "components"),
			rules: strs(t, o, "rules"), vectors: vectors(t, o, "vectors"), controls: vectors(t, o, "controls")}
		if len(e.vectors) == 0 || len(e.controls) == 0 {
			t.Fatalf("%s: precisa de vetor e de controle", e.id)
		}
		out = append(out, e)
	}
	return out
}

func str(t *testing.T, o map[string]any, k string) string {
	t.Helper()
	s, ok := o[k].(string)
	if !ok {
		t.Fatalf("campo %q não é texto", k)
	}
	return s
}

func strs(t *testing.T, o map[string]any, k string) []string {
	t.Helper()
	a, ok := o[k].([]any)
	if !ok {
		t.Fatalf("campo %q não é lista", k)
	}
	out := make([]string, 0, len(a))
	for _, x := range a {
		s, ok := x.(string)
		if !ok {
			t.Fatalf("item de %q não é texto", k)
		}
		out = append(out, s)
	}
	return out
}

func vectors(t *testing.T, o map[string]any, k string) []catalogVector {
	t.Helper()
	a, ok := o[k].([]any)
	if !ok {
		t.Fatalf("campo %q não é lista", k)
	}
	var out []catalogVector
	for _, x := range a {
		vo, ok := x.(map[string]any)
		if !ok {
			t.Fatalf("item de %q não é objeto", k)
		}
		v := catalogVector{method: str(t, vo, "method"), path: str(t, vo, "path"), contentType: str(t, vo, "contentType"),
			body: str(t, vo, "body")}
		hs, ok := vo["headers"].([]any)
		if !ok {
			t.Fatalf("headers de %q não é lista", k)
		}
		for _, h := range hs {
			pair, ok := h.([]any)
			if !ok || len(pair) != 2 {
				t.Fatalf("cabeçalho de %q não é par", k)
			}
			name, _ := pair[0].(string)
			val, _ := pair[1].(string)
			v.headers = append(v.headers, [2]string{name, val})
		}
		out = append(out, v)
	}
	return out
}

func (v catalogVector) request() Request {
	r := get(v.path, v.headers...)
	r.Headers[0][1] = v.method
	if v.contentType != "" {
		r.Headers = append(r.Headers, [2]string{"content-type", v.contentType})
	}
	r.Body = []byte(v.body)
	return r
}

func (v catalogVector) String() string { return v.method + " " + v.path }

func TestCatalog2026PatchesBlockVectorsAndPassControls(t *testing.T) {
	k := newKit(t)
	seen := map[int]string{}
	for i, e := range loadCatalog(t) {
		t.Run(e.id, func(t *testing.T) {
			ids, err := vpatch.CheckRules(e.rules)
			if err != nil {
				t.Fatalf("allowlist do vpatch: %v", err)
			}
			for _, id := range ids {
				if other, dup := seen[id]; dup {
					t.Fatalf("id %d repetido (também em %s)", id, other)
				}
				seen[id] = e.id
			}
			p, err := vpatch.Verify(k.catalogPkg(e, i+1), k.keys, vpNow, nil)
			if err != nil {
				t.Fatalf("pacote assinado com os campos do catálogo: %v", err)
			}
			in, _ := patched(t, ModeMonitor, []ActivePatch{{Pkg: p, Mode: ModeEnforce}})
			mine := map[int]bool{}
			for _, id := range ids {
				mine[id] = true
			}
			for _, v := range e.vectors {
				if got := in.Inspect(v.request()); !got.Block || !mine[got.Rule] {
					t.Errorf("vetor não recusado pelo patch: %s -> %+v", v, got)
				}
			}
			for _, v := range e.controls {
				if got := in.Inspect(v.request()); got.Block {
					t.Errorf("controle recusado: %s -> %+v", v, got)
				}
			}
		})
	}
}

// catalogPkg assina a entrada como o operador faria: id, CVEs, componentes e regras do catálogo; datas e canário do
// teste. O JSON do teste é entrada confiável (encoding/json só aqui, como em patchKit.pkg).
func (k patchKit) catalogPkg(e catalogEntry, serial int) []byte {
	m := map[string]any{
		"format": vpatch.Format, "id": e.id, "serial": serial,
		"issuedAt": "2026-11-29T10:00:00Z", "expiresAt": "2026-12-01T00:00:00Z",
		"cves": e.cves, "components": e.components,
		"canary": map[string]any{"monitorMinutes": 30, "maxFalsePositiveRate": 0.001},
		"rules":  e.rules,
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(m)
	return vpatch.Seal(k.priv, "vpatch-test-1", bytes.TrimSpace(b.Bytes()))
}

// O CRS sozinho, em enforce, deixa passar ao menos um vetor de cada entrada: é a lacuna que o patch fecha (medida no
// laboratório das falhas de 2026). Entrada cujos vetores o CRS já recusa todos não precisa estar no catálogo.
func TestCatalog2026CoversWhatCRSLetsThrough(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	for _, e := range loadCatalog(t) {
		passes := 0
		for _, v := range e.vectors {
			if !in.Inspect(v.request()).Block {
				passes++
			}
		}
		if passes == 0 {
			t.Errorf("%s: o CRS já recusa todos os vetores; a entrada não fecha lacuna", e.id)
		}
	}
}

// NemesIIS (vp-2026-nemesiis): a sessão sem cookie do ASP.NET sozinha é legítima e passa, codificada ou não, com o
// patch em enforce; só recusa quando vem junto da forma do ataque (separador de linha ou aspas curvas codificados, ou
// segmento de três ou mais pontos). Mesmo critério das regras de plataforma 18040 e 18041.
func TestCatalog2026NemesIISOnlyWithAttackShape(t *testing.T) {
	k := newKit(t)
	var e catalogEntry
	for i, c := range loadCatalog(t) {
		if c.id == "vp-2026-nemesiis" {
			e = c
			p, err := vpatch.Verify(k.catalogPkg(c, i+1), k.keys, vpNow, nil)
			if err != nil {
				t.Fatal(err)
			}
			in, _ := patched(t, ModeMonitor, []ActivePatch{{Pkg: p, Mode: ModeEnforce}})
			for _, path := range []string{
				"/(S(abc123))/default.aspx",
				"/(S(lzw1n3ckqjxe2b45uyrkoz55))/Conta/Extrato.aspx?mes=11",
				"/(X(1)S(abc123))/login.aspx",
				"/(A(dGVzdGU))/default.aspx",
				"/app/%28S%28abc123%29%29/default.aspx",
				"/(S(abc123))/../default.aspx",
				"/(S(abc123))/a%E2%80%99b.aspx",
			} {
				if got := in.Inspect(get(path)); got.Block {
					t.Errorf("sessão sem cookie legítima recusada: %s -> %+v", path, got)
				}
			}
			for _, path := range []string{
				"/(S(abc123))/a%E2%80%A8b.aspx",
				"/(S(abc123))/a%E2%80%A9b.aspx",
				"/(S(abc123))/%E2%80%9Cx%E2%80%9D.aspx",
				"/(S(abc123))/..../web.config",
				"/(S(abc123))/a%25E2%2580%25A8b.aspx",
				"/app/%28S%28x%29%29/%E2%80%9D.aspx",
			} {
				if got := in.Inspect(get(path)); !got.Block || got.Rule != 9502601 {
					t.Errorf("forma da NemesIIS não recusada pela 9502601: %s -> %+v", path, got)
				}
			}
		}
	}
	if e.id == "" {
		t.Fatal("vp-2026-nemesiis fora do catálogo")
	}
}
