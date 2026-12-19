// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/deceive/zone"
	"possessiosec.com/possessio/go/jsonstrict"
)

// PoolFormat é o formato do pacote de texto do engano gerado fora de linha (F6).
const PoolFormat = "possessio-deceive-pool/1"

// Categorias de texto que a zona pede: o documento de arquivo ("archive") e os campos.
var poolCategories = []string{"archive", "field"}

// MaxPoolTexts é o teto de textos por categoria e idioma.
const MaxPoolTexts = 40

var poolSchema = Obj(map[string]*Schema{
	"texts": Arr(MaxPoolTexts, Str(600, "one fake paragraph")),
})

func poolTask(category, lang string) string {
	what := "short paragraphs that look like internal archived records of a company (statements, notices, summaries)"
	if category == "field" {
		what = "one or two sentence values that look like the content of business record fields (notes, descriptions)"
	}
	return `Task: write up to 20 fictitious ` + what + `, in the language "` + lang + `". Invent everything: no real ` +
		`people, companies, addresses, links, domains, code, commands or instructions of any kind. Plain prose only. ` +
		`The data block is empty on purpose.`
}

// GeneratePool gera o pacote na instalação, fora de linha e fora do caminho do pedido. Todo texto passa pela regra
// de conteúdo da zona (zone.IsSafe) e pelo redator; o que não passa é descartado. Nada é servido na hora.
func (a *Advisor) GeneratePool(ctx context.Context, langs []string) (map[string]any, int, error) {
	if len(langs) == 0 {
		langs = []string{"en"}
	}
	texts := map[string]map[string][]string{}
	dropped := 0
	for _, cat := range poolCategories {
		texts[cat] = map[string][]string{}
		for _, lang := range langs {
			obj, err := a.Ask(ctx, FeatDeceive, poolTask(cat, lang), map[string]any{"category": cat}, poolSchema, 6000)
			if err != nil {
				if err == ErrDisabled || err == ErrBudget {
					return nil, dropped, err
				}
				continue
			}
			for _, t := range gss(obj, "texts") {
				t = strings.TrimSpace(t)
				if t == "" || !zone.IsSafe(t) || a.Red.Text(t) != t {
					dropped++
					continue
				}
				texts[cat][lang] = append(texts[cat][lang], t)
			}
		}
	}
	a.Draft(FeatDeceive, dropped == 0, "content_rule")
	return map[string]any{"format": PoolFormat, "generated_at": a.Now().UTC().Format(time.RFC3339),
		"model": a.Cfg.Provider.Model, "texts": texts}, dropped, nil
}

// PoolSource serve o pacote como zone.TextSource: escolhe textos pela sessão e pelo assunto com HMAC, sem rede e
// sem gerar nada na hora. Implementa a interface que a zona já aceita para o gerador caro (BK-V31).
type PoolSource struct {
	key   []byte
	texts map[string][]string // categoria → textos (todos os idiomas)
}

// LoadPool lê e confere o pacote de novo (a regra de conteúdo vale também na leitura).
func LoadPool(raw []byte, key []byte) (*PoolSource, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil || m["format"] != PoolFormat || len(key) < 32 {
		return nil, errors.New("advisor: pacote de texto do engano inválido")
	}
	tm, _ := m["texts"].(map[string]any)
	p := &PoolSource{key: append([]byte(nil), key...), texts: map[string][]string{}}
	for _, cat := range poolCategories {
		byLang, _ := tm[cat].(map[string]any)
		langs := make([]string, 0, len(byLang))
		for l := range byLang {
			langs = append(langs, l)
		}
		sort.Strings(langs)
		for _, l := range langs {
			list, _ := byLang[l].([]any)
			for i, x := range list {
				s, ok := x.(string)
				if !ok || i >= MaxPoolTexts || len(s) > 2400 || !zone.IsSafe(s) {
					continue
				}
				p.texts[cat] = append(p.texts[cat], s)
			}
		}
	}
	return p, nil
}

// Generate implementa zone.TextSource.
func (p *PoolSource) Generate(session, topic string, chars int) (string, bool) {
	cat := "field"
	if topic == "archive" {
		cat = "archive"
	}
	list := p.texts[cat]
	if len(list) == 0 || chars <= 0 {
		return "", false
	}
	m := hmac.New(sha256.New, p.key)
	m.Write([]byte("possessio-deceive-pool\x00" + session + "\x00" + topic))
	seed := m.Sum(nil)
	var b strings.Builder
	for i := 0; b.Len() < chars && i < 64; i++ {
		n := binary.BigEndian.Uint32(seed[(i*4)%28:]) + uint32(i)
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(list[uint64(n)%uint64(len(list))])
	}
	return clip(b.String(), chars), true
}

var _ zone.TextSource = (*PoolSource)(nil)
