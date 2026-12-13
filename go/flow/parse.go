// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"errors"
	"math"

	"possessiosec.com/possessio/go/jsonstrict"
)

// ErrModel é o erro do arquivo de modelo recusado inteiro.
var ErrModel = errors.New("modelo de caminho inválido")

// ParseModel lê o modelo com o parser estrito (chave repetida, tipo errado ou versão desconhecida recusam
// o arquivo todo). É o que o gate usa; nada do modelo é aceito pela metade.
func ParseModel(text string) (Model, error) {
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return Model{}, ErrModel
	}
	v, ok := root["version"].(int64)
	if !ok || v != 1 && v != ModelVersion {
		return Model{}, ErrModel
	}
	classes, ok := root["classes"].(map[string]any)
	if !ok {
		return Model{}, ErrModel
	}
	ver := 1 // versão escolhida por igualdade: nenhuma conversão de int64 para int
	if v == ModelVersion {
		ver = ModelVersion
	}
	m := Model{Version: ver, Classes: map[string]map[string]StepInfo{}}
	m.Window, _ = root["window"].(string)
	if m.MinSupport, ok = asCount(root["min_support"]); !ok {
		return Model{}, ErrModel
	}
	for c, v := range classes {
		steps, ok := v.(map[string]any)
		if !ok {
			return Model{}, ErrModel
		}
		m.Classes[c] = map[string]StepInfo{}
		for s, v := range steps {
			o, ok := v.(map[string]any)
			if !ok {
				return Model{}, ErrModel
			}
			sessions, ok1 := asCount(o["sessions"])
			origins, ok2 := asCount(o["origins"])
			crossSite, ok3 := asCount(o["cross_site"])
			maxRepeat, ok4 := asCount(o["max_repeat"])
			if !ok1 || !ok2 || !ok3 || !ok4 {
				return Model{}, ErrModel
			}
			info := StepInfo{Sessions: sessions, Origins: origins, CrossSite: crossSite, MaxRepeat: maxRepeat}
			if nv, has := o["next"]; has {
				next, err := parseNext(nv)
				if err != nil {
					return Model{}, err
				}
				info.Next = next
			}
			if rv, has := o["rule"]; has {
				r, ok := rv.(map[string]any)
				if !ok {
					return Model{}, ErrModel
				}
				list, ok := r["any_of"].([]any)
				if !ok || len(list) == 0 || len(list) > 4 {
					return Model{}, ErrModel
				}
				rule := &Rule{}
				for _, x := range list {
					q, ok := x.(string)
					if !ok || q == "" {
						return Model{}, ErrModel
					}
					rule.AnyOf = append(rule.AnyOf, q)
				}
				switch f := r["coverage"].(type) {
				case float64:
					rule.Coverage = f
				case int64:
					rule.Coverage = float64(f)
				}
				info.Rule = rule
			}
			m.Classes[c][s] = info
		}
	}
	return m, nil
}

// parseNext lê as transições de um passo. Contagem zero, negativa ou fora da faixa recusa o arquivo.
func parseNext(v any) (map[string]Edge, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return nil, ErrModel
	}
	out := make(map[string]Edge, len(o))
	for to, x := range o {
		eo, ok := x.(map[string]any)
		if !ok || to == "" {
			return nil, ErrModel
		}
		n, ok1 := asCount(eo["count"])
		fast, ok2 := asCount(eo["fast_ms"])
		if !ok1 || !ok2 || n == 0 {
			return nil, ErrModel
		}
		out[to] = Edge{Count: n, FastMs: fast}
	}
	return out, nil
}

// asCount lê uma contagem do modelo: ausente ou de outro tipo vale 0; negativa ou acima de 32 bits recusa o
// arquivo (a conversão para int nunca trunca, em nenhuma plataforma).
func asCount(v any) (int, bool) {
	n, ok := v.(int64)
	if !ok {
		return 0, true
	}
	if n < 0 || n > math.MaxInt32 {
		return 0, false
	}
	return int(n), true
}
