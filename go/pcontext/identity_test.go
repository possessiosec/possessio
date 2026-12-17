// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pcontext

import "testing"

// BK-RY15: o cabeçalho de identidade que chega repetido ou com valores juntados por vírgula é ambíguo (a aplicação
// pode ler o primeiro, o último ou a lista) e recusa, mesmo que um dos valores seja o da marca.
func TestCheckIdentityAmbiguousValues(t *testing.T) {
	claims := map[string]any{"sub": "mallory", "device_id": "d-9", "mode": "enforce", "checks": "passed"}
	for name, h := range map[string]map[string][]string{
		"repetido igual":     {"X-Possessio-User": {"mallory", "mallory"}},
		"repetido diferente": {"X-Possessio-User": {"mallory", "admin"}},
		"vírgula":            {"X-Possessio-User": {"mallory,admin"}},
		"vírgula e espaço":   {"X-Possessio-Device": {"d-9, d-1"}},
		"minúsculas e _":     {"x_possessio_mode": {"off"}},
		"duas grafias":       {"X-Possessio-Checks": {"passed"}, "x_possessio_checks": {"passed"}},
	} {
		if err := CheckIdentity(claims, h); err == nil {
			t.Errorf("%s: passou", name)
		}
	}
	// cabeçalho presente, mesmo vazio, sem a claim que o sustenta na marca
	if err := CheckIdentity(map[string]any{"mode": "enforce"}, map[string][]string{"X-Possessio-User": {""}}); err == nil {
		t.Error("usuário vazio sem sub na marca: passou")
	}
	for name, h := range map[string]map[string][]string{
		"todos iguais à marca": {"X-Possessio-User": {"mallory"}, "X-Possessio-Device": {"d-9"}, "X-Possessio-Mode": {"enforce"}, "X-Possessio-Checks": {"passed"}},
		"lista vazia":          {"X-Possessio-User": {}},
		"outro cabeçalho":      {"X-User": {"admin"}},
	} {
		if err := CheckIdentity(claims, h); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
