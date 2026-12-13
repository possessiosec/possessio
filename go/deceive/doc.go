// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package deceive é o lado do gate do possessio-deceive (S-0013, BK-V10..V42): decide se uma requisição
// recusada com alta confiança vai para a zona de deception. Desligado por padrão. Nada aqui envia, executa ou
// altera algo nos sistemas de quem ataca. Só biblioteca padrão.
package deceive

import "time"

// Clock dá a hora; trocável nos testes.
type Clock interface{ Now() time.Time }

// SystemClock é o relógio do sistema.
type SystemClock struct{}

// Now devolve a hora atual.
func (SystemClock) Now() time.Time { return time.Now() }
