// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package zone é a zona de deception do possessio-deceive (S-0013, BK-V12..V42): sessões efêmeras, política de
// fases, respostas falsas a partir do esquema, canaries, métricas e indicadores. Só escuta: nenhum código daqui
// abre conexão de saída ou processo (TestIsolation). Só biblioteca padrão.
package zone

import "possessiosec.com/possessio/go/deceive"

// Clock dá a hora; trocável nos testes.
type Clock = deceive.Clock

// SystemClock é o relógio do sistema.
type SystemClock = deceive.SystemClock
