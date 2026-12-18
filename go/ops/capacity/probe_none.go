// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package capacity

import "errors"

// Sondas de sistema sem suporte (fora de linux e darwin). Ficam fora da build tag para o teste rodar em todo
// sistema, também onde a sonda de verdade existe.
var errNoProbe = errors.New("capacity: sistema sem sonda")

func noDiskProbe(string) (int64, int64, int64, int64, error) { return 0, 0, 0, 0, errNoProbe }

func noMemoryProbe() (int64, int64, error) { return 0, 0, errNoProbe }
