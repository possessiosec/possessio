// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Events é o arquivo de eventos que o possessio-telemetry segue (inputs.history, BK-DH18): uma linha JSON por
// evento, só de acréscimo, 0600. Um Events nil não emite nada. Erro de escrita conta em Dropped; nunca bloqueia a
// história.
type Events struct {
	mu      sync.Mutex
	f       *os.File
	clock   func() time.Time
	Dropped int
}

// OpenEvents abre o arquivo para acréscimo.
func OpenEvents(path string, clock func() time.Time) (*Events, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) // events, da configuração do operador
	if err != nil {
		return nil, err
	}
	if clock == nil {
		clock = time.Now
	}
	return &Events{f: f, clock: clock}, nil
}

// Emit grava um evento. Os atributos são só os declarados pelo chamador; nunca valor cru.
func (e *Events) Emit(kind string, attrs map[string]any) {
	if e == nil {
		return
	}
	m := map[string]any{"v": 1, "ts": e.clock().UTC().Format(TimeLayout), "event": kind}
	for k, v := range attrs {
		if _, taken := m[k]; !taken {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.Dropped++
		return
	}
	if _, err := e.f.Write(append(b, '\n')); err != nil {
		e.Dropped++
	}
}

// Close fecha o arquivo.
func (e *Events) Close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.f.Close()
}
