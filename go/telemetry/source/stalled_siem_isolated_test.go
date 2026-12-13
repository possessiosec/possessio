// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build isolated

// Teste de tempo de parede (TT-06): roda fora da rodada paralela, sozinho, no passo isolated da lane go
// (go test -tags isolated -p 1). O teto é o mesmo; só não disputa CPU com o resto da suíte.

package source

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/telemetry"
)

// TT-06: com o SIEM travado, o gate decide no mesmo tempo; o log encadeado e o barramento recebem juntos (Tee).
func TestGateDecidesWithStalledSIEM(t *testing.T) {
	san, _ := telemetry.NewSanitizer("tenant-a", bytes.Repeat([]byte{7}, 32), "h", &telemetry.Drops{})
	bus := telemetry.NewBus(telemetry.BusOptions{Queue: 4, Sanitizer: san})
	stuck := make(chan struct{})
	bus.SetSinks([]telemetry.Sink{blocking{stuck}})
	bus.Start()
	defer func() { close(stuck); bus.Close() }()
	var buf bytes.Buffer
	chained := gate.NewJSONDecisionLog(&buf, 1<<16, "genesis")
	g := testGate(t, Tee(chained, Gate{Emit: bus.Emit}))
	t0 := time.Now()
	for i := 0; i < 5000; i++ {
		if d := g.Check(request()); d.Status != 401 {
			t.Fatalf("decisão mudou: %+v", d)
		}
	}
	if el := time.Since(t0); el > 3*time.Second {
		t.Fatalf("5000 decisões levaram %v com o SIEM travado", el)
	}
	chained.Close()
	if n := strings.Count(buf.String(), "\n"); n != 5000 {
		t.Fatalf("log encadeado com %d linhas", n)
	}
	if bus.Drops().Snapshot()["gate/bus_full"] == 0 {
		t.Fatal("descarte não contado")
	}
}
