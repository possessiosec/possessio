// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"
	"time"
)

type slowCaller struct{ d time.Duration }

func (s slowCaller) call(req) (int, error) { time.Sleep(s.d); return 200, nil }

// O laço aberto conta a latência desde a hora marcada: um destino que leva mais que o intervalo entre pedidos não
// atrasa os envios seguintes, e os pedidos se acumulam em voo.
func TestOpenLoopDoesNotWaitForSlowTarget(t *testing.T) {
	rs := make([]req, 40)
	start := time.Now()
	lat, status, peak, _, _ := openLoop(slowCaller{50 * time.Millisecond}, rs, 200) // um pedido a cada 5 ms
	if el := time.Since(start); el > 600*time.Millisecond {
		t.Fatalf("40 pedidos a 200/s levaram %v: o envio esperou o destino", el)
	}
	if peak < 5 {
		t.Fatalf("pico de %d pedidos em voo; com 50 ms de serviço e 5 ms de intervalo deviam ser perto de 10", peak)
	}
	for i := range lat {
		if status[i] != 200 || lat[i] < 50*time.Millisecond {
			t.Fatalf("pedido %d: status %d, latência %v", i, status[i], lat[i])
		}
	}
}

// A reamostragem é determinística pela semente e o intervalo contém a mediana.
func TestBootstrapIsSeededAndBracketsTheMedian(t *testing.T) {
	v := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 100}
	a, b := bootstrap(v, &splitmix{7}), bootstrap(v, &splitmix{7})
	if a != b {
		t.Fatalf("mesma semente, resultados diferentes: %v %v", a, b)
	}
	if a.Median != 5.5 || a.Low > a.Median || a.High < a.Median || a.High > 9 {
		t.Fatalf("intervalo %v para mediana 5,5 (o valor 100 não deve puxar a mediana)", a)
	}
}
