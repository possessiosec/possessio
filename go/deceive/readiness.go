// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"errors"
	"fmt"
	"math"
	"sort"
)

// MinWindowDays é a menor janela de monitor configurável (BK-V16).
const MinWindowDays = 7

// Criteria é o critério de prontidão para Enforce automático (BK-V16).
type Criteria struct {
	WindowDays       int
	EndpointCoverage float64
	FieldCoverage    float64
	MaxKSDistance    float64
	MinEvents        int
}

// NewCriteria valida os limites.
func NewCriteria(windowDays int, endpoint, field, ks float64, minEvents int) (Criteria, error) {
	switch {
	case windowDays < MinWindowDays:
		return Criteria{}, fmt.Errorf("windowDays must be at least %d", MinWindowDays)
	case !(endpoint > 0 && endpoint <= 1):
		return Criteria{}, errors.New("endpointCoverage must be in (0, 1]")
	case !(field > 0 && field <= 1):
		return Criteria{}, errors.New("fieldCoverage must be in (0, 1]")
	case !(ks >= 0 && ks < 1):
		return Criteria{}, errors.New("maxKsDistance must be in [0, 1)")
	case minEvents < 1:
		return Criteria{}, errors.New("minEvents must be positive")
	}
	return Criteria{windowDays, endpoint, field, ks, minEvents}, nil
}

// DefaultCriteria — 14 dias, 90 % e 95 %, KS ≤ 0,1, 50 eventos.
func DefaultCriteria() Criteria { return Criteria{14, 0.90, 0.95, 0.1, 50} }

// Evidence é o que foi medido na última janela de monitor de uma rota.
type Evidence struct {
	WindowDays                          int
	EndpointsObserved, EndpointsLearned int
	FieldsObserved, FieldsLearned       int
	ValidatorsPass                      bool
	RealLatencyMs, FakeLatencyMs        []float64
	RealSizeBytes, FakeSizeBytes        []float64
	FalsePositives, WouldDivert         int
}

// Report diz se está pronto e cada critério que falhou ("<critério>: <detalhe>").
type Report struct {
	Ready    bool
	Failures []string
}

// Evaluate avalia o BK-V16. Falta de dado conta como falha.
func Evaluate(c Criteria, e Evidence) Report {
	var f []string
	if e.WindowDays < c.WindowDays {
		f = append(f, fmt.Sprintf("window: %d days of monitor, need %d", e.WindowDays, c.WindowDays))
	}
	if !atLeast(e.EndpointsLearned, e.EndpointsObserved, c.EndpointCoverage) {
		f = append(f, fmt.Sprintf("endpoint coverage: %d/%d below %v", e.EndpointsLearned, e.EndpointsObserved, c.EndpointCoverage))
	}
	if !atLeast(e.FieldsLearned, e.FieldsObserved, c.FieldCoverage) {
		f = append(f, fmt.Sprintf("field coverage: %d/%d below %v", e.FieldsLearned, e.FieldsObserved, c.FieldCoverage))
	}
	if !e.ValidatorsPass {
		f = append(f, "validators: fake responses fail the real validators")
	}
	f = distance("latency", e.RealLatencyMs, e.FakeLatencyMs, c.MaxKSDistance, f)
	f = distance("size", e.RealSizeBytes, e.FakeSizeBytes, c.MaxKSDistance, f)
	if e.FalsePositives != 0 {
		f = append(f, fmt.Sprintf("false positives: %d in the window, need zero", e.FalsePositives))
	}
	if e.WouldDivert < c.MinEvents {
		f = append(f, fmt.Sprintf("events: %d would-divert events, need %d", e.WouldDivert, c.MinEvents))
	}
	return Report{Ready: len(f) == 0, Failures: f}
}

func atLeast(learned, observed int, fraction float64) bool {
	if observed <= 0 || learned < 0 || learned > observed {
		return false
	}
	return float64(learned) >= math.Ceil(fraction*float64(observed)-1e-9)
}

func distance(name string, real, fake []float64, max float64, f []string) []string {
	if len(real) == 0 || len(fake) == 0 {
		return append(f, name+": no samples")
	}
	if d := KS(real, fake); d > max {
		f = append(f, fmt.Sprintf("%s: KS distance %v above %v", name, d, max))
	}
	return f
}

// KS é a estatística de Kolmogorov-Smirnov de duas amostras. Amostra vazia dá 1 (máxima distância).
func KS(a, b []float64) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 1
	}
	x := append([]float64(nil), a...)
	y := append([]float64(nil), b...)
	sort.Float64s(x)
	sort.Float64s(y)
	i, j, d := 0, 0, 0.0
	for i < len(x) && j < len(y) {
		v := math.Min(x[i], y[j])
		for i < len(x) && x[i] <= v {
			i++
		}
		for j < len(y) && y[j] <= v {
			j++
		}
		d = math.Max(d, math.Abs(float64(i)/float64(len(x))-float64(j)/float64(len(y))))
	}
	return d
}
