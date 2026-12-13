// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// O estudo mede a latência que cada braço acrescenta a um pedido, em laço aberto: os pedidos saem numa taxa fixa,
// na hora marcada, e a latência conta desde a hora marcada. Um braço lento não atrasa os pedidos seguintes nem
// esconde a própria fila, como acontece no laço fechado de "run". Os braços rodam em ordem sorteada a cada rodada,
// e o resultado é a mediana das rodadas com intervalo de 95% por reamostragem.
//
//	possessio-bench study -dir D -rounds 20 -rate 200 -n 2000 -seed 1 > resultado.json
//
// Roda no namespace de rede do Envoy de deploy/lab/bench, como "run".

// studyTarget devolve o endereço de um braço. Os endereços são os de deploy/lab/bench/envoy-bench.yaml.
func studyTarget(arm string) string {
	switch arm {
	case "no-auth":
		return "http://127.0.0.1:8082/v1/accounts/1" // Envoy sem autorização nenhuma
	case "envoy-jwt":
		return "http://127.0.0.1:8087/v1/accounts/1" // Envoy com o filtro jwt_authn dele: só a assinatura e as claims do token
	case "null-authz":
		return "http://127.0.0.1:8086/v1/accounts/1" // Envoy com ext_authz para um serviço que permite tudo: só o salto gRPC
	default:
		return "http://127.0.0.1:8080/v1/accounts/1" // Envoy com o gate: token, prova, aparelho, replay, afirmação assinada
	}
}

// Cada braço: nome, cenário dos pedidos e status esperado.
var studyArms = []struct {
	name, scenario string
	want           int
}{
	{"no-auth", "valid", 200},
	{"envoy-jwt", "valid", 200},
	{"null-authz", "valid", 200},
	{"gate-allow", "valid", 200},
	{"gate-refuse", "refuse", 401},
}

// splitmix é o gerador do sorteio da ordem e da reamostragem: determinístico pela semente, para a execução poder
// ser repetida. Não protege nada.
type splitmix struct{ s uint64 }

func (g *splitmix) next() uint64 {
	g.s += 0x9e3779b97f4a7c15
	z := g.s
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// below devolve um índice em [0, n). Índices ficam em uint64 de ponta a ponta, sem conversão de inteiro.
func (g *splitmix) below(n uint64) uint64 { return g.next() % n }

// count é len(v) em uint64.
func count(v []float64) uint64 {
	var n uint64
	for range v {
		n++
	}
	return n
}

type roundResult struct {
	Round       int     `json:"round"`
	Position    int     `json:"position"` // lugar do braço na ordem sorteada da rodada
	P50         float64 `json:"p50_ms"`
	P90         float64 `json:"p90_ms"`
	P99         float64 `json:"p99_ms"`
	Mean        float64 `json:"mean_ms"`
	Wrong       int     `json:"wrong"`         // respostas com status diferente do esperado
	MaxInFlight int64   `json:"max_in_flight"` // pedidos simultâneos no pior momento
	// status das respostas erradas e quantas de cada (-1: sem resposta do Envoy)
	WrongStatus map[string]int `json:"wrong_status,omitempty"`
	// de onde veio cada resposta errada (retry-after e começo do corpo) e a posição dela na sequência do braço
	WrongDetail map[string]int `json:"wrong_detail,omitempty"`
	WrongIndex  []int          `json:"wrong_index,omitempty"`
	StartedAt   string         `json:"started_at"`
	EndedAt     string         `json:"ended_at"`
	MaxLateMs   float64        `json:"max_send_late_ms"` // maior atraso entre a hora marcada e a saída de fato
}

type interval struct {
	Median float64 `json:"median"`
	Low    float64 `json:"ci95_low"`
	High   float64 `json:"ci95_high"`
}

type armResult struct {
	Arm    string        `json:"arm"`
	P50    interval      `json:"p50_ms"`
	P99    interval      `json:"p99_ms"`
	Rounds []roundResult `json:"rounds"`
}

type studyReport struct {
	At          string              `json:"at"`
	Method      string              `json:"method"`
	Rounds      int                 `json:"rounds"`
	Rate        int                 `json:"rate_per_second"`
	N           int                 `json:"requests_per_arm_per_round"`
	Warmup      int                 `json:"warmup_requests"`
	Seed        uint64              `json:"seed"`
	Environment map[string]any      `json:"environment"`
	Arms        []armResult         `json:"arms"`
	Overhead    map[string]interval `json:"overhead_p50_ms"` // diferença pareada por rodada entre dois braços
	OverheadP99 map[string]interval `json:"overhead_p99_ms"`
	Orders      [][]string          `json:"orders"`
}

// openLoop manda rs na taxa pedida. A latência de cada pedido conta desde a hora marcada para ele sair.
func openLoop(c caller, rs []req, rate int) ([]time.Duration, []int, int64, []string, time.Duration) {
	lat := make([]time.Duration, len(rs))
	status := make([]int, len(rs))
	details := make([]string, len(rs))
	late := make([]time.Duration, len(rs))
	dc, _ := c.(interface {
		detail(req) (int, string, error)
	})
	var wg sync.WaitGroup
	var inFlight, maxInFlight atomic.Int64
	step := time.Second / time.Duration(rate)
	start := time.Now().Add(20 * time.Millisecond)
	for i := range rs {
		due := start.Add(time.Duration(i) * step)
		time.Sleep(time.Until(due))
		wg.Add(1)
		go func(i int, due time.Time) {
			defer wg.Done()
			n := inFlight.Add(1)
			for {
				m := maxInFlight.Load()
				if n <= m || maxInFlight.CompareAndSwap(m, n) {
					break
				}
			}
			late[i] = time.Since(due)
			var s int
			var err error
			if dc != nil {
				s, details[i], err = dc.detail(rs[i])
			} else {
				s, err = c.call(rs[i])
			}
			lat[i] = time.Since(due)
			inFlight.Add(-1)
			if err != nil {
				s = -1
			}
			status[i] = s
		}(i, due)
	}
	wg.Wait()
	var maxLate time.Duration
	for _, d := range late {
		if d > maxLate {
			maxLate = d
		}
	}
	return lat, status, maxInFlight.Load(), details, maxLate
}

func msf(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// bootstrap devolve a mediana de v e o intervalo de 95% da mediana por reamostragem com reposição (percentis 2,5 e
// 97,5 de 10 000 reamostras).
func bootstrap(v []float64, g *splitmix) interval {
	const resamples = 10000
	meds := make([]float64, resamples)
	sample := make([]float64, len(v))
	for i := range meds {
		for j := range sample {
			sample[j] = v[g.below(count(v))]
		}
		meds[i] = median(sample)
	}
	sort.Float64s(meds)
	r := func(x float64) float64 { return math.Round(x*1000) / 1000 }
	return interval{r(median(v)), r(meds[resamples*25/1000]), r(meds[resamples*975/1000-1])}
}

func study(dir string, rounds, rate, n, warmup int, seed uint64) {
	order := &splitmix{seed}
	callers := map[string]caller{}
	for _, a := range studyArms {
		callers[a.name] = newCaller(studyTarget(a.name), 256)
	}
	per := map[string][]roundResult{}
	var orders [][]string
	for round := 1; round <= rounds; round++ {
		idx := make([]int, len(studyArms))
		for i := range idx {
			idx[i] = i
		}
		for i := uint64(len(idx)) - 1; i > 0; i-- { // Fisher-Yates sobre os braços
			j := order.below(i + 1)
			idx[i], idx[j] = idx[j], idx[i]
		}
		var names []string
		for pos, k := range idx {
			a := studyArms[k]
			names = append(names, a.name)
			if warmup > 0 {
				measure(callers[a.name], makeRequests(dir, a.scenario, warmup), 8)
			}
			began := time.Now().UTC()
			lat, status, peak, details, maxLate := openLoop(callers[a.name], makeRequests(dir, a.scenario, n), rate)
			ended := time.Now().UTC()
			wrong := 0
			var wrongStatus, wrongDetail map[string]int
			var wrongIndex []int
			var sum time.Duration
			for i, s := range status {
				if s != a.want {
					wrong++
					if wrongStatus == nil {
						wrongStatus = map[string]int{}
					}
					wrongStatus[fmt.Sprint(s)]++
					if wrongDetail == nil {
						wrongDetail = map[string]int{}
					}
					wrongDetail[details[i]]++
					if len(wrongIndex) < 200 {
						wrongIndex = append(wrongIndex, i)
					}
				}
				sum += lat[i]
			}
			sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
			per[a.name] = append(per[a.name], roundResult{round, pos + 1, msf(pct(lat, .5)), msf(pct(lat, .9)), msf(pct(lat, .99)),
				math.Round(msf(sum)/float64(len(lat))*1000) / 1000, wrong, peak, wrongStatus,
				wrongDetail, wrongIndex, began.Format(time.RFC3339Nano), ended.Format(time.RFC3339Nano), msf(maxLate)})
			fmt.Fprintf(os.Stderr, "rodada %d/%d %-12s p50=%.3f p99=%.3f errados=%d\n", round, rounds, a.name,
				msf(pct(lat, .5)), msf(pct(lat, .99)), wrong)
		}
		orders = append(orders, names)
	}
	boot := &splitmix{seed ^ 0xa5a5a5a5a5a5a5a5}
	col := func(arm string, f func(roundResult) float64) []float64 {
		out := make([]float64, len(per[arm]))
		for i, r := range per[arm] {
			out[i] = f(r)
		}
		return out
	}
	p50 := func(r roundResult) float64 { return r.P50 }
	p99 := func(r roundResult) float64 { return r.P99 }
	diff := func(a, b []float64) []float64 {
		out := make([]float64, len(a))
		for i := range a {
			out[i] = a[i] - b[i]
		}
		return out
	}
	rep := studyReport{At: time.Now().UTC().Format(time.RFC3339),
		Method: "open loop at a fixed rate; latency counted from the scheduled send time; arms in a random order each round; " +
			"median over rounds with a 95% bootstrap interval of the median (10,000 resamples); overhead is the per-round paired difference",
		Rounds: rounds, Rate: rate, N: n, Warmup: warmup, Seed: seed,
		Environment: map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()},
		Overhead:    map[string]interval{}, OverheadP99: map[string]interval{}, Orders: orders}
	for _, a := range studyArms {
		rep.Arms = append(rep.Arms, armResult{a.name, bootstrap(col(a.name, p50), boot), bootstrap(col(a.name, p99), boot), per[a.name]})
	}
	for _, pair := range [][2]string{{"gate-allow", "no-auth"}, {"gate-allow", "envoy-jwt"}, {"envoy-jwt", "no-auth"},
		{"null-authz", "no-auth"}, {"gate-allow", "null-authz"}} {
		key := pair[0] + " minus " + pair[1]
		rep.Overhead[key] = bootstrap(diff(col(pair[0], p50), col(pair[1], p50)), boot)
		rep.OverheadP99[key] = bootstrap(diff(col(pair[0], p99), col(pair[1], p99)), boot)
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	must(err)
	fmt.Println(string(raw))
}
