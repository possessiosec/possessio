// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// ledger é o estado do orçamento (BK-LLM36): tokens do dia e valor do mês por funcionalidade. Reservado antes de
// sair (estimativa) e acertado com o uso que o provedor informa.
type ledger struct {
	Day, Week, Month string
	Tokens           map[string]int64
	Money            map[string]float64
	// Total é o gasto somado de todas as funcionalidades no dia, na semana ISO e no mês (teto geral, BK-LLM43).
	TotalDay, TotalWeek, TotalMonth float64
}

// errServerCeiling é o teto geral do servidor (dia, semana ou mês) atingido; é um ErrBudget.
var errServerCeiling = fmt.Errorf("%w: teto geral do servidor", ErrBudget)

func isoWeek(t time.Time) string {
	y, w := t.ISOWeek()
	return fmt.Sprintf("%04d-W%02d", y, w)
}

func (a *Advisor) ledgerPath() string { return filepath.Join(a.Cfg.StateDir, "budget.json") }

func (a *Advisor) loadLedger() ledger {
	now := a.Now().UTC()
	l := ledger{Day: now.Format("2006-01-02"), Week: isoWeek(now), Month: now.Format("2006-01"), Tokens: map[string]int64{}, Money: map[string]float64{}}
	b, err := os.ReadFile(a.ledgerPath())
	if err != nil || len(b) > 1<<20 {
		return l
	}
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return l
	}
	day, _ := m["day"].(string)
	week, _ := m["week"].(string)
	month, _ := m["month"].(string)
	if t, ok := m["total"].(map[string]any); ok {
		if v, ok := num(t["day"]); ok && v >= 0 && day == l.Day {
			l.TotalDay = v
		}
		if v, ok := num(t["week"]); ok && v >= 0 && week == l.Week {
			l.TotalWeek = v
		}
		if v, ok := num(t["month"]); ok && v >= 0 && month == l.Month {
			l.TotalMonth = v
		}
	}
	if day == l.Day {
		if t, ok := m["tokens"].(map[string]any); ok {
			for k, v := range t {
				if n, ok := v.(int64); ok && n >= 0 {
					l.Tokens[k] = n
				}
			}
		}
	}
	if month == l.Month {
		if t, ok := m["money"].(map[string]any); ok {
			for k, v := range t {
				if f, ok := num(v); ok && f >= 0 {
					l.Money[k] = f
				}
			}
		}
	}
	return l
}

func (a *Advisor) saveLedger(l ledger) {
	b, err := marshal(map[string]any{"day": l.Day, "week": l.Week, "month": l.Month, "tokens": l.Tokens, "money": l.Money,
		"total": map[string]any{"day": l.TotalDay, "week": l.TotalWeek, "month": l.TotalMonth}})
	if err != nil {
		return
	}
	_ = writeAtomic(a.ledgerPath(), b)
}

func (a *Advisor) cost(in, out int64) float64 {
	return float64(in)/1e6*a.Cfg.Price.InputPerMTok + float64(out)/1e6*a.Cfg.Price.OutputPerMTok
}

// reserve recusa antes de sair quando a estimativa passaria do teto do dia ou do mês.
func (a *Advisor) reserve(feature string, fc FeatureConfig, in, out int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.loadLedger()
	if l.Tokens[feature]+in+out > fc.TokensPerDay {
		return ErrBudget
	}
	c := a.cost(in, out)
	if fc.MoneyPerMonth > 0 && l.Money[feature]+c > fc.MoneyPerMonth {
		return ErrBudget
	}
	if b := a.Cfg.Budget; (b.MoneyPerDay > 0 && l.TotalDay+c > b.MoneyPerDay) ||
		(b.MoneyPerWeek > 0 && l.TotalWeek+c > b.MoneyPerWeek) || (b.MoneyPerMonth > 0 && l.TotalMonth+c > b.MoneyPerMonth) {
		return errServerCeiling
	}
	l.Tokens[feature] += in + out
	l.Money[feature] += c
	l.TotalDay += c
	l.TotalWeek += c
	l.TotalMonth += c
	if fc.TokensPerDay > 0 && float64(l.Tokens[feature]) >= 0.8*float64(fc.TokensPerDay) {
		defer a.event("advisor.budget", feature, map[string]any{"reason": "eighty_percent"})
	}
	a.saveLedger(l)
	return nil
}

// settle troca a reserva pelo uso real.
func (a *Advisor) settle(feature string, estIn, estOut, in, out int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.loadLedger()
	l.Tokens[feature] += in + out - estIn - estOut
	if l.Tokens[feature] < 0 {
		l.Tokens[feature] = 0
	}
	d := a.cost(in, out) - a.cost(estIn, estOut)
	l.Money[feature] = max(0, l.Money[feature]+d)
	l.TotalDay = max(0, l.TotalDay+d)
	l.TotalWeek = max(0, l.TotalWeek+d)
	l.TotalMonth = max(0, l.TotalMonth+d)
	a.saveLedger(l)
}

// Usage devolve tokens do dia e valor do mês por funcionalidade (para a console e o comando status).
func (a *Advisor) Usage() (map[string]int64, map[string]float64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.loadLedger()
	return l.Tokens, l.Money
}

// Totals devolve o gasto somado do dia, da semana ISO e do mês, para o comando status e a console.
func (a *Advisor) Totals() (day, week, month float64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.loadLedger()
	return l.TotalDay, l.TotalWeek, l.TotalMonth
}
