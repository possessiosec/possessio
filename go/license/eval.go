// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"fmt"
	"time"
)

// Estados da licença (BK-LC10). Nenhum deles muda uma decisão do gate.
const (
	StatusUnregistered = "unregistered" // sem token: protege igual, sem serviço pago
	StatusInvalid      = "invalid"      // token recusado por Verify
	StatusNotYetValid  = "not_yet_valid"
	StatusValid        = "valid"
	StatusExpired      = "expired"
	StatusOverLimit    = "over_limit"
)

// ExpiryWarning é a antecedência do aviso de vencimento (BK-LC11).
const ExpiryWarning = 14 * 24 * time.Hour

// Tolerance é a folga sobre o limite de aparelhos, maior que o erro padrão da estimativa (BK-LC23): só passa do
// limite quem passa de limite × (1 + Tolerance).
const Tolerance = 0.02

// Usage é o uso do mês corrente.
type Usage struct {
	Month   string // AAAA-MM, UTC
	Devices int64  // estimativa de aparelhos ativos
	Apps    int64  // aplicações protegidas com uso
}

// Evaluation é o estado da licença num instante.
type Evaluation struct {
	Status   string
	Reason   string // motivo da recusa do token, em invalid
	Entitled bool   // direito ao serviço pago (feed, atualizações, console gerenciada, SLA)
	Warnings []string
	License  *License
}

// Evaluate junta token, recusa e uso. A proteção nunca entra aqui: o resultado só serve para avisar, para o relatório
// e para pedir (ou não) o serviço pago.
func Evaluate(l *License, refusal string, u Usage, now time.Time) Evaluation {
	switch {
	case l == nil && refusal == "":
		return Evaluation{Status: StatusUnregistered, Warnings: []string{"license.unregistered"}}
	case l == nil:
		return Evaluation{Status: StatusInvalid, Reason: refusal, Warnings: []string{"license.invalid"}}
	case now.Before(l.NotBefore):
		return Evaluation{Status: StatusNotYetValid, License: l, Warnings: []string{"license.not_yet_valid"}}
	case !now.Before(l.Expires):
		return Evaluation{Status: StatusExpired, License: l, Warnings: []string{"license.expired"}}
	}
	e := Evaluation{Status: StatusValid, License: l}
	if OverDevices(u.Devices, l.MaxDevices) || u.Apps > l.MaxApps {
		e.Status = StatusOverLimit
		e.Warnings = append(e.Warnings, "license.over_limit")
	}
	if l.Expires.Sub(now) <= ExpiryWarning {
		e.Warnings = append(e.Warnings, "license.expiring")
	}
	e.Entitled = e.Status == StatusValid && l.Tier == TierPaid
	return e
}

// OverDevices aplica a folga da estimativa ao limite de aparelhos.
func OverDevices(devices, limit int64) bool {
	return float64(devices) > float64(limit)*(1+Tolerance)
}

// MonthOf é o mês UTC de t.
func MonthOf(t time.Time) string {
	u := t.UTC()
	return fmt.Sprintf("%04d-%02d", u.Year(), int(u.Month()))
}
