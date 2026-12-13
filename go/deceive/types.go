// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"errors"
	"strings"
	"time"
)

// Mode é o modo de deception de uma rota (BK-V11). O valor zero é Off, o padrão.
type Mode int

const (
	// Off: o gate se comporta exatamente como sem o módulo.
	Off Mode = iota
	// Monitor: registra o que seria desviado; não desvia nada.
	Monitor
	// Enforce: desvia sinais de alta confiança.
	Enforce
)

func (m Mode) String() string {
	switch m {
	case Off:
		return "OFF"
	case Monitor:
		return "MONITOR"
	case Enforce:
		return "ENFORCE"
	}
	return "UNKNOWN"
}

// Outcome é o que o gate concluiu da requisição, antes de qualquer deception.
type Outcome int

const (
	Valid Outcome = iota
	ExpiredToken
	ClockSkew
	InvalidSignature
	JTIReplay
	CertRevokedWithToken
	CertUnknownWithToken
	TokenBoundToOtherDevice
	CanaryUsed
	UnknownRoute
	OtherRefusal
)

var outcomeNames = [...]string{"VALID", "EXPIRED_TOKEN", "CLOCK_SKEW", "INVALID_SIGNATURE", "JTI_REPLAY", "CERT_REVOKED_WITH_TOKEN",
	"CERT_UNKNOWN_WITH_TOKEN", "TOKEN_BOUND_TO_OTHER_DEVICE", "CANARY_USED", "UNKNOWN_ROUTE", "OTHER_REFUSAL"}

func (o Outcome) String() string {
	if o >= 0 && int(o) < len(outcomeNames) {
		return outcomeNames[o]
	}
	return "OTHER_REFUSAL"
}

// ParseOutcome lê o nome do caso; nome desconhecido devolve false.
func ParseOutcome(s string) (Outcome, bool) {
	for i, n := range outcomeNames {
		if n == s {
			return Outcome(i), true
		}
	}
	return OtherRefusal, false
}

// GateEvent é uma requisição vista pelo gate. Source e Session ficam no gate; nunca chegam à zona nem às métricas.
type GateEvent struct {
	Route, Source, Session, Path string
	Outcome                      Outcome
}

// OutcomeFromGate traduz o motivo tipado do gate (<etapa>.<MOTIVO>, BK-X30) de forma conservadora: só vira
// sinal o que prova ataque. Aparelho revogado e chave não registrada ficam de fora porque acontecem com cliente
// legítimo.
func OutcomeFromGate(forwarded bool, reason *string) Outcome {
	if forwarded {
		return Valid
	}
	if reason == nil {
		return OtherRefusal
	}
	switch *reason {
	case "proof.SIGNATURE":
		return InvalidSignature
	case "proof.JTI":
		return JTIReplay
	case "proof.IAT", "token.NOT_YET_VALID":
		return ClockSkew
	case "token.EXPIRED":
		return ExpiredToken
	case "binding.JKT_MISMATCH", "binding.CERTIFICATE_MISMATCH", "device.USER_MISMATCH":
		return TokenBoundToOtherDevice
	case "device.CERTIFICATE_MISMATCH":
		return CertUnknownWithToken
	}
	return OtherRefusal
}

// Activation registra, uma vez, quem tira a rota de Off: dono e aceites do jurídico e do SOC (BK-V11).
type Activation struct{ Owner, LegalSignOff, SOCSignOff string }

// NewActivation exige os três campos preenchidos.
func NewActivation(owner, legal, soc string) (Activation, error) {
	for name, v := range map[string]string{"owner": owner, "legalSignOff": legal, "socSignOff": soc} {
		if strings.TrimSpace(v) == "" {
			return Activation{}, errors.New(name + " is required to leave off")
		}
	}
	return Activation{owner, legal, soc}, nil
}

// AuditEvent é uma promoção, rebaixamento ou mudança manual (BK-V17).
type AuditEvent struct {
	At            time.Time
	Route         string
	From, To      Mode
	Reason, Actor string
	Alarm         bool
}

// AuditSink recebe a trilha de auditoria e os alarmes; em produção, durável e só de acréscimo.
type AuditSink interface{ Record(AuditEvent) }

// AuditFunc adapta uma função.
type AuditFunc func(AuditEvent)

// Record chama a função.
func (f AuditFunc) Record(e AuditEvent) { f(e) }
