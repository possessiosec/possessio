// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

// Reason é o motivo de uma recusa.
type Reason int

const (
	// NotBound: o pedido de autorização não trouxe dpop_jkt válido (BK-W1).
	NotBound Reason = iota + 1
	// ProofRequired: o resgate do código chegou sem proof DPoP (BK-W2).
	ProofRequired
	// KeyMismatch: o proof do resgate é de outra chave (BK-W2).
	KeyMismatch
	// DeviceNotRegistered: cadastro de passkey numa sessão sem aparelho cadastrado (BK-W5).
	DeviceNotRegistered
	// StepUpRequired: cadastro de passkey sem step-up aceito (BK-W5).
	StepUpRequired
)

func (r Reason) String() string {
	switch r {
	case NotBound:
		return "NOT_BOUND"
	case ProofRequired:
		return "PROOF_REQUIRED"
	case KeyMismatch:
		return "KEY_MISMATCH"
	case DeviceNotRegistered:
		return "DEVICE_NOT_REGISTERED"
	case StepUpRequired:
		return "STEP_UP_REQUIRED"
	}
	return "UNKNOWN"
}

// Error é uma recusa. A mensagem é só o código do motivo: nunca leva asserção, desafio,
// código de autorização nem thumbprint (BK-W8).
type Error struct{ Reason Reason }

func (e *Error) Error() string { return "passkey: " + e.Reason.String() }

func refuse(r Reason) error { return &Error{Reason: r} }
