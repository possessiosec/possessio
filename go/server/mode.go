// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

// Verdict é o resultado da regra do modo.
type Verdict int

const (
	Allow Verdict = iota
	Deny
	Unavailable
)

// DecideMode é a regra do modo (formal/PossessioFormal/Suite/Gate.lean): vinculado sem prova recusa em
// qualquer modo; enforce: dependência fora, indisponível; prova ok, passa; senão recusa; monitor: dependência
// fora com vínculo, indisponível; senão passa; off: passa.
func DecideMode(mode string, bound, proofOK, depsUp bool) Verdict {
	if bound && !proofOK {
		return Deny
	}
	switch mode {
	case "monitor":
		if !depsUp && bound {
			return Unavailable
		}
		return Allow
	case "off":
		return Allow
	default: // enforce
		if !depsUp {
			return Unavailable
		}
		if proofOK {
			return Allow
		}
		return Deny
	}
}
