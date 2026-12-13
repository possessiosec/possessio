// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"crypto/ed25519"
	"errors"

	"possessio/sensor/internal/signed"
	"possessio/sensor/internal/strictjson"
)

// Actions (BK-N112).
const (
	ActionSimulate = "simulate"
	ActionApply    = "apply"
	ActionConfirm  = "confirm"
	ActionRemove   = "remove"
)

// Rule is what an operator asks for: TCP on one application port, only the
// listed sources (plus loopback) may reach it (BK-N114).
type Rule struct {
	Port  uint16   `json:"port"`
	Proto string   `json:"proto"`
	Allow []string `json:"allow"`
}

// Command is the signed body of an order (BK-N112). A command carries either
// an inbound Rule or, for the separately enabled egress capability
// (host-containment.md §4), an Egress policy; never both.
type Command struct {
	V                int         `json:"v"`
	ID               string      `json:"id"`
	Host             string      `json:"host"`
	Seq              uint64      `json:"seq"`
	IssuedAt         string      `json:"issued_at"`
	ExpiresAt        string      `json:"expires_at"`
	Action           string      `json:"action"`
	Rule             Rule        `json:"rule"`
	Egress           *EgressRule `json:"egress,omitempty"`
	PlanHash         string      `json:"plan_hash,omitempty"`
	AcceptUnseenGate bool        `json:"accept_unseen_gate,omitempty"`
}

// Signature is one operator's Ed25519 signature over the exact body bytes.
type Signature = signed.Signature

// Wire is a command as it travels: body bytes and signatures.
type Wire = signed.Wire

// Sign encodes c (or uses body as is when not nil) and signs it.
func Sign(c Command, body []byte, keyID string, priv ed25519.PrivateKey) ([]byte, error) {
	if body == nil {
		var err error
		if body, err = strictjson.Marshal(c); err != nil {
			return nil, err
		}
	}
	return signed.Sign(body, keyID, priv)
}

// AddSignature adds one more operator's signature to a signed command.
func AddSignature(wire []byte, keyID string, priv ed25519.PrivateKey) ([]byte, error) {
	b, err := signed.AddSignature(wire, keyID, priv)
	if err != nil {
		return nil, errors.New(ReasonMalformed)
	}
	return b, nil
}

// verify checks every signature against the local operator keys and
// returns the distinct operators that signed. Any unknown key or bad
// signature refuses the command.
func verify(wire []byte, ops map[string]ed25519.PublicKey) (Command, []string, string) {
	body, signers, err := signed.Verify(wire, ops)
	switch {
	case errors.Is(err, signed.ErrBadSignature):
		return Command{}, nil, ReasonBadSignature
	case err != nil:
		return Command{}, nil, ReasonMalformed
	}
	var c Command
	if err := strictjson.Decode(body, &c); err != nil {
		return Command{}, nil, ReasonMalformed
	}
	return c, signers, ""
}
