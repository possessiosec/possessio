// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import (
	"errors"
	"time"
)

// CheckCodeRedemption (BK-W1, BK-W2): o código emitido depois do login com passkey só é resgatado
// com proof DPoP da chave cujo thumbprint veio no dpop_jkt do pedido de autorização. proofJKT é o
// jkt do proof já validado no resgate, ou "" sem proof.
func CheckCodeRedemption(requestedDpopJKT, proofJKT string) error {
	if !isThumbprint(requestedDpopJKT) {
		return refuse(NotBound)
	}
	if proofJKT == "" {
		return refuse(ProofRequired)
	}
	if !constantTimeEqual(requestedDpopJKT, proofJKT) {
		return refuse(KeyMismatch)
	}
	return nil
}

// ScopeAfterPasskeyLogin (BK-W3): passkey prova o usuário, nunca o aparelho. Em aparelho que não
// é do usuário (ou com o cadastro indisponível: passe false), só o escopo de matrícula; senão o
// pedido, sem repetições e sem o escopo de matrícula.
func ScopeAfterPasskeyLogin(deviceRegisteredForUser bool, requested []string, enrollmentScope string) []string {
	if !deviceRegisteredForUser {
		return []string{enrollmentScope}
	}
	seen := map[string]bool{enrollmentScope: true}
	out := make([]string, 0, len(requested))
	for _, s := range requested {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Notice é o aviso que o chamador entrega a todos os outros aparelhos e canais do usuário (BK-W5).
type Notice struct {
	Subject        string
	OriginDeviceID string
}

// RegistrationPath é o caminho canônico da operação de cadastro de passkey no hash do step-up.
const RegistrationPath = "/possessio/passkey/register"

// RegistrationOperationHash é o hash da operação "cadastrar passkey para este usuário a partir deste aparelho".
// O desafio de step-up do cadastro é emitido com ele, e ApproveRegistration só aceita um step-up aprovado para ele.
func RegistrationOperationHash(subject, sessionDeviceID string) (string, error) {
	if subject == "" || sessionDeviceID == "" {
		return "", errOperation
	}
	return OperationHash("POST", RegistrationPath, []Field{{"device", sessionDeviceID}, {"subject", subject}})
}

// ApproveRegistration (BK-W5, BK-W20): cadastrar passkey exige sessão em aparelho cadastrado e step-up aceito
// para a operação de cadastro deste usuário neste aparelho. approvedOp é o hash da operação com que o desafio de
// step-up foi emitido e entregue (Deliver confere que é o mesmo); step-up de outra operação não aprova (ST-14).
func ApproveRegistration(subject, sessionDeviceID string, sessionDeviceRegistered bool, stepUp Outcome, approvedOp string) (Notice, error) {
	if !sessionDeviceRegistered || sessionDeviceID == "" {
		return Notice{}, refuse(DeviceNotRegistered)
	}
	want, err := RegistrationOperationHash(subject, sessionDeviceID)
	if stepUp != OK || err != nil || !constantTimeEqual(approvedOp, want) {
		return Notice{}, refuse(StepUpRequired)
	}
	return Notice{Subject: subject, OriginDeviceID: sessionDeviceID}, nil
}

// AuthenticatorFlags são as flags UP, UV, BE e BS dos dados do autenticador WebAuthn (byte 32).
type AuthenticatorFlags struct {
	UserPresent, UserVerified, BackupEligible, BackupState bool
}

// ParseAuthenticatorFlags lê as flags de authenticatorData (rpIdHash de 32 bytes, flags, contador).
func ParseAuthenticatorFlags(authenticatorData []byte) (AuthenticatorFlags, error) {
	if len(authenticatorData) < 37 {
		return AuthenticatorFlags{}, errors.New("passkey: authenticatorData curto")
	}
	f := authenticatorData[32]
	return AuthenticatorFlags{f&0x01 != 0, f&0x04 != 0, f&0x08 != 0, f&0x10 != 0}, nil
}

// RiskSignals (BK-W6): metadados da passkey para o motor de risco. Não há caminho que transforme
// passkey em prova de aparelho, e falta de atestação não é recusa.
type RiskSignals struct {
	BackupEligible, BackupState bool
	AAGUID                      string
	CredentialAge               time.Duration
	Attested                    bool
}

// NewRiskSignals monta os sinais a partir das flags.
func NewRiskSignals(f AuthenticatorFlags, aaguid string, credentialAge time.Duration, attested bool) RiskSignals {
	return RiskSignals{f.BackupEligible, f.BackupState, aaguid, credentialAge, attested}
}

// FlagsConsistent — WebAuthn L3 exige BE ligado quando BS está ligado. Inconsistência é sinal.
func (r RiskSignals) FlagsConsistent() bool { return r.BackupEligible || !r.BackupState }

// Map devolve os sinais com os nomes do contrato.
func (r RiskSignals) Map() map[string]any {
	m := map[string]any{
		"backup_eligible":  r.BackupEligible,
		"backup_state":     r.BackupState,
		"flags_consistent": r.FlagsConsistent(),
		"credential_age_s": int64(r.CredentialAge / time.Second),
		"attested":         r.Attested,
	}
	if r.AAGUID != "" {
		m["aaguid"] = r.AAGUID
	}
	return m
}

// Event e Effect: BK-W7, aparelho e passkey têm ciclos de vida separados.
type Event int

const (
	DeviceRevoked Event = iota + 1
	PasskeyRemoved
)

type Effect int

const (
	RevokeDevice Effect = iota + 1
	EndDeviceSessions
	RemovePasskey
	NotifyUser
)

// EffectsOf diz o que cada evento faz; nenhum alcança o outro lado.
func EffectsOf(e Event) []Effect {
	switch e {
	case DeviceRevoked:
		return []Effect{RevokeDevice, EndDeviceSessions, NotifyUser}
	case PasskeyRemoved:
		return []Effect{RemovePasskey, NotifyUser}
	}
	return nil
}

// Level do aparelho depois de login com passkey (BK-W14).
type Level int

const (
	Full Level = iota + 1
	Reduced
)

// QuarantineLevel (BK-W14): passkey cadastrada há menos que o prazo, em aparelho não cadastrado
// para o usuário, dá nível reduzido até o prazo vencer ou o usuário confirmar em outro aparelho ou
// canal. Igual a deviceLevel de formal/PossessioFormal/Suite/Passkey.lean.
func QuarantineLevel(passkeyAge, quarantine time.Duration, deviceRegistered, confirmedElsewhere bool) (Level, error) {
	if passkeyAge < 0 || quarantine < 0 {
		return 0, errors.New("passkey: duração negativa")
	}
	if !deviceRegistered && passkeyAge < quarantine && !confirmedElsewhere {
		return Reduced, nil
	}
	return Full, nil
}
