// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import (
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	jktA = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
	jktB = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
)

func reason(t *testing.T, err error) Reason {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("erro sem motivo: %v", err)
	}
	return e.Reason
}

func TestCodigoResgatadoComProofDaMesmaChave(t *testing.T) {
	if err := CheckCodeRedemption(jktA, jktA); err != nil {
		t.Fatal(err)
	}
}

func TestCodigoPedidoComARecusadoComProofDeB(t *testing.T) { // critério de aceite 1 (BK-W2)
	if r := reason(t, CheckCodeRedemption(jktA, jktB)); r != KeyMismatch {
		t.Fatal(r)
	}
}

func TestCodigoSemProofRecusado(t *testing.T) {
	if r := reason(t, CheckCodeRedemption(jktA, "")); r != ProofRequired {
		t.Fatal(r)
	}
}

func TestPedidoSemDpopJktNaoServeParaPasskey(t *testing.T) { // BK-W1
	if r := reason(t, CheckCodeRedemption("", jktA)); r != NotBound {
		t.Fatal(r)
	}
	if CheckCodeRedemption("curto", "curto") == nil {
		t.Fatal("aceitou jkt fora do formato")
	}
	// último caractere com bits de sobra não é forma canônica
	if CheckCodeRedemption(jktA[:42]+"J", jktA[:42]+"J") == nil {
		t.Fatal("aceitou jkt não canônico")
	}
}

func sorted(s []string) []string { c := append([]string(nil), s...); sort.Strings(c); return c }

func TestAparelhoNaoCadastradoSoRecebeOEscopoDeMatricula(t *testing.T) { // critério de aceite 2 (BK-W3)
	if got := ScopeAfterPasskeyLogin(false, []string{"openid", "accounts", "transfers"}, "enroll"); !reflect.DeepEqual(got, []string{"enroll"}) {
		t.Fatal(got)
	}
	if got := ScopeAfterPasskeyLogin(false, nil, "enroll"); !reflect.DeepEqual(got, []string{"enroll"}) {
		t.Fatal(got)
	}
}

func TestAparelhoCadastradoRecebeOPedidoSemOEscopoDeMatricula(t *testing.T) {
	if got := sorted(ScopeAfterPasskeyLogin(true, []string{"openid", "accounts", "openid"}, "enroll")); !reflect.DeepEqual(got, []string{"accounts", "openid"}) {
		t.Fatal(got)
	}
	if got := ScopeAfterPasskeyLogin(true, []string{"openid", "enroll"}, "enroll"); !reflect.DeepEqual(got, []string{"openid"}) {
		t.Fatal(got)
	}
}

func TestCadastrarPasskeyExigeAparelhoCadastradoEStepUp(t *testing.T) { // BK-W5, BK-W20
	reg, _ := RegistrationOperationHash("user-1", "device-1")
	n, err := ApproveRegistration("user-1", "device-1", true, OK, reg)
	if err != nil || n.Subject != "user-1" || n.OriginDeviceID != "device-1" {
		t.Fatal(n, err)
	}
	if _, err := ApproveRegistration("user-1", "device-1", false, OK, reg); reason(t, err) != DeviceNotRegistered {
		t.Fatal(err)
	}
	if _, err := ApproveRegistration("user-1", "", true, OK, reg); reason(t, err) != DeviceNotRegistered {
		t.Fatal(err)
	}
	for _, o := range []Outcome{Unknown, Expired, Replayed, BadAssertion, JKTMismatch, OperationMismatch, NoUserVerification} {
		if _, err := ApproveRegistration("user-1", "device-1", true, o, reg); reason(t, err) != StepUpRequired {
			t.Fatal(o, err)
		}
	}
}

// ST-14: um step-up aceito para outra operação (uma transferência, o cadastro em outro aparelho ou de outro
// usuário) não aprova o cadastro de passkey. Sem isso, quem rouba uma sessão e induz um step-up qualquer
// registra a passkey dele como persistência.
func TestStepUpDeOutraOperacaoNaoAprovaCadastro(t *testing.T) { // ST-14
	transfer, _ := OperationHash("POST", "/v1/transfers", []Field{{"amount", "1"}})
	otherDevice, _ := RegistrationOperationHash("user-1", "device-2")
	otherUser, _ := RegistrationOperationHash("user-2", "device-1")
	for _, op := range []string{"", transfer, otherDevice, otherUser} {
		if _, err := ApproveRegistration("user-1", "device-1", true, OK, op); reason(t, err) != StepUpRequired {
			t.Fatal(op, err)
		}
	}
	if _, err := RegistrationOperationHash("", "device-1"); err == nil {
		t.Fatal("sem usuário")
	}
}

func TestFlagsDoAutenticador(t *testing.T) {
	data := make([]byte, 37)
	data[32] = 0x01 | 0x04 | 0x08 | 0x10
	f, err := ParseAuthenticatorFlags(data)
	if err != nil || !(f.UserPresent && f.UserVerified && f.BackupEligible && f.BackupState) {
		t.Fatal(f, err)
	}
	data[32] = 0x01
	f, _ = ParseAuthenticatorFlags(data)
	if !f.UserPresent || f.UserVerified || f.BackupEligible || f.BackupState {
		t.Fatal(f)
	}
	if _, err := ParseAuthenticatorFlags(make([]byte, 36)); err == nil {
		t.Fatal("aceitou authenticatorData curto")
	}
}

func TestMetadadosSaoSinalDeRiscoENuncaRecusaSozinhos(t *testing.T) { // BK-W6
	synced := NewRiskSignals(AuthenticatorFlags{true, true, true, true}, "00000000-0000-0000-0000-000000000000", 48*time.Hour, false)
	m := synced.Map()
	if !synced.FlagsConsistent() || m["backup_state"] != true || m["attested"] != false || m["credential_age_s"] != int64(172800) {
		t.Fatal(m)
	}
	odd := NewRiskSignals(AuthenticatorFlags{true, true, false, true}, "", 0, false)
	if odd.FlagsConsistent() || odd.Map()["flags_consistent"] != false {
		t.Fatal(odd.Map())
	}
	if _, ok := odd.Map()["aaguid"]; ok {
		t.Fatal("aaguid vazio no mapa")
	}
}

func TestRevogarAparelhoNaoRemovePasskeyENemOContrario(t *testing.T) { // BK-W7
	has := func(s []Effect, e Effect) bool {
		for _, x := range s {
			if x == e {
				return true
			}
		}
		return false
	}
	dev, pk := EffectsOf(DeviceRevoked), EffectsOf(PasskeyRemoved)
	if has(dev, RemovePasskey) || has(pk, RevokeDevice) || has(pk, EndDeviceSessions) || !has(dev, RevokeDevice) || !has(pk, RemovePasskey) {
		t.Fatal(dev, pk)
	}
}

func TestQuarentena(t *testing.T) { // BK-W14
	q := 7 * 24 * time.Hour
	cases := []struct {
		age        time.Duration
		registered bool
		confirmed  bool
		want       Level
	}{
		{24 * time.Hour, false, false, Reduced},
		{0, false, false, Reduced},
		{24 * time.Hour, true, false, Full},
		{q, false, false, Full},
		{24 * time.Hour, false, true, Full},
	}
	for _, c := range cases {
		got, err := QuarantineLevel(c.age, q, c.registered, c.confirmed)
		if err != nil || got != c.want {
			t.Fatal(c, got, err)
		}
	}
	if _, err := QuarantineLevel(-time.Hour, q, false, false); err == nil {
		t.Fatal("aceitou idade negativa")
	}
	if _, err := QuarantineLevel(0, -time.Hour, false, false); err == nil {
		t.Fatal("aceitou prazo negativo")
	}
}

func TestErrosNaoLevamChaveNemCodigo(t *testing.T) { // BK-W8
	err := CheckCodeRedemption(jktA, jktB)
	if strings.Contains(err.Error(), jktA) || strings.Contains(err.Error(), jktB) {
		t.Fatal(err)
	}
}
