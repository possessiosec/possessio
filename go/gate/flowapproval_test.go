// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"testing"

	"possessiosec.com/possessio/go/flow"
)

// FT-39 (BK-F50, ST-703): com flow.approvers, o gate só carrega o modelo com a aprovação assinada destes bytes; sem
// flow.approvers carrega como antes e informa o resumo.
func TestFlowModelNeedsSignedApprovalWhenApproversAreSet(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid, _ := flow.KeyID(&key.PublicKey)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	model := []byte(`{"version":2,"min_support":20,"classes":{"browser":{"GET /a":{"sessions":30,"origins":12}}}}`)
	good, _ := flow.Approve(model, "", nil, kid, key)
	otherKid, _ := flow.KeyID(&other.PublicKey)
	bad, _ := flow.Approve(model, "", nil, otherKid, other)
	files := map[string][]byte{"/m": model, "/keys.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
	read := func(p string) ([]byte, error) {
		if b, ok := files[p]; ok {
			return b, nil
		}
		return nil, os.ErrNotExist
	}
	c := FlowConfig{Mode: "monitor", Model: "/m", MinApprovers: 1}
	m, info, err := LoadFlowModel(&c, read)
	if err != nil || m == nil || info.Digest != flow.Digest(model) || len(info.Signers) != 0 {
		t.Fatalf("sem approvers: %v %+v", err, info)
	}
	c.Approvers = "/keys.pem"
	if _, _, err := LoadFlowModel(&c, read); !errors.Is(err, flow.ErrApproval) {
		t.Fatalf("sem arquivo de aprovação: %v", err)
	}
	files["/m.approval"] = bad.Marshal()
	if _, _, err := LoadFlowModel(&c, read); !errors.Is(err, flow.ErrApproval) {
		t.Fatalf("aprovação de quem não está nas chaves: %v", err)
	}
	files["/m.approval"] = good.Marshal()
	if _, info, err := LoadFlowModel(&c, read); err != nil || len(info.Signers) != 1 || info.Signers[0] != kid {
		t.Fatalf("aprovação válida: %v %+v", err, info)
	}
	c.MinApprovers = 2
	if _, _, err := LoadFlowModel(&c, read); !errors.Is(err, flow.ErrApproval) {
		t.Fatalf("uma assinatura com duas exigidas: %v", err)
	}
	c.MinApprovers = 1
	files["/m"] = append(append([]byte(nil), model...), '\n')
	if _, _, err := LoadFlowModel(&c, read); !errors.Is(err, flow.ErrApproval) {
		t.Fatalf("modelo alterado depois da aprovação: %v", err)
	}
}

// FT-40 (BK-F50): flow.minApprovers fora da faixa recusa a configuração.
func TestFlowConfigMinApproversRange(t *testing.T) {
	c := flowConfig(t, `,"flow":{"mode":"monitor","model":"/m","approvers":"/k.pem","minApprovers":2}`)
	if c.Flow.Approvers != "/k.pem" || c.Flow.MinApprovers != 2 {
		t.Fatalf("flow = %+v", c.Flow)
	}
	base := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"i","audience":"a","jwks":{"keys":[]}},"defaultOrigin":"https://app.example.com","flow":`
	for _, bad := range []string{`{"mode":"monitor","model":"/m","minApprovers":0}`, `{"mode":"monitor","model":"/m","minApprovers":6}`} {
		_, err := ParseConfig(base+bad+`}`, flowT0, nil)
		var ce *ConfigError
		if !errors.As(err, &ce) || ce.Code != "config.FLOW" {
			t.Errorf("%s: erro = %v", bad, err)
		}
	}
}
