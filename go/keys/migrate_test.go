// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
)

// BK-KM20, BK-KM22, BK-KM34, BK-KM35 (ST-475, ST-478, ST-480).
func TestEveryProviderTierAndPurposeHasAnHonestPlan(t *testing.T) {
	for _, pr := range Providers {
		for _, tier := range pr.Tiers {
			for _, pu := range Purposes {
				pl, err := MigrationPlan(pr.ID, tier, pu, PlanParams{"region": "sa-east-1"})
				if err != nil {
					t.Fatalf("%s/%s/%s: %v", pr.ID, tier, pu, err)
				}
				text := ""
				for _, s := range pl.Steps {
					text += s.Title + " " + s.Text + " " + strings.Join(s.Commands, " ")
				}
				if !strings.Contains(text, "não vai para a nuvem") || !strings.Contains(text, "possessio-keys retire") {
					t.Fatalf("%s/%s/%s: plano sem a regra de não importar ou sem aposentar", pr.ID, tier, pu)
				}
				if strings.Contains(strings.ToLower(text), "import-key") || strings.Contains(text, "--import") {
					t.Fatalf("%s/%s/%s: plano importa material", pr.ID, tier, pu)
				}
				if pl.Supported && !strings.HasPrefix(pl.Spec, "(") && !strings.Contains(text, "migrate check") {
					t.Fatalf("%s/%s/%s: plano sem conferência", pr.ID, tier, pu)
				}
				if !pl.Supported && len(pl.Limits) == 0 {
					t.Fatalf("%s/%s/%s: lacuna sem explicação", pr.ID, tier, pu)
				}
			}
		}
	}
	if pl, _ := MigrationPlan("aws", "hsm", PurposeSync, nil); pl.Supported {
		t.Fatal("CloudHSM para o sync não tem caminho sem PKCS#11: precisa vir marcado como lacuna")
	}
	if _, err := MigrationPlan("ibm", "kms", PurposeSync, nil); err == nil {
		t.Fatal("provedor desconhecido")
	}
	if pl, _ := MigrationPlan("gcp", "hsm", PurposeSync, PlanParams{"project": "p; rm -rf /"}); strings.Contains(pl.Spec, "rm -rf") {
		t.Fatal("parâmetro com espaço e ; entrou no comando")
	}
}

// BK-KM21 (ST-475, ST-476).
func TestCheckMigrationRefusesImportedKeysAndLocalSoftware(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	same := &localSigner{priv: priv}
	if c := CheckMigration(&priv.PublicKey, same.Public(), same, false); c.OK || len(c.Problems) != 2 {
		t.Fatalf("mesma chave em software: %+v", c)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hsm := protected{&localSignerNoSoft{priv: other}, ProtectionHSM}
	if c := CheckMigration(&priv.PublicKey, hsm.Public(), hsm, true); !c.OK {
		t.Fatalf("destino HSM novo: %+v", c)
	}
	imp := protected{&localSignerNoSoft{priv: priv}, ProtectionHSM}
	if c := CheckMigration(&priv.PublicKey, imp.Public(), imp, true); c.OK || !strings.Contains(c.Problems[0], "importada") {
		t.Fatalf("mesma pública no HSM: %+v", c)
	}
	sw := protected{&localSignerNoSoft{priv: other}, ProtectionSoftware}
	if c := CheckMigration(&priv.PublicKey, sw.Public(), sw, true); c.OK {
		t.Fatal("software do provedor com HSM pedido")
	}
}

type localSignerNoSoft struct{ priv *ecdsa.PrivateKey }

func (l *localSignerNoSoft) KeyID() string            { return Thumbprint(&l.priv.PublicKey) }
func (l *localSignerNoSoft) Public() *ecdsa.PublicKey { return &l.priv.PublicKey }
func (l *localSignerNoSoft) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	return (&localSigner{priv: l.priv}).SignDigest(ctx, d)
}

type protected struct {
	*localSignerNoSoft
	p string
}

func (p protected) Protection() string { return p.p }
