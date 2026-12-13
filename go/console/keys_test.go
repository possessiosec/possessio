// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/keys"
)

func trailText(t *testing.T, dir string) string {
	t.Helper()
	var all strings.Builder
	root, err := os.OpenRoot(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := root.ReadFile(p)
			all.Write(b)
		}
		return nil
	})
	return all.String()
}

// Without any key in software the session carries no banner; with an
// acceptance on the server the banner is on and the acceptance enters the
// console's signed trail once, with who and when (BK-KM31, BK-KM33).
// BK-KM30 (ST-479).
func TestSoftwareKeyBannerAndAcceptanceGoesToTheTrailOnce(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	risk := filepath.Join(t.TempDir(), "software-risk.json")
	r.srv.cfg.KeysRisk = risk
	if s := r.do("GET", "/api/session", nil, c, nil); strings.Contains(string(s.body), `"software_keys":true`) {
		t.Fatalf("banner without software key: %s", s.body)
	}
	a, _ := keys.NewAcceptance("root", "installer", "vault-local", []string{keys.PurposeGateAssertion}, "", time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC))
	if err := keys.WriteAcceptance(risk, a); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		s := r.do("GET", "/api/session", nil, c, nil)
		if !strings.Contains(string(s.body), `"software_keys":true`) || !strings.Contains(string(s.body), `"software_keys_valid":true`) {
			t.Fatalf("banner: %s", s.body)
		}
	}
	tr := trailText(t, r.dir)
	if n := strings.Count(tr, "console.keys_risk_recorded"); n != 1 {
		t.Fatalf("acceptance recorded %d times in the trail", n)
	}
	if !strings.Contains(tr, "root") || !strings.Contains(tr, "2026-12-01T09:00:00Z") || !strings.Contains(tr, "installer") {
		t.Fatalf("trail lacks who/when/where: %s", tr)
	}
	k := r.do("GET", "/api/keys", nil, c, nil)
	if k.code != 200 || !strings.Contains(string(k.body), "NÃO recomendado") || !strings.Contains(string(k.body), `"id":"oci"`) {
		t.Fatalf("keys view: %s", k.body)
	}
}

// Accepting in the console needs an admin, the agreement and the current
// risk text; it records who and when and returns commands, writing nothing
// on the server (decision of 2026-12-01).
// BK-KM32, BK-KM34 (ST-474, ST-479, ST-480).
func TestConsoleAcceptanceNeedsAgreementAndCurrentTextAndOnlyReturnsCommands(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	risk := filepath.Join(t.TempDir(), "software-risk.json")
	r.srv.cfg.KeysRisk = risk
	body := map[string]interface{}{"accepted": false, "risk_sha256": keys.RiskTextSHA256(), "purposes": []string{"pki-ca", "gate-assertion"}, "backend": "softkms"}
	if x := r.do("POST", "/api/keys/accept", body, c, nil); x.code != http.StatusBadRequest {
		t.Fatalf("without agreement: %d", x.code)
	}
	body["accepted"], body["risk_sha256"] = true, strings.Repeat("0", 64)
	if x := r.do("POST", "/api/keys/accept", body, c, nil); x.code != http.StatusConflict {
		t.Fatalf("old risk text: %d", x.code)
	}
	body["risk_sha256"] = keys.RiskTextSHA256()
	x := r.do("POST", "/api/keys/accept", body, c, nil)
	if x.code != 200 || !strings.Contains(string(x.body), "accept-risk --by operador --via console") ||
		!strings.Contains(string(x.body), "generate --purpose pki-ca") || !strings.Contains(string(x.body), "POSSESSIO_GATE_ASSERTION_KEY=softkms:") {
		t.Fatalf("accept: %d %s", x.code, x.body)
	}
	if _, err := os.Stat(risk); err == nil {
		t.Fatal("the console wrote the acceptance on the server; it only hands the command")
	}
	if tr := trailText(t, r.dir); !strings.Contains(tr, "console.keys_risk_accepted") || !strings.Contains(tr, "operador") {
		t.Fatalf("not in the trail: %s", tr)
	}
	body["purposes"] = []string{"gate-assertion; rm -rf /"}
	if x := r.do("POST", "/api/keys/accept", body, c, nil); x.code != http.StatusBadRequest {
		t.Fatalf("bad purpose: %d", x.code)
	}
	p := r.do("POST", "/api/keys/plan", map[string]interface{}{"provider": "azure", "tier": "hsm", "purpose": "sync", "params": map[string]string{"hsm": "possessio-hsm"}}, c, nil)
	if p.code != 200 || !strings.Contains(string(p.body), "possessio-hsm.managedhsm.azure.net") || !strings.Contains(string(p.body), "possessio-migracao-sync-azure-hsm.sh") {
		t.Fatalf("plan: %d %s", p.code, p.body)
	}
}

// BK-KM32: corpo com membro duplicado ou desconhecido é recusado (jsonstrict), antes de qualquer registro.
func TestKeysRoutesRefuseDuplicateAndUnknownMembers(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	dup := `{"accepted":true,"risk_sha256":"` + keys.RiskTextSHA256() + `","purposes":["sync"],"backend":"softkms","backend":"vault-local"}`
	if x := r.do("POST", "/api/keys/accept", json.RawMessage(dup), c, nil); x.code != http.StatusBadRequest {
		t.Fatalf("membro duplicado: %d", x.code)
	}
	if x := r.do("POST", "/api/keys/plan", map[string]interface{}{"provider": "gcp", "tier": "hsm", "purpose": "sync", "extra": 1}, c, nil); x.code != http.StatusBadRequest {
		t.Fatalf("membro desconhecido: %d", x.code)
	}
	if tr := trailText(t, r.dir); strings.Contains(tr, "keys_risk_accepted") {
		t.Fatal("pedido recusado chegou à trilha")
	}
}
