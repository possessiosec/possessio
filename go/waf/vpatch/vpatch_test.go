// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vpatch

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// payload monta o JSON assinado; só para teste (entrada confiável, por isso encoding/json).
func payload(mut func(m map[string]any)) []byte {
	m := map[string]any{
		"format":     Format,
		"id":         "vp-2026-0001",
		"serial":     3,
		"issuedAt":   "2026-11-29T10:00:00Z",
		"expiresAt":  "2026-12-06T10:00:00Z",
		"cves":       []string{"CVE-2026-0001"},
		"components": []string{"envoy"},
		"fixedIn":    "1.4.2",
		"canary":     map[string]any{"monitorMinutes": 60, "maxFalsePositiveRate": 0.001},
		"rules":      []string{okRule},
	}
	if mut != nil {
		mut(m)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		panic(err)
	}
	return bytes.TrimSpace(b.Bytes())
}

func testKeys(t *testing.T) (ed25519.PrivateKey, Keys) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, Keys{"vpatch-test-1": pub}
}

func last(n int64) func(string) Last { return func(string) Last { return Last{Serial: n} } }

func TestVerifyAcceptsAndExposesFields(t *testing.T) {
	priv, keys := testKeys(t)
	p, err := Verify(Seal(priv, "vpatch-test-1", payload(nil)), keys, now, last(2))
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "vp-2026-0001" || p.Serial != 3 || p.KeyID != "vpatch-test-1" || p.FixedIn != "1.4.2" ||
		p.Canary.MonitorMinutes != 60 || p.Canary.MaxFalsePositiveRate != 0.001 || len(p.Rules) != 1 ||
		len(p.RuleIDs) != 1 || p.RuleIDs[0] != 9500001 || !p.ExpiresAt.Equal(now.Add(166*time.Hour)) {
		t.Fatalf("%+v", p)
	}
	// Mesmo serial com o mesmo payload é a releitura do mesmo pacote, não rollback.
	same := func(string) Last { return Last{Serial: 3, Digest: p.Digest} }
	if _, err := Verify(Seal(priv, "vpatch-test-1", payload(nil)), keys, now, same); err != nil {
		t.Fatal(err)
	}
	// Mesmo serial com outro conteúdo (outra regra, outro prazo) é conflito, não releitura.
	for name, mut := range map[string]func(map[string]any){
		"regra":   func(m map[string]any) { m["rules"] = []string{`SecRule ARGS "@rx b" "id:9500001,phase:1,deny"`} },
		"prazo":   func(m map[string]any) { m["expiresAt"] = "2026-12-05T09:00:00Z" },
		"canário": func(m map[string]any) { m["canary"] = map[string]any{"monitorMinutes": 30, "maxFalsePositiveRate": 0} },
	} {
		_, err := Verify(Seal(priv, "vpatch-test-1", payload(mut)), keys, now, same)
		if ReasonOf(err) != SerialConflict {
			t.Errorf("%s: %v, esperava %s", name, err, SerialConflict)
		}
	}
	// Serial zero no estado é id nunca visto: qualquer conteúdo passa.
	if _, err := Verify(Seal(priv, "vpatch-test-1", payload(nil)), keys, now, last(0)); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRefusals(t *testing.T) {
	priv, keys := testKeys(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	good := Seal(priv, "vpatch-test-1", payload(nil))
	env := func(f, k, p, s string) []byte {
		return []byte(`{"format":"` + f + `","keyId":"` + k + `","payload":"` + p + `","signature":"` + s + `"}`)
	}
	pl := base64.RawURLEncoding.EncodeToString(payload(nil))
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, SigningInput(pl)))
	with := func(mut func(m map[string]any)) []byte { return Seal(priv, "vpatch-test-1", payload(mut)) }
	for _, c := range []struct {
		name string
		raw  []byte
		now  time.Time
		last int64
		want Reason
	}{
		{"grande demais", append(good, bytes.Repeat([]byte(" "), MaxPackageBytes)...), now, 0, TooLarge},
		{"nao e JSON", []byte("x"), now, 0, Malformed},
		{"campo a mais no envelope", []byte(`{"format":"possessio-vpatch/1","keyId":"vpatch-test-1","payload":"` + pl + `","signature":"` + sig + `","x":1}`), now, 0, Malformed},
		{"formato 2", env("possessio-vpatch/2", "vpatch-test-1", pl, sig), now, 0, FormatReason},
		{"chave desconhecida", env(Format, "release-2026", pl, sig), now, 0, KeyUnknown},
		{"assinatura de outra chave", Seal(other, "vpatch-test-1", payload(nil)), now, 0, Signature},
		{"payload trocado", env(Format, "vpatch-test-1", base64.RawURLEncoding.EncodeToString(payload(func(m map[string]any) { m["serial"] = 9 })), sig), now, 0, Signature},
		{"base64 com padding", env(Format, "vpatch-test-1", pl+"=", sig), now, 0, Malformed},
		{"base64 nao canonico", env(Format, "vpatch-test-1", pl, sig[:len(sig)-1]+"B"), now, 0, Malformed},
		{"formato do payload diferente", with(func(m map[string]any) { m["format"] = "x" }), now, 0, FormatReason},
		{"campo desconhecido", with(func(m map[string]any) { m["allow"] = true }), now, 0, Fields},
		{"sem cves", with(func(m map[string]any) { m["cves"] = []string{} }), now, 0, Fields},
		{"cve mal formada", with(func(m map[string]any) { m["cves"] = []string{"CVE-1"} }), now, 0, Fields},
		{"serial zero", with(func(m map[string]any) { m["serial"] = 0 }), now, 0, Fields},
		{"monitor curto", with(func(m map[string]any) {
			m["canary"] = map[string]any{"monitorMinutes": 29, "maxFalsePositiveRate": 0.001}
		}), now, 0, Fields},
		{"cota acima de 1 %", with(func(m map[string]any) {
			m["canary"] = map[string]any{"monitorMinutes": 30, "maxFalsePositiveRate": 0.02}
		}), now, 0, Fields},
		{"fixedIn invalido", with(func(m map[string]any) { m["fixedIn"] = "v1" }), now, 0, Fields},
		{"validade acima de 14 d", with(func(m map[string]any) { m["expiresAt"] = "2026-12-13T10:00:01Z" }), now, 0, Lifetime},
		{"vence antes de emitir", with(func(m map[string]any) { m["expiresAt"] = "2026-11-29T10:00:00Z" }), now, 0, Lifetime},
		{"emitido no futuro", with(func(m map[string]any) {
			m["issuedAt"] = "2026-11-29T12:06:00Z"
			m["expiresAt"] = "2026-12-01T00:00:00Z"
		}), now, 0, NotYetValid},
		{"vencido", good, time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC), 0, Expired},
		{"rollback", good, now, 4, Rollback},
		{"regra que libera", with(func(m map[string]any) {
			m["rules"] = []string{`SecRule ARGS "@rx a" "id:9500001,phase:1,ctl:ruleEngine=Off"`}
		}), now, 0, ForbiddenAction},
		{"diretiva que remove", with(func(m map[string]any) { m["rules"] = []string{`SecRuleRemoveById 949110`} }), now, 0, ForbiddenDirective},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Verify(c.raw, keys, c.now, last(c.last))
			if got := ReasonOf(err); got != c.want {
				t.Fatalf("motivo %q, esperado %q (%v)", got, c.want, err)
			}
		})
	}
}

func TestErrorNeverEchoesRules(t *testing.T) {
	priv, keys := testKeys(t)
	marker := "segredo-que-nao-pode-vazar"
	_, err := Verify(Seal(priv, "vpatch-test-1", payload(func(m map[string]any) {
		m["rules"] = []string{`SecRule ARGS "@rx ` + marker + `" "id:1,phase:1,deny"`}
	})), keys, now, last(0))
	if err == nil || strings.Contains(err.Error(), marker) {
		t.Fatalf("%v", err)
	}
}

func TestParseKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k := base64.RawURLEncoding.EncodeToString(pub)
	keys, err := ParseKeys([]byte(`{"keys":{"vpatch-2026-1":"` + k + `"}}`))
	if err != nil || len(keys) != 1 || !keys["vpatch-2026-1"].Equal(pub) {
		t.Fatalf("%v %v", keys, err)
	}
	for _, bad := range []string{`{"keys":{}}`, `{"keys":{"a":"AAAA"}}`, `{"keys":{"a b":"` + k + `"}}`, `{"keys":{"a":"` + k + `"},"x":1}`} {
		if _, err := ParseKeys([]byte(bad)); err == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
}
