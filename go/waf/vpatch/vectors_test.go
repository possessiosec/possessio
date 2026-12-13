// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vpatch

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Vetores compartilhados com o updater (spec/contract/virtual-patch-cases.json). As sementes são SÓ DE TESTE e ficam no
// próprio arquivo; Ed25519 é determinístico, então regenerar dá os mesmos bytes:
//
//	VPATCH_WRITE_VECTORS=1 go test ./waf/vpatch -run TestSharedVectors
const vectorsPath = "../../../spec/contract/virtual-patch-cases.json"

var (
	patchSeed   = bytes.Repeat([]byte{0x50}, 32) // "P": chave de patch, só teste
	releaseSeed = bytes.Repeat([]byte{0x52}, 32) // "R": chave de release, só teste (não pode assinar patch)
)

type vector struct {
	Name       string `json:"name"`
	Package    string `json:"package"`
	PadTo      int    `json:"padTo,omitempty"`
	Now        string `json:"now"`
	LastSerial int64  `json:"lastSerial"`
	LastDigest string `json:"lastDigest,omitempty"` // SHA-256 do payload do último aceito, em hex; vazio é zero
	Expect     string `json:"expect"`
	ID         string `json:"id,omitempty"`
	Serial     int64  `json:"serial,omitempty"`
	RuleIDs    []int  `json:"ruleIds,omitempty"`
}

type vectorKey struct {
	Seed   string `json:"seed"`
	Public string `json:"public"`
}

type vectorFile struct {
	Description  string               `json:"description"`
	TestOnly     string               `json:"testOnly"`
	Format       string               `json:"format"`
	SigningInput string               `json:"signingInput"`
	Keys         map[string]vectorKey `json:"keys"`
	TrustedKeys  []string             `json:"trustedKeys"`
	Cases        []vector             `json:"cases"`
}

func rulesCase(rules ...string) func(m map[string]any) {
	return func(m map[string]any) { m["rules"] = rules }
}

func buildVectors() vectorFile {
	pk := ed25519.NewKeyFromSeed(patchSeed)
	rk := ed25519.NewKeyFromSeed(releaseSeed)
	b := base64.RawURLEncoding.EncodeToString
	nowS := "2026-11-29T12:00:00Z"
	seal := func(mut func(m map[string]any)) string { return string(Seal(pk, "vpatch-test-1", payload(mut))) }
	pl := b(payload(nil))
	sig := b(ed25519.Sign(pk, SigningInput(pl)))
	env := func(f, k, p, s string) string {
		return `{"format":"` + f + `","keyId":"` + k + `","payload":"` + p + `","signature":"` + s + `"}`
	}
	ok := func(name, pkg string, last int64, id string, serial int64, ids ...int) vector {
		return vector{Name: name, Package: pkg, Now: nowS, LastSerial: last, Expect: "ok", ID: id, Serial: serial, RuleIDs: ids}
	}
	// reread: o último aceito tem o mesmo serial (3) e o payload de prev.
	reread := func(name, pkg, prev, expect string) vector {
		env, err := jsonstrict.ParseObject(prev)
		if err != nil {
			panic(err)
		}
		pb, _ := b64(env["payload"].(string))
		d := sha256.Sum256(pb)
		v := vector{Name: name, Package: pkg, Now: nowS, LastSerial: 3, LastDigest: hex.EncodeToString(d[:]), Expect: expect}
		if expect == "ok" {
			v.ID, v.Serial, v.RuleIDs = "vp-2026-0001", 3, []int{9500001}
		}
		return v
	}
	no := func(name, pkg string, r Reason) vector {
		return vector{Name: name, Package: pkg, Now: nowS, Expect: string(r)}
	}
	r := func(x string) string { return x }
	var many []string
	for i := 0; i <= MaxRules; i++ {
		many = append(many, `SecRule ARGS "@rx a" "id:`+strconv.Itoa(9500100+i)+`,phase:1,deny"`)
	}
	cases := []vector{
		ok("válido", seal(nil), 2, "vp-2026-0001", 3, 9500001),
		reread("mesmo serial e mesmo conteúdo é releitura", seal(nil), seal(nil), "ok"),
		reread("mesmo serial com outra regra", seal(rulesCase(`SecRule ARGS "@rx b" "id:9500001,phase:1,deny"`)), seal(nil), string(SerialConflict)),
		reread("mesmo serial com outro prazo", seal(func(m map[string]any) { m["expiresAt"] = "2026-12-05T09:00:00Z" }), seal(nil), string(SerialConflict)),
		ok("sem fixedIn", seal(func(m map[string]any) { delete(m, "fixedIn") }), 0, "vp-2026-0001", 3, 9500001),
		ok("block, chain e cota zero", seal(func(m map[string]any) {
			m["canary"] = map[string]any{"monitorMinutes": 30, "maxFalsePositiveRate": 0}
			m["rules"] = []string{
				`SecRule REQUEST_METHOD "@streq POST" "id:9500004,phase:2,block,chain,capture"`,
				`SecRule ARGS:cmd "@rx ^(.+)$" "t:none,chain"`,
				`SecRule TX:1 "@contains /bin/sh" "t:lowercase,logdata:'x'"`,
				`SecRule &REQUEST_HEADERS:X-Debug "!@eq 0" "id:9599999,phase:1,deny,status:403"`,
			}
		}), 0, "vp-2026-0001", 3, 9500004, 9599999),
		ok("encadeada com dois operadores (NemesIIS do catálogo)", seal(rulesCase(
			`SecRule REQUEST_URI "@rx /\([A-Za-z]\(" "id:9502601,phase:1,t:none,t:urlDecodeUni,t:urlDecodeUni,deny,status:403,log,msg:'CVE-2026-142748 NemesIIS',chain"`,
			`SecRule REQUEST_URI "@rx [\x{2028}\x{2029}\x{201C}\x{201D}]|/\.\.\.+(?:/|$)" "t:none,t:urlDecodeUni,t:urlDecodeUni"`,
		)), 0, "vp-2026-0001", 3, 9502601),
		ok("50 regras", seal(rulesCase(many[:MaxRules]...)), 0, "vp-2026-0001", 3, func() []int {
			var ids []int
			for i := 0; i < MaxRules; i++ {
				ids = append(ids, 9500100+i)
			}
			return ids
		}()...),
		{Name: "acima de 256 KiB", Package: seal(nil), PadTo: MaxPackageBytes + 1, Now: nowS, Expect: string(TooLarge)},
		no("não é JSON", "x", Malformed),
		no("membro duplicado no envelope", `{"format":"possessio-vpatch/1","format":"possessio-vpatch/1","keyId":"vpatch-test-1","payload":"`+pl+`","signature":"`+sig+`"}`, Malformed),
		no("campo a mais no envelope", `{"format":"possessio-vpatch/1","keyId":"vpatch-test-1","payload":"`+pl+`","signature":"`+sig+`","x":1}`, Malformed),
		no("formato 2", env("possessio-vpatch/2", "vpatch-test-1", pl, sig), FormatReason),
		no("chave de release não é chave de patch", string(Seal(rk, "release-test", payload(nil))), KeyUnknown),
		no("assinado pela chave de release com keyId de patch", string(Seal(rk, "vpatch-test-1", payload(nil))), Signature),
		no("payload trocado", env(Format, "vpatch-test-1", b(payload(func(m map[string]any) { m["serial"] = 9 })), sig), Signature),
		no("base64 com padding", env(Format, "vpatch-test-1", pl+"=", sig), Malformed),
		no("base64 não canônico", env(Format, "vpatch-test-1", pl, sig[:len(sig)-1]+"B"), Malformed),
		no("UTF-8 inválido no payload", string(Seal(pk, "vpatch-test-1", []byte("{\"x\":\"\xff\"}"))), Malformed),
		no("formato do payload difere", seal(func(m map[string]any) { m["format"] = "x" }), FormatReason),
		no("campo desconhecido", seal(func(m map[string]any) { m["allow"] = true }), Fields),
		no("fixedIn nulo", seal(func(m map[string]any) { m["fixedIn"] = nil }), Fields),
		no("sem cves", seal(func(m map[string]any) { m["cves"] = []string{} }), Fields),
		no("cve mal formada", seal(func(m map[string]any) { m["cves"] = []string{"CVE-1"} }), Fields),
		no("sem components", seal(func(m map[string]any) { delete(m, "components") }), Fields),
		no("serial zero", seal(func(m map[string]any) { m["serial"] = 0 }), Fields),
		no("serial fracionário", seal(func(m map[string]any) { m["serial"] = 3.5 }), Fields),
		no("instante com fuso", seal(func(m map[string]any) { m["issuedAt"] = "2026-11-29T10:00:00+00:00" }), Fields),
		no("data impossível", seal(func(m map[string]any) { m["issuedAt"] = "2026-02-30T10:00:00Z" }), Fields),
		no("monitor abaixo de 30 min", seal(func(m map[string]any) {
			m["canary"] = map[string]any{"monitorMinutes": 29, "maxFalsePositiveRate": 0.001}
		}), Fields),
		no("monitor em fração", seal(func(m map[string]any) {
			m["canary"] = map[string]any{"monitorMinutes": json.Number("30.0"), "maxFalsePositiveRate": 0.001}
		}), Fields),
		no("cota acima de 1 %", seal(func(m map[string]any) {
			m["canary"] = map[string]any{"monitorMinutes": 30, "maxFalsePositiveRate": 0.0101}
		}), Fields),
		no("fixedIn fora de MAJOR.MINOR.PATCH", seal(func(m map[string]any) { m["fixedIn"] = "1.4" }), Fields),
		no("regra que não é string", seal(func(m map[string]any) { m["rules"] = []any{1} }), Fields),
		no("rules vazio", seal(func(m map[string]any) { m["rules"] = []string{} }), Fields),
		no("validade acima de 14 d", seal(func(m map[string]any) { m["expiresAt"] = "2026-12-13T10:00:01Z" }), Lifetime),
		no("vence antes de emitir", seal(func(m map[string]any) { m["expiresAt"] = "2026-11-29T10:00:00Z" }), Lifetime),
		no("emitido no futuro", seal(func(m map[string]any) {
			m["issuedAt"] = "2026-11-29T12:05:01Z"
			m["expiresAt"] = "2026-12-01T00:00:00Z"
		}), NotYetValid),
		{Name: "vencido", Package: seal(nil), Now: "2026-12-06T10:00:00Z", Expect: string(Expired)},
		{Name: "rollback", Package: seal(nil), Now: nowS, LastSerial: 4, Expect: string(Rollback)},
		no("51 regras", seal(rulesCase(many...)), TooManyRules),
		no("regra acima de 4 KiB", seal(rulesCase(`SecRule ARGS "@rx `+strings.Repeat("a", MaxRuleBytes)+`" "id:9500001,phase:1,deny"`)), RuleTooLarge),
		no("SecRuleEngine Off", seal(rulesCase(r(`SecRuleEngine Off`))), ForbiddenDirective),
		no("SecRuleRemoveById", seal(rulesCase(r(`SecRuleRemoveById 949110`))), ForbiddenDirective),
		no("SecRuleUpdateTargetById", seal(rulesCase(r(`SecRuleUpdateTargetById 942100 "!ARGS:q"`))), ForbiddenDirective),
		no("SecAction", seal(rulesCase(r(`SecAction "id:9500001,phase:1,pass,ctl:ruleEngine=Off"`))), ForbiddenDirective),
		no("SecDefaultAction", seal(rulesCase(r(`SecDefaultAction "phase:2,pass,log"`))), ForbiddenDirective),
		no("SecMarker", seal(rulesCase(r(`SecMarker END`))), ForbiddenDirective),
		no("Include", seal(rulesCase(r(`Include @owasp_crs/*.conf`))), ForbiddenDirective),
		no("secrule minúsculo", seal(rulesCase(r(`secrule ARGS "@rx a" "id:9500001,phase:1,deny"`))), ForbiddenDirective),
		no("allow", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,allow"`))), ForbiddenAction),
		no("pass", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,pass"`))), ForbiddenAction),
		no("ctl:ruleEngine=Off", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,ctl:ruleEngine=Off"`))), ForbiddenAction),
		no("ctl:ruleRemoveById", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,ctl:ruleRemoveById=949110"`))), ForbiddenAction),
		no("skip", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,skip:1"`))), ForbiddenAction),
		no("skipAfter", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,skipAfter:END"`))), ForbiddenAction),
		no("setvar", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,setvar:tx.inbound_anomaly_score_threshold=10000"`))), ForbiddenAction),
		no("setenv", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,setenv:x=1"`))), ForbiddenAction),
		no("exec", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,exec:/bin/sh"`))), ForbiddenAction),
		no("drop", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,drop"`))), ForbiddenAction),
		no("Deny em caixa diferente", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,Deny"`))), ForbiddenAction),
		no("allow num filho de chain", seal(rulesCase(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,chain"`, `SecRule ARGS "@rx b" "allow"`)), ForbiddenAction),
		no("@pmFromFile", seal(rulesCase(r(`SecRule ARGS "@pmFromFile x.txt" "id:9500001,phase:1,deny"`))), ForbiddenOperator),
		no("@ipMatchFromFile", seal(rulesCase(r(`SecRule REMOTE_ADDR "@ipMatchFromFile x.txt" "id:9500001,phase:1,deny"`))), ForbiddenOperator),
		no("@inspectFile", seal(rulesCase(r(`SecRule FILES_TMPNAMES "@inspectFile /bin/x" "id:9500001,phase:2,deny"`))), ForbiddenOperator),
		no("@rbl", seal(rulesCase(r(`SecRule REMOTE_ADDR "@rbl bl.example.com" "id:9500001,phase:1,deny"`))), ForbiddenOperator),
		no("@geoLookup", seal(rulesCase(r(`SecRule REMOTE_ADDR "@geoLookup" "id:9500001,phase:1,deny"`))), ForbiddenOperator),
		no("id do CRS", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:949110,phase:1,deny"`))), IDRange),
		no("id acima da faixa", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9600000,phase:1,deny"`))), IDRange),
		no("sem id", seal(rulesCase(r(`SecRule ARGS "@rx a" "phase:1,deny"`))), IDRange),
		no("phase:3", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:3,deny"`))), Phase),
		no("phase:5", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:5,deny"`))), Phase),
		no("sem phase", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,deny"`))), Phase),
		no("sem disruptiva", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,log"`))), Disruptive),
		no("deny e block", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,block"`))), Disruptive),
		no("status:200", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,status:200"`))), Status),
		no("chain pendente", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,chain"`))), Chain),
		no("filho de chain com id", seal(rulesCase(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,chain"`, `SecRule ARGS "@rx b" "id:9500002"`)), Chain),
		no("filho de chain com deny", seal(rulesCase(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,chain"`, `SecRule ARGS "@rx b" "deny"`)), Chain),
		no("id repetido", seal(rulesCase(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny"`, `SecRule ARGS "@rx b" "id:9500001,phase:2,deny"`)), DuplicateID),
		no("quebra de linha", seal(rulesCase("SecRule ARGS \"@rx a\" \"id:9500001,phase:1,deny\"\nSecRuleEngine Off")), RuleSyntax),
		no("não ASCII", seal(rulesCase(r(`SecRule ARGS "@rx é" "id:9500001,phase:1,deny"`))), RuleSyntax),
		no("aspas escapadas no operador", seal(rulesCase(r(`SecRule ARGS "@rx a\" \"id:1,phase:1,allow" "id:9500001,phase:1,deny"`))), RuleSyntax),
		no("apóstrofo sem par", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,msg:'x"`))), RuleSyntax),
		no("texto depois das ações", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny" x`))), RuleSyntax),
		no("variável regex", seal(rulesCase(r(`SecRule ARGS:/^a/ "@rx a" "id:9500001,phase:1,deny"`))), RuleSyntax),
		no("severidade fora da escala", seal(rulesCase(r(`SecRule ARGS "@rx a" "id:9500001,phase:1,deny,severity:'HIGH'"`))), RuleSyntax),
	}
	return vectorFile{
		Description:  "Vetores do pacote de patch virtual possessio-vpatch/1 (spec/suite/edge-vulnerability-response.md). Lidos por go/waf/vpatch e pelo updater; os dois lados precisam aceitar e recusar igual, com o mesmo motivo.",
		TestOnly:     "SOMENTE TESTE: as sementes abaixo são públicas e nunca podem ser fixadas numa configuração real.",
		Format:       Format,
		SigningInput: "ASCII(\"possessio-vpatch/1.\" + payload), Ed25519; payload e signature em base64url sem padding",
		Keys: map[string]vectorKey{
			"vpatch-test-1": {Seed: b(patchSeed), Public: b(pk.Public().(ed25519.PublicKey))},
			"release-test":  {Seed: b(releaseSeed), Public: b(rk.Public().(ed25519.PublicKey))},
		},
		TrustedKeys: []string{"vpatch-test-1"},
		Cases:       cases,
	}
}

func encodeVectors(v vectorFile) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func TestSharedVectors(t *testing.T) {
	want := encodeVectors(buildVectors())
	if os.Getenv("VPATCH_WRITE_VECTORS") == "1" {
		if err := os.WriteFile(vectorsPath, want, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatalf("%s difere do gerador; rode com VPATCH_WRITE_VECTORS=1 e revise o diff", vectorsPath)
	}
	// Lê o arquivo como o updater lê: pelo parser estrito, sem depender das structs do gerador.
	obj, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	keys := Keys{}
	for _, id := range obj["trustedKeys"].([]any) {
		k := obj["keys"].(map[string]any)[id.(string)].(map[string]any)
		pub, _ := base64.RawURLEncoding.DecodeString(k["public"].(string))
		seed, _ := base64.RawURLEncoding.DecodeString(k["seed"].(string))
		if !ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(pub)) {
			t.Fatalf("semente e chave pública de %s não batem", id)
		}
		keys[id.(string)] = pub
	}
	reasons := map[string]bool{}
	for _, cv := range obj["cases"].([]any) {
		c := cv.(map[string]any)
		name := c["name"].(string)
		pkg := []byte(c["package"].(string))
		if pad, ok := c["padTo"].(int64); ok {
			if pad < int64(len(pkg)) || pad > 1<<24 {
				t.Errorf("%s: padTo %d fora da faixa", name, pad)
				continue // sem o desvio explícito, a conversão abaixo ficaria sem guarda aos olhos do analisador
			}
			pkg = append(pkg, bytes.Repeat([]byte(" "), int(pad)-len(pkg))...)
		}
		at, _ := time.Parse(time.RFC3339, c["now"].(string))
		lastSerial := c["lastSerial"].(int64)
		var lastDigest [32]byte
		if h, ok := c["lastDigest"].(string); ok {
			d, err := hex.DecodeString(h)
			if err != nil || len(d) != len(lastDigest) {
				t.Errorf("%s: lastDigest inválido", name)
				continue
			}
			copy(lastDigest[:], d)
		}
		p, err := Verify(pkg, keys, at, func(string) Last { return Last{Serial: lastSerial, Digest: lastDigest} })
		expect := c["expect"].(string)
		reasons[expect] = true
		if expect == "ok" {
			if err != nil {
				t.Errorf("%s: recusou: %v", name, err)
				continue
			}
			var ids []string
			for _, x := range c["ruleIds"].([]any) {
				ids = append(ids, strconv.FormatInt(x.(int64), 10))
			}
			var got []string
			for _, x := range p.RuleIDs {
				got = append(got, strconv.Itoa(x))
			}
			if p.ID != c["id"] || p.Serial != c["serial"].(int64) || strings.Join(ids, ",") != strings.Join(got, ",") {
				t.Errorf("%s: %s#%d %v", name, p.ID, p.Serial, got)
			}
			continue
		}
		if got := ReasonOf(err); string(got) != expect {
			t.Errorf("%s: motivo %q, esperado %q (%v)", name, got, expect, err)
		}
	}
	// Todo motivo público tem pelo menos um vetor.
	for _, r := range []Reason{TooLarge, Malformed, FormatReason, KeyUnknown, Signature, Fields, Lifetime, NotYetValid,
		Expired, Rollback, SerialConflict, TooManyRules, RuleTooLarge, RuleSyntax, ForbiddenDirective, ForbiddenOperator,
		ForbiddenAction, IDRange, Phase, Disruptive, Status, Chain, DuplicateID} {
		if !reasons[string(r)] {
			t.Errorf("sem vetor para %s", r)
		}
	}
}
