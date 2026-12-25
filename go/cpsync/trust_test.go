// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"crypto/elliptic"
	"errors"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

func trustPayload(now time.Time, version int64) map[string]any {
	return map[string]any{"v": int64(1), "org": "acme", "version": version, "issued": now.Add(-time.Hour).Unix(),
		"nextUpdate": now.Add(time.Hour).Unix(), "policy": map[string]any{"antiDowngrade": true,
			"routes": []any{map[string]any{"id": "a", "match": "/a/**", "require": "dpop"}}}}
}

// withPayload troca o payload de um envelope assinado, mantendo as assinaturas (pacote adulterado depois de assinado).
func withPayload(t *testing.T, raw []byte, payload map[string]any) []byte {
	t.Helper()
	env, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	old := env["payload"].(string)
	return []byte(strings.Replace(string(raw), old, b64u.EncodeToString([]byte(canon(t, payload))), 1))
}

func withKid(j map[string]any, kid string) map[string]any {
	j["kid"] = kid
	return j
}

// BK-CO39: o arquivo de confiança tem só o que é público do piso, sempre nos mesmos bytes, e um JWK com "d" ou membro
// fora da lista pública recusa tudo.
func TestPublicTrustKeepsOnlyPublic(t *testing.T) {
	root, second := newKey(t), newKey(t)
	floor := map[string]any{"roots": []any{withKid(pubJWK(root), "r1")}, "secondSigners": []any{pubJWK(second)},
		"signatureAlgs": []any{"ES256"}, "maxGraceSeconds": int64(3600), "skewSeconds": int64(10), "underAttackLoosening": "two"}
	c := &Config{Enabled: true, URL: "https://cp.example.com/v1/bundle", CertFile: "/etc/possessio/sync/gate.crt",
		KeyFile: "/etc/possessio/sync/gate.key", ServerCAFile: "/etc/possessio/sync/ca.pem", StateDir: "/var/lib/possessio-sync", Floor: floor}
	text, err := PublicTrust(c, "acme")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := PublicTrust(c, "acme")
	if again != text {
		t.Fatal("o mesmo piso deu bytes diferentes")
	}
	m, err := jsonstrict.ParseObject(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 4 || m["org"] != "acme" {
		t.Fatalf("membros: %s", text)
	}
	for _, bad := range []string{"cp.example.com", "gate.crt", "gate.key", "ca.pem", "possessio-sync", "maxGrace", "skew", "underAttack", `"d"`} {
		if strings.Contains(text, bad) {
			t.Errorf("o arquivo público leva %q: %s", bad, text)
		}
	}
	fl, err := TrustFromJSON(text)
	if err != nil {
		t.Fatal(err)
	}
	if fl.Org != "acme" || len(fl.roots) != 1 || len(fl.second) != 1 || !fl.algs[AlgES256] || fl.algs[AlgES384] {
		t.Fatalf("piso lido: %+v", fl)
	}
	for name, mutate := range map[string]func(){
		"d na raiz": func() {
			floor["roots"] = []any{withKid(pubJWK(root), "r1")}
			floor["roots"].([]any)[0].(map[string]any)["d"] = "AAAA"
		},
		"d na segunda parte": func() { floor["secondSigners"] = []any{map[string]any{"kty": "EC", "crv": "P-256", "d": "AAAA"}} },
		"membro desconhecido": func() {
			floor["secondSigners"] = []any{withKid(pubJWK(second), "s"), map[string]any{"kty": "EC", "use": "sig"}}
		},
	} {
		saved := map[string]any{"roots": floor["roots"], "secondSigners": floor["secondSigners"]}
		mutate()
		if _, err := PublicTrust(c, "acme"); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("%s: %v", name, err)
		}
		floor["roots"], floor["secondSigners"] = saved["roots"], saved["secondSigners"]
	}
	if _, err := PublicTrust(c, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := PublicTrust(&Config{Enabled: false, Floor: floor}, "acme"); err == nil {
		t.Error("sync desligado exportou um piso")
	}
	if _, err := PublicTrust(c, "não é org"); err == nil {
		t.Error("org fora da regra aceita")
	}
}

func TestTrustFromJSONIsStrict(t *testing.T) {
	jwk := canon(t, pubJWK(newKey(t)))
	good := `{"org":"acme","roots":[` + jwk + `]}`
	if _, err := TrustFromJSON(good); err != nil {
		t.Fatal(err)
	}
	withD := `{"org":"acme","roots":[` + strings.TrimSuffix(jwk, "}") + `,"d":"AAAA"}]}`
	if _, err := TrustFromJSON(withD); !errors.Is(err, ErrPrivateKey) {
		t.Errorf("d aceito: %v", err)
	}
	for name, text := range map[string]string{
		"membro a mais":     `{"org":"acme","roots":[` + jwk + `],"url":"https://cp.example.com"}`,
		"sem org":           `{"roots":[` + jwk + `]}`,
		"sem raiz":          `{"org":"acme","roots":[]}`,
		"org fora da regra": `{"org":"a b","roots":[` + jwk + `]}`,
		"grande demais":     good + strings.Repeat(" ", MaxTrustBytes),
	} {
		if _, err := TrustFromJSON(text); err == nil {
			t.Errorf("%s: aceito", name)
		}
	}
}

// BK-CO39: VerifySignatures dá o mesmo veredito das etapas de assinatura do gate.
func TestVerifySignatures(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	root, other := newKey(t), newKey(t)
	fl, err := TrustFromJSON(`{"org":"acme","roots":[` + canon(t, pubJWK(root)) + `]}`)
	if err != nil {
		t.Fatal(err)
	}
	good := signBundle(t, trustPayload(now, 7), tsigner{key: root, role: "control"})
	if r := VerifySignatures(good, fl, now); r != "" {
		t.Fatalf("assinatura boa recusada: %s", r)
	}
	if r := VerifySignatures(good, fl, now.Add(48*time.Hour)); r != "" {
		t.Errorf("vencido não é assinatura ruim: %s", r)
	}
	if r := VerifySignatures(withPayload(t, good, trustPayload(now, 8)), fl, now); r != "bundle.SIGNATURE" {
		t.Errorf("adulterado: %q", r)
	}
	if r := VerifySignatures(signBundle(t, trustPayload(now, 7), tsigner{key: other, role: "control"}), fl, now); r != "bundle.UNTRUSTED" {
		t.Errorf("outra raiz: %q", r)
	}
	if r := VerifySignatures(signBundle(t, trustPayload(now, 7)), fl, now); r == "" {
		t.Error("sem assinatura conferiu")
	}
	p := trustPayload(now, 7)
	p["org"] = "other"
	if r := VerifySignatures(signBundle(t, p, tsigner{key: root, role: "control"}), fl, now); r != "bundle.ORG_MISMATCH" {
		t.Errorf("outra org: %q", r)
	}
	if r := VerifySignatures(good, nil, now); r == "" {
		t.Error("sem piso conferiu")
	}
}

// trustFile is the public trust file of a floor with these roots and second signers, through PublicTrust and back
// through TrustFromJSON, as the console reads it.
func trustFile(t *testing.T, roots, second []asigner, algs []any) *Floor {
	t.Helper()
	floor := map[string]any{}
	var r, s []any
	for _, x := range roots {
		r = append(r, x.jwk)
	}
	for _, x := range second {
		s = append(s, x.jwk)
	}
	floor["roots"] = r
	if s != nil {
		floor["secondSigners"] = s
	}
	if algs != nil {
		floor["signatureAlgs"] = algs
	}
	text, err := PublicTrust(&Config{Enabled: true, Floor: floor}, "acme")
	if err != nil {
		t.Fatal(err)
	}
	fl, err := TrustFromJSON(text)
	if err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	return fl
}

// BK-CO39: the console's check covers what the gate accepts beyond a plain ES256 root: P-384 keys (ES384) and a
// control key delegated by the pinned root, with the delegation's own window and algorithm still enforced.
func TestVerifySignaturesES384AndDelegation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	root, _ := ecSigner(t, elliptic.P384(), "control")
	second, _ := ecSigner(t, elliptic.P384(), "local")
	fl := trustFile(t, []asigner{root}, []asigner{second}, nil)
	if r := VerifySignatures(signAlgBundle(t, trustPayload(now, 7), root), fl, now); r != "" {
		t.Errorf("ES384 root: %q", r)
	}
	if r := VerifySignatures(signAlgBundle(t, trustPayload(now, 7), root, second), fl, now); r != "" {
		t.Errorf("ES384 root and ES384 second signer: %q", r)
	}
	// alg do cabeçalho trocado para ES256 com chave P-384: o gate recusa, a console também
	bad := root
	bad.alg = AlgES256
	if r := VerifySignatures(signAlgBundle(t, trustPayload(now, 7), bad), fl, now); r == "" {
		t.Error("ES256 header on a P-384 key verified")
	}

	leaf, _ := ecSigner(t, elliptic.P384(), "control")
	leaf.dlg = delegate(t, root, leaf.jwk, now)
	signed := signAlgBundle(t, trustPayload(now, 7), leaf)
	if r := VerifySignatures(signed, fl, now); r != "" {
		t.Errorf("delegated ES384 key: %q", r)
	}
	// a delegação vale uma hora: fora dela a chave delegada não é da raiz, mesmo sem o corte do bundle vencido
	if r := VerifySignatures(signed, fl, now.Add(3*time.Hour)); r != "bundle.UNTRUSTED" {
		t.Errorf("delegation past its exp: %q", r)
	}
	// delegação cujo cabeçalho diz ES256 sob a raiz P-384 (assinatura certa, alg trocado)
	h := b64u.EncodeToString([]byte(canon(t, map[string]any{"alg": AlgES256, "kid": kidOf(t, root.jwk), "typ": "possessio-cp-dlg+jwt"})))
	pl := b64u.EncodeToString([]byte(canon(t, map[string]any{"exp": now.Add(time.Hour).Unix(), "jwk": leaf.jwk, "nbf": now.Add(-time.Hour).Unix(), "org": "acme"})))
	relabeled := leaf
	relabeled.dlg = h + "." + pl + "." + b64u.EncodeToString(root.sign(h+"."+pl))
	if r := VerifySignatures(signAlgBundle(t, trustPayload(now, 7), relabeled), fl, now); r != "bundle.UNTRUSTED" {
		t.Errorf("delegation header alg ES256 under a P-384 root: %q", r)
	}
	// delegada por outra raiz, não fixada
	other, _ := ecSigner(t, elliptic.P384(), "control")
	stray := leaf
	stray.dlg = delegate(t, other, leaf.jwk, now)
	if r := VerifySignatures(signAlgBundle(t, trustPayload(now, 7), stray), fl, now); r != "bundle.UNTRUSTED" {
		t.Errorf("delegation by an unpinned root: %q", r)
	}
	// delegação de uma chave e assinatura de outra
	swapped, _ := ecSigner(t, elliptic.P384(), "control")
	swapped.dlg = leaf.dlg
	if r := VerifySignatures(signAlgBundle(t, trustPayload(now, 7), swapped), fl, now); r != "bundle.UNTRUSTED" {
		t.Errorf("delegation for another key: %q", r)
	}
	// raiz ES256 delegando a uma P-384, as duas na lista padrão
	r256, _ := ecSigner(t, elliptic.P256(), "control")
	mixed := leaf
	mixed.dlg = delegate(t, r256, leaf.jwk, now)
	if r := VerifySignatures(signAlgBundle(t, trustPayload(now, 7), mixed), trustFile(t, []asigner{r256}, nil, nil), now); r != "" {
		t.Errorf("ES256 root delegating to ES384: %q", r)
	}
	// lista do piso só ES256: a chave delegada ES384 é recusada
	if r := VerifySignatures(signAlgBundle(t, trustPayload(now, 7), mixed), trustFile(t, []asigner{r256}, nil, []any{AlgES256}), now); r == "" {
		t.Error("ES384 delegated key verified under an ES256-only list")
	}
}
