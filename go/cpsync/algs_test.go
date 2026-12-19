// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/server"
)

// Algoritmos do bundle (S-0064, BK-CA08, ST-908, ST-909, ST-910): ES384 ao lado de ES256, a composta ML-DSA-65 + Ed25519 só
// pela lista do piso, e o alg do cabeçalho preso ao tipo da chave.

type asigner struct {
	alg  string // alg posto no cabeçalho
	jwk  map[string]any
	sign func(input string) []byte
	role string
	dlg  string
}

func ecSigner(t testing.TB, crv elliptic.Curve, role string) (asigner, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(crv, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	size, alg, name := 32, AlgES256, "P-256"
	if crv == elliptic.P384() {
		size, alg, name = 48, AlgES384, "P-384"
	}
	x, y := make([]byte, size), make([]byte, size)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	jwk := map[string]any{"kty": "EC", "crv": name, "x": b64u.EncodeToString(x), "y": b64u.EncodeToString(y)}
	sign := func(input string) []byte {
		var d []byte
		if size == 48 {
			h := sha512.Sum384([]byte(input))
			d = h[:]
		} else {
			h := sha256.Sum256([]byte(input))
			d = h[:]
		}
		r, s, err := ecdsa.Sign(rand.Reader, k, d)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out
	}
	return asigner{alg: alg, jwk: jwk, sign: sign, role: role}, k
}

func hybridSigner(t testing.TB, role string) asigner {
	t.Helper()
	k, err := pqc.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]any{"kty": "AKP", "alg": AlgHybrid, "pub": b64u.EncodeToString(k.Public().Bytes())}
	sign := func(input string) []byte {
		s, err := k.Sign([]byte(input), hybridContext)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return asigner{alg: AlgHybrid, jwk: jwk, sign: sign, role: role}
}

func kidOf(t testing.TB, jwk map[string]any) string {
	t.Helper()
	k, err := server.Thumbprint(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func signAlgBundle(t testing.TB, payload map[string]any, signers ...asigner) []byte {
	t.Helper()
	p := b64u.EncodeToString([]byte(canon(t, payload)))
	out := `{"payload":"` + p + `","signatures":[`
	for i, s := range signers {
		h := map[string]any{"alg": s.alg, "typ": "possessio-cp+jws", "role": s.role, "kid": kidOf(t, s.jwk), "jwk": s.jwk}
		if s.dlg != "" {
			h["dlg"] = s.dlg
		}
		ph := b64u.EncodeToString([]byte(canon(t, h)))
		if i > 0 {
			out += ","
		}
		out += `{"protected":"` + ph + `","signature":"` + b64u.EncodeToString(s.sign(ph+"."+p)) + `"}`
	}
	return []byte(out + "]}")
}

// delegate emite a delegação da raiz para a chave jwk, válida em now.
func delegate(t testing.TB, root asigner, jwk map[string]any, now time.Time) string {
	t.Helper()
	h := b64u.EncodeToString([]byte(canon(t, map[string]any{"alg": root.alg, "kid": kidOf(t, root.jwk), "typ": "possessio-cp-dlg+jwt"})))
	p := b64u.EncodeToString([]byte(canon(t, map[string]any{"exp": now.Add(time.Hour).Unix(), "jwk": jwk, "nbf": now.Add(-time.Hour).Unix(), "org": "acme"})))
	return h + "." + p + "." + b64u.EncodeToString(root.sign(h+"."+p))
}

func algFloor(t testing.TB, roots, second []asigner, algs []any) (*Floor, error) {
	t.Helper()
	m := map[string]any{}
	var r, s []any
	for _, x := range roots {
		r = append(r, x.jwk)
	}
	for _, x := range second {
		s = append(s, x.jwk)
	}
	m["roots"] = r
	if s != nil {
		m["secondSigners"] = s
	}
	if algs != nil {
		m["signatureAlgs"] = algs
	}
	return FloorFromJSON(m, "acme")
}

func mustFloor(t testing.TB, roots, second []asigner, algs []any) *Floor {
	t.Helper()
	fl, err := algFloor(t, roots, second, algs)
	if err != nil {
		t.Fatal(err)
	}
	return fl
}

func algVerify(t testing.TB, fl *Floor, signers ...asigner) Decision {
	t.Helper()
	f := newFixture(t)
	raw := signAlgBundle(t, f.payload(1000, f.now.Add(-time.Hour), f.now.Add(24*time.Hour)), signers...)
	return Verify(raw, f.initial, fl, f.now)
}

func wantApply(t *testing.T, name string, d Decision) {
	t.Helper()
	if d.Kind != KindApply {
		t.Errorf("%s: %s %s, quer apply", name, d.Kind, d.Reason)
	}
}

func wantRefuse(t *testing.T, name, reason string, d Decision) {
	t.Helper()
	if d.Kind != KindRefuse || d.Reason != reason {
		t.Errorf("%s: %s %s, quer recusa %s", name, d.Kind, d.Reason, reason)
	}
}

func TestBundleES384AndES256ByDefault(t *testing.T) {
	c384, _ := ecSigner(t, elliptic.P384(), "control")
	l384, _ := ecSigner(t, elliptic.P384(), "local")
	c256, _ := ecSigner(t, elliptic.P256(), "control")
	fl := mustFloor(t, []asigner{c384, c256}, []asigner{l384}, nil)
	wantApply(t, "ES384 control", algVerify(t, fl, c384))
	wantApply(t, "ES384 control + local", algVerify(t, fl, c384, l384))
	wantApply(t, "ES256 control", algVerify(t, fl, c256))
}

func TestBundleAlgBoundToKey(t *testing.T) {
	c384, _ := ecSigner(t, elliptic.P384(), "control")
	c256, _ := ecSigner(t, elliptic.P256(), "control")
	fl := mustFloor(t, []asigner{c384, c256}, nil, nil)

	lie := c384
	lie.alg = AlgES256 // chave P-384 com cabeçalho ES256
	wantRefuse(t, "P-384 com alg ES256", "bundle.MALFORMED", algVerify(t, fl, lie))
	lie = c256
	lie.alg = AlgES384
	wantRefuse(t, "P-256 com alg ES384", "bundle.MALFORMED", algVerify(t, fl, lie))

	// assinatura de 64 bytes com a chave P-384: tamanho errado para ES384
	short := c384
	inner := c384.sign
	short.sign = func(in string) []byte { return inner(in)[:64] }
	wantRefuse(t, "ES384 com 64 bytes", "bundle.MALFORMED", algVerify(t, fl, short))

	// assinatura ES384 com o hash errado (SHA-256 sobre P-384) não confere
	_, k := ecSigner(t, elliptic.P384(), "control")
	wrong := c384
	wrong.sign = func(in string) []byte {
		h := sha256.Sum256([]byte(in))
		r, s, _ := ecdsa.Sign(rand.Reader, k, h[:])
		out := make([]byte, 96)
		r.FillBytes(out[:48])
		s.FillBytes(out[48:])
		return out
	}
	wantRefuse(t, "ES384 com SHA-256", "bundle.SIGNATURE", algVerify(t, fl, wrong))
}

// ST-910: composta feita para outro artefato (outro contexto) não confere.
func TestBundleHybridOnlyBehindFloorList(t *testing.T) {
	h := hybridSigner(t, "control")
	c384, _ := ecSigner(t, elliptic.P384(), "control")

	// sem signatureAlgs a chave composta nem entra no piso
	if _, err := algFloor(t, []asigner{h}, nil, nil); err == nil {
		t.Error("piso sem signatureAlgs aceitou raiz composta")
	}
	// com a composta na lista, o bundle composto passa
	fl := mustFloor(t, []asigner{h, c384}, nil, []any{AlgHybrid, AlgES384})
	wantApply(t, "composta", algVerify(t, fl, h))
	wantApply(t, "ES384 ao lado", algVerify(t, fl, c384))

	// assinatura composta com outro contexto não confere
	k, _ := pqc.GenerateKey()
	other := hybridSigner(t, "control")
	other.jwk = map[string]any{"kty": "AKP", "alg": AlgHybrid, "pub": b64u.EncodeToString(k.Public().Bytes())}
	other.sign = func(in string) []byte { s, _ := k.Sign([]byte(in), "possessio/outro"); return s }
	fl2 := mustFloor(t, []asigner{other}, nil, []any{AlgHybrid})
	wantRefuse(t, "contexto errado", "bundle.SIGNATURE", algVerify(t, fl2, other))

	// cabeçalho mentindo o alg da composta
	lie := h
	lie.alg = AlgES384
	wantRefuse(t, "composta com alg ES384", "bundle.MALFORMED", algVerify(t, fl, lie))
}

// ST-909: com o piso só na composta, assinatura clássica é recusada.
func TestBundleHybridOnlyListRefusesClassical(t *testing.T) {
	h := hybridSigner(t, "control")
	c384, _ := ecSigner(t, elliptic.P384(), "control")
	fl := mustFloor(t, []asigner{h}, nil, []any{AlgHybrid})
	wantApply(t, "composta", algVerify(t, fl, h))
	// a chave clássica no cabeçalho é recusada já na leitura: o piso só aceita a composta
	wantRefuse(t, "ES384 sob lista só composta", "bundle.MALFORMED", algVerify(t, fl, c384))
	// e o piso com raiz clássica sob a lista só composta é recusado
	if _, err := algFloor(t, []asigner{h, c384}, nil, []any{AlgHybrid}); err == nil {
		t.Error("piso só composta aceitou raiz ES384")
	}
}

func TestBundleES384Delegation(t *testing.T) {
	f := newFixture(t)
	root, _ := ecSigner(t, elliptic.P384(), "control")
	leaf, _ := ecSigner(t, elliptic.P384(), "control")
	leaf.dlg = delegate(t, root, leaf.jwk, f.now)
	fl := mustFloor(t, []asigner{root}, nil, nil)
	wantApply(t, "delegada ES384", algVerify(t, fl, leaf))

	// delegação cujo cabeçalho diz ES256 sob raiz P-384
	bad := leaf
	h := b64u.EncodeToString([]byte(canon(t, map[string]any{"alg": AlgES256, "kid": kidOf(t, root.jwk), "typ": "possessio-cp-dlg+jwt"})))
	p := b64u.EncodeToString([]byte(canon(t, map[string]any{"exp": f.now.Add(time.Hour).Unix(), "jwk": leaf.jwk, "nbf": f.now.Add(-time.Hour).Unix(), "org": "acme"})))
	bad.dlg = h + "." + p + "." + b64u.EncodeToString(root.sign(h+"."+p))
	wantRefuse(t, "delegação com alg trocado", "bundle.UNTRUSTED", algVerify(t, fl, bad))

	// raiz composta delegando a uma P-384
	hroot := hybridSigner(t, "control")
	leaf2, _ := ecSigner(t, elliptic.P384(), "control")
	leaf2.dlg = delegate(t, hroot, leaf2.jwk, f.now)
	fl2 := mustFloor(t, []asigner{hroot}, nil, []any{AlgHybrid, AlgES384})
	wantApply(t, "composta delega ES384", algVerify(t, fl2, leaf2))
	// a mesma delegação sob lista só composta: a chave delegada ES384 é recusada
	fl3 := mustFloor(t, []asigner{hroot}, nil, []any{AlgHybrid})
	wantRefuse(t, "delegada ES384 sob lista só composta", "bundle.MALFORMED", algVerify(t, fl3, leaf2))
}

func TestFloorSignatureAlgsList(t *testing.T) {
	c, _ := ecSigner(t, elliptic.P384(), "control")
	for name, algs := range map[string][]any{
		"vazia":        {},
		"repetida":     {AlgES384, AlgES384},
		"desconhecida": {"RS256"},
		"ML-DSA nua":   {"ML-DSA-65"},
		"não string":   {int64(1)},
	} {
		if _, err := algFloor(t, []asigner{c}, nil, algs); err == nil {
			t.Errorf("%s: piso aceito", name)
		}
	}
	if _, err := FloorFromJSON(map[string]any{"roots": []any{c.jwk}, "signatureAlgs": "ES384"}, "acme"); err == nil {
		t.Error("signatureAlgs como texto aceito")
	}
	// lista só ES384 recusa raiz P-256
	c256, _ := ecSigner(t, elliptic.P256(), "control")
	if _, err := algFloor(t, []asigner{c256}, nil, []any{AlgES384}); err == nil {
		t.Error("lista só ES384 aceitou raiz P-256")
	}
	// JWK EC com membro a mais ou P-384 não canônico
	extraJWK := map[string]any{"kty": "EC", "crv": "P-384", "x": c.jwk["x"], "y": c.jwk["y"], "use": "sig"}
	if _, err := FloorFromJSON(map[string]any{"roots": []any{extraJWK}}, "acme"); err == nil {
		t.Error("JWK com use aceito")
	}
}
