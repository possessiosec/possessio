// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/der"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/pki"
)

// Vetores de referência (testdata/reference-vectors.json). As entradas (chaves, certificados, CRLs, CSRs) vêm do
// arquivo; as saídas têm de ser iguais às esperadas, byte a byte onde a saída é canônica (tbsCertList, fragmento do
// ca.json, JWK, PEM).

// Casos em que a PKI é mais estrita que os vetores, cada um coberto por um teste próprio.
var deliberate = map[string]string{
	// o CN do subject é comparado exatamente, com caixa
	"device.subjectUpperCase": "SUBJECT",
	// o DER é lido estrito: comprimento não mínimo é recusado
	"csr.nonMinimalLength": "refused",
}

type reference struct {
	t       *testing.T
	file    map[string]any
	keys    map[string]any
	certs   map[string]any
	blobs   map[string]any
	outputs map[string]any
}

func loadReference(t *testing.T) *reference {
	t.Helper()
	b, err := os.ReadFile("testdata/reference-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		t.Fatal(err)
	}
	in := f["inputs"].(map[string]any)
	return &reference{t, f, in["keys"].(map[string]any), in["certs"].(map[string]any), in["blobs"].(map[string]any), f["outputs"].(map[string]any)}
}

func b64(t *testing.T, s any) []byte {
	b, err := base64.StdEncoding.DecodeString(s.(string))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (o *reference) blob(name string) []byte { return b64(o.t, o.blobs[name]) }

func (o *reference) cert(name string) *x509.Certificate {
	var raw []byte
	if strings.HasPrefix(name, "device.") {
		raw = o.blob(name)
	} else {
		raw = b64(o.t, o.certs[name])
	}
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		o.t.Fatalf("%s: %v", name, err)
	}
	return c
}

func (o *reference) key(name string) crypto.Signer {
	k, err := x509.ParsePKCS8PrivateKey(b64(o.t, o.keys[name]))
	if err != nil {
		o.t.Fatal(err)
	}
	return k.(crypto.Signer)
}

func ts(t *testing.T, s any) time.Time {
	v, err := time.Parse(time.RFC3339Nano, s.(string))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func list(v any) []any { return v.([]any) }

func strs(v any) []string {
	var out []string
	for _, x := range list(v) {
		out = append(out, x.(string))
	}
	return out
}

func findingStrings(fs []pki.Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, string(f.Severity)+":"+f.Code)
	}
	return out
}

func TestOracleCRL(t *testing.T) {
	o := loadReference(t)
	for _, raw := range list(o.outputs["crl"]) {
		c := raw.(map[string]any)
		name := c["name"].(string)
		signer := c["signer"].(string)
		var s pki.CryptoCaSigner
		if signer == "current+next" {
			s = pki.CryptoCaSigner{Cert: o.cert("current"), Key: o.key("next")}
		} else {
			s = pki.CryptoCaSigner{Cert: o.cert(signer), Key: o.key(signer)}
		}
		alg, err := pki.ParseSignatureAlgorithm(c["algorithm"].(string))
		if err != nil {
			t.Fatal(err)
		}
		s.Alg = alg
		var entries []pki.RevokedEntry
		for _, e := range list(c["entries"]) {
			m := e.(map[string]any)
			serial, _ := new(big.Int).SetString(m["serial"].(string), 10)
			r, err := pki.ParseRevocationReason(m["reason"].(string))
			if err != nil {
				t.Fatal(err)
			}
			re := pki.RevokedEntry{Serial: serial, RevokedAt: ts(t, m["revokedAt"]), Reason: r}
			if m["notAfter"] != nil {
				na := ts(t, m["notAfter"])
				re.NotAfter = &na
			}
			entries = append(entries, re)
		}
		number, _ := new(big.Int).SetString(c["number"].(string), 10)
		out, err := pki.BuildCRL(s, number, ts(t, c["thisUpdate"]), ts(t, c["nextUpdate"]), entries)
		switch c["error"] {
		case "invalid":
			if !errors.Is(err, pki.ErrInvalidCRL) {
				t.Errorf("%s: esperava recusa, veio %v", name, err)
			}
			continue
		case "signature":
			if !errors.Is(err, pki.ErrCRLSignature) {
				t.Errorf("%s: esperava erro de assinatura, veio %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		top, _ := der.Read(out)
		parts, _ := top.Children()
		if got := hex.EncodeToString(parts[0].Encoded); got != c["tbs"] {
			t.Errorf("%s: tbsCertList difere do vetor\n obtido   %s\n esperado %s", name, got, c["tbs"])
		}
		l, err := x509.ParseRevocationList(out)
		if err != nil || s.Cert.CheckSignature(l.SignatureAlgorithm, l.RawTBSRevocationList, l.Signature) != nil {
			t.Errorf("%s: CRL do Go não confere: %v", name, err)
		}
	}
}

func TestOracleCRLCheck(t *testing.T) {
	o := loadReference(t)
	for _, raw := range list(o.outputs["crlCheck"]) {
		c := raw.(map[string]any)
		var tr []*x509.Certificate
		for _, n := range strs(c["trusted"]) {
			tr = append(tr, o.cert(n))
		}
		got := findingStrings(pki.InspectCRL(o.blob(c["crl"].(string)), tr, ts(t, c["now"])))
		if want := strs(c["findings"]); !slices.Equal(got, append([]string{}, want...)) {
			t.Errorf("%s @%s: obtido %v esperado %v", c["crl"], c["now"], got, want)
		}
	}
}

func TestOracleDeviceProfile(t *testing.T) {
	o := loadReference(t)
	p := o.outputs["profile"].(map[string]any)
	prof := pki.DefaultDeviceProfile()
	if int64(prof.MaxLifetime()/time.Second) != p["maxLifetimeSeconds"].(int64) {
		t.Error("maxLifetime")
	}
	for _, raw := range list(p["deviceIds"]) {
		c := list(raw)
		if pki.IsValidDeviceID(c[0].(string)) != c[1].(bool) {
			t.Errorf("device_id %q", c[0])
		}
	}
	for _, raw := range list(p["namespaces"]) {
		c := list(raw)
		_, err := pki.NewDeviceProfile(c[0].(string), 30*24*time.Hour, 0.1, nil)
		if (err == nil) != c[1].(bool) {
			t.Errorf("namespace %q", c[0])
		}
	}
	devicePub := o.blob("devicePublic")
	for _, raw := range list(p["check"]) {
		c := raw.(map[string]any)
		name := c["cert"].(string)
		cert := o.cert(name)
		codes := []string{}
		for _, f := range prof.Check(cert, c["deviceId"].(string), devicePub, o.cert(c["issuer"].(string)), ts(t, c["now"])) {
			codes = append(codes, f.Code)
		}
		slices.Sort(codes)
		want := strs(c["codes"])
		if want == nil {
			want = []string{}
		}
		id, ok := prof.DeviceIDOf(cert)
		wantID, _ := c["deviceIdOf"].(string)
		if d, diff := deliberate[name]; diff {
			if !slices.Contains(codes, d) || ok {
				t.Errorf("%s: diferença deliberada %s não vale: %v %v", name, d, codes, id)
			}
			continue
		}
		if !slices.Equal(codes, want) {
			t.Errorf("%s/%s: obtido %v esperado %v", name, c["deviceId"], codes, want)
		}
		if ok != (wantID != "") || id != wantID {
			t.Errorf("%s: deviceIdOf obtido %q esperado %q", name, id, wantID)
		}
	}
	for _, raw := range list(p["validity"]) {
		c := raw.(map[string]any)
		v, err := prof.Validity(ts(t, c["now"]), o.cert(c["issuer"].(string)), fixedRandomFor(c["random"]))
		if c["error"] != nil {
			if !errors.Is(err, pki.ErrIssuerExpiresTooSoon) {
				t.Errorf("%v: esperava recusa, veio %v", c, err)
			}
			continue
		}
		if err != nil || !v.NotBefore.Equal(ts(t, c["notBefore"])) || !v.NotAfter.Equal(ts(t, c["notAfter"])) {
			t.Errorf("%v: go %v %v", c, v, err)
		}
	}
}

type fixedFloat float64

func (f fixedFloat) Float64() float64 { return float64(f) }

func fixedRandomFor(v any) fixedFloat {
	switch x := v.(type) {
	case float64:
		return fixedFloat(x)
	case int64:
		return fixedFloat(float64(x))
	}
	panic("random")
}

func TestOracleCSR(t *testing.T) {
	o := loadReference(t)
	for _, raw := range list(o.outputs["csr"]) {
		c := raw.(map[string]any)
		name := c["csr"].(string)
		got, err := pki.ParseCSR(o.blob(name))
		if deliberate[name] == "refused" {
			if err == nil {
				t.Errorf("%s: o Go precisa recusar", name)
			}
			continue
		}
		if (err == nil) != c["ok"].(bool) {
			t.Errorf("%s: obtido %v esperado %v", name, err, c["ok"])
			continue
		}
		if err != nil {
			continue
		}
		if base64.StdEncoding.EncodeToString(got.Subject) != c["subject"] || base64.StdEncoding.EncodeToString(got.SPKI) != c["publicKey"] ||
			got.PEM() != c["pem"] {
			t.Errorf("%s: campos diferem", name)
		}
	}
}

func TestOracleStepCA(t *testing.T) {
	o := loadReference(t)
	s := o.outputs["stepCa"].(map[string]any)
	pub, err := x509.ParsePKIXPublicKey(o.blob("provisionerPublic"))
	if err != nil {
		t.Fatal(err)
	}
	k := pub.(*ecdsa.PublicKey)
	if pki.Thumbprint(k) != s["thumbprint"] || pki.JWK(k) != s["jwk"] || pki.StepCaTemplate != s["template"] {
		t.Errorf("thumbprint/jwk/template")
	}
	if got := pki.CaJSONFragment(k, pki.DefaultDeviceProfile()); got != s["fragment"] {
		t.Errorf("fragmento do ca.json difere\n obtido   %s\n esperado %s", got, s["fragment"])
	}
	for _, raw := range list(s["goDurations"]) {
		c := list(raw)
		if got := pki.GoDuration(time.Duration(c[0].(int64)) * time.Second); got != c[1] {
			t.Errorf("%v: %s", c, got)
		}
	}
	for _, raw := range list(s["rawSignature"]) {
		c := list(raw)
		in, _ := hex.DecodeString(c[0].(string))
		got, err := pki.RawSignature(in)
		if err != nil || hex.EncodeToString(got) != c[1] {
			t.Errorf("%v: %x %v", c, got, err)
		}
	}
}

func TestOracleOverlap(t *testing.T) {
	o := loadReference(t)
	for _, raw := range list(o.outputs["overlap"]) {
		c := raw.(map[string]any)
		var tr []pki.TrustedIntermediate
		for _, x := range list(c["trusted"]) {
			p := list(x)
			tr = append(tr, pki.TrustedIntermediate{Certificate: o.cert(p[0].(string)), TrustedSince: ts(t, p[1])})
		}
		got := findingStrings(pki.CheckOverlap(tr, o.cert(c["issuing"].(string)), time.Duration(c["lifetimeSeconds"].(int64))*time.Second, ts(t, c["now"])))
		if want := strs(c["findings"]); !slices.Equal(got, append([]string{}, want...)) {
			t.Errorf("%s: obtido %v esperado %v", c["name"], got, want)
		}
	}
}

func TestOracleInventoryAndRevocationWindow(t *testing.T) {
	o := loadReference(t)
	inv := o.outputs["inventory"].(map[string]any)
	var items []pki.Item
	for _, raw := range list(inv["items"]) {
		c := list(raw)
		items = append(items, pki.Item{ID: c[0].(string), Kind: c[1].(string), Owner: c[2].(string), NotAfter: ts(t, c[3])})
	}
	var got []string
	for _, a := range (pki.Inventory{Items: items}).Alarms(ts(t, inv["now"])) {
		got = append(got, a.ItemID+"|"+string(a.Level)+"|"+a.Code+"|"+big.NewInt(a.DaysLeft).String())
	}
	var want []string
	for _, raw := range list(inv["alarms"]) {
		c := list(raw)
		want = append(want, c[0].(string)+"|"+c[1].(string)+"|"+c[2].(string)+"|"+big.NewInt(c[3].(int64)).String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("alarmes\n obtido   %v\n esperado %v", got, want)
	}
	for _, raw := range list(o.outputs["revocationWindow"]) {
		c := raw.(map[string]any)
		sec := func(k string) time.Duration { return time.Duration(c[k].(int64)) * time.Second }
		w := pki.RevocationWindow{RegistryCacheTTL: sec("cacheTtl"), CRLPublishInterval: sec("publish"), EdgeRefreshInterval: sec("edgeRefresh")}
		if w.Binding() != sec("binding") || w.Handshake() != sec("handshake") || !slices.Equal(findingStrings(w.Findings()), append([]string{}, strs(c["findings"])...)) {
			t.Errorf("%v", c)
		}
	}
}
