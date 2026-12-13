// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/formalobs"
	"possessiosec.com/possessio/go/internal/seeded"
)

// Ligação da política do certificado do cliente com o modelo formal (formal/PossessioFormal/Suite/EdgeCert.lean,
// acceptVerified).
//
// Cadeias de verdade, com chaves determinísticas, sorteadas com semente fixa: chave da folha (P-256, P-384, P-224,
// RSA, Ed25519), emissora (intermediária EC ou RSA da CA de aparelhos, RSA fraca, intermediária por baixo de outra,
// outra CA, autoassinada), algoritmo de assinatura, SANs, extensões, extensão crítica desconhecida, certificado
// inchado e a cadeia apresentada, com dois conjuntos de limites. As peças, em separado: o tamanho de cada DER, o que
// o parser lê de cada certificado (chave, assinatura, SANs, extensões, crítica desconhecida) e o x509.Verify contra
// o pool da CA de aparelhos com a profundidade da cadeia que ele constrói. O teste grava junto se Check aceitou.

func detECKey(tb testing.TB, c elliptic.Curve, label string) crypto.Signer {
	h := sha512.Sum512([]byte(label))
	k, err := ecdsa.ParseRawPrivateKey(c, h[:(c.Params().BitSize+7)/8])
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

// detRSAKey monta uma chave RSA com primos tirados de um gerador com semente: a mesma em toda rodada.
func detRSAKey(tb testing.TB, bits int, seed uint64) crypto.Signer {
	r := seeded.New(seed)
	prime := func(n int) *big.Int {
		buf := make([]byte, n/8)
		for {
			for i := range buf {
				buf[i] = binary.LittleEndian.AppendUint64(nil, r.Uint64())[0] // byte baixo, sem conversão
			}
			p := new(big.Int).SetBytes(buf)
			p.SetBit(p, n-1, 1)
			p.SetBit(p, n-2, 1)
			p.SetBit(p, 0, 1)
			if p.ProbablyPrime(20) {
				return p
			}
		}
	}
	for {
		p, q := prime(bits/2), prime(bits/2)
		phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
		d := new(big.Int).ModInverse(big.NewInt(65537), phi)
		if d == nil || p.Cmp(q) == 0 {
			continue
		}
		k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537}, D: d, Primes: []*big.Int{p, q}}
		k.Precompute()
		if err := k.Validate(); err != nil {
			tb.Fatal(err)
		}
		return k
	}
}

var formalSerial int64

// detIssue emite como issue, mas com relógio, série e (para ECDSA) assinatura determinísticos.
func detIssue(tb testing.TB, name string, key crypto.Signer, parent *issued, isCA bool, sig x509.SignatureAlgorithm, opts ...certOpt) *issued {
	tb.Helper()
	formalSerial++
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(formalSerial), Subject: pkix.Name{CommonName: name},
		NotBefore: certNow.Add(-time.Hour), NotAfter: certNow.Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: isCA, SignatureAlgorithm: sig,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		tpl.URIs = []*url.URL{{Scheme: "urn", Opaque: "possessio:device:" + name}}
	}
	for _, o := range opts {
		o(tpl)
	}
	parentCert, parentKey := tpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	var rnd = rand.Reader
	if _, ec := parentKey.(*ecdsa.PrivateKey); ec {
		rnd = nil // RFC 6979: o mesmo DER em toda rodada
	}
	der, err := x509.CreateCertificate(rnd, tpl, parentCert, key.Public(), parentKey)
	if err != nil {
		tb.Fatalf("%s: %v", name, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	return &issued{cert: c, der: der, key: key}
}

func detExtension(critical bool, size, id int) certOpt {
	return func(t *x509.Certificate) {
		t.ExtraExtensions = append(t.ExtraExtensions, pkix.Extension{
			Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2, id}, Critical: critical, Value: make([]byte, size)})
	}
}

func algName(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return "p256"
		case elliptic.P384():
			return "p384"
		}
	case *rsa.PublicKey:
		return "rsa:" + strconv.Itoa(k.N.BitLen())
	case ed25519.PublicKey:
		return "ed25519"
	}
	return "other"
}

func sigName(a x509.SignatureAlgorithm) string {
	switch a {
	case x509.ECDSAWithSHA256:
		return "ecdsaSha256"
	case x509.ECDSAWithSHA384:
		return "ecdsaSha384"
	case x509.SHA256WithRSA:
		return "rsaSha256"
	case x509.SHA384WithRSA:
		return "rsaSha384"
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS:
		return "rsaPssSha256"
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		return "sha1"
	case x509.MD5WithRSA:
		return "md5"
	}
	return "other"
}

func certFacts(der []byte) map[string]any {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err) // o gerador só produz certificados que o parser lê
	}
	return map[string]any{"der": len(der), "sans": len(c.DNSNames) + len(c.EmailAddresses) + len(c.IPAddresses) + len(c.URIs),
		"extensions": len(c.Extensions), "alg": algName(c), "sig": sigName(c.SignatureAlgorithm),
		"unknownCritical": len(c.UnhandledCriticalExtensions) > 0}
}

func TestClientCertFormalModel(t *testing.T) {
	root := detIssue(t, "device-root", detECKey(t, elliptic.P256(), "root"), nil, true, x509.ECDSAWithSHA256)
	inter := detIssue(t, "device-intermediate", detECKey(t, elliptic.P256(), "inter"), root, true, x509.ECDSAWithSHA256)
	rsaInter := detIssue(t, "device-rsa-intermediate", detRSAKey(t, 2048, 1), root, true, x509.ECDSAWithSHA384)
	weakInter := detIssue(t, "device-rsa1024-intermediate", detRSAKey(t, 1024, 2), root, true, x509.ECDSAWithSHA256)
	deepInter := detIssue(t, "device-deep-intermediate", detECKey(t, elliptic.P256(), "deep"), inter, true, x509.ECDSAWithSHA256)
	foreignRoot := detIssue(t, "foreign-root", detECKey(t, elliptic.P256(), "foreign-root"), nil, true, x509.ECDSAWithSHA256)
	foreign := detIssue(t, "foreign-intermediate", detECKey(t, elliptic.P256(), "foreign"), foreignRoot, true, x509.ECDSAWithSHA256)
	// Intermediárias infladas (válidas, da CA de aparelhos) para somar DER na cadeia apresentada.
	var fat []*issued
	for i, pad := range []int{3500, 3600, 3700, 3800} {
		fat = append(fat, detIssue(t, "device-fat-"+strconv.Itoa(i), detECKey(t, elliptic.P256(), "fat"+strconv.Itoa(i)), root, true,
			x509.ECDSAWithSHA256, detExtension(false, pad, 900+i)))
	}
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	pool.AddCert(inter.cert)
	limitSets := []struct {
		name string
		l    CertLimits
	}{
		{"padrao", DefaultCertLimits},
		{"outro", CertLimits{MaxCertDER: 4096, MaxChainDER: 8192, MaxDepth: 3, MaxSANs: 4, MaxExtensions: 12}},
	}
	leafKeys := []struct {
		name string
		key  crypto.Signer
	}{
		{"p256", detECKey(t, elliptic.P256(), "leaf")}, {"p256", detECKey(t, elliptic.P256(), "leaf")},
		{"p256", detECKey(t, elliptic.P256(), "leaf2")}, {"p384", detECKey(t, elliptic.P384(), "leaf2")},
		{"p384", detECKey(t, elliptic.P384(), "leaf")}, {"p224", detECKey(t, elliptic.P224(), "leaf")},
		{"rsa2048", detRSAKey(t, 2048, 3)}, {"ed25519", ed25519.NewKeyFromSeed(make([]byte, 32))},
	}
	issuers := []*issued{inter, inter, inter, inter, inter, rsaInter, weakInter, deepInter, foreign, nil}
	rng := seeded.New(20261209)
	var lines []formalobs.Line
	for i := 0; i < 1500; i++ {
		lk := leafKeys[rng.IntN(len(leafKeys))]
		parent := issuers[rng.IntN(len(issuers))]
		var sig x509.SignatureAlgorithm
		switch k := issuerKey(parent, lk.key).(type) {
		case *rsa.PrivateKey:
			sig = []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA256WithRSAPSS, x509.SHA1WithRSA, x509.SHA512WithRSA}[rng.IntN(6)]
		case ed25519.PrivateKey:
			sig = x509.PureEd25519
		default:
			_ = k
			sig = []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512}[rng.IntN(4)]
		}
		var opts []certOpt
		if n := []int{0, 0, 3, 7, 8}[rng.IntN(5)]; n > 0 {
			opts = append(opts, func(c *x509.Certificate) {
				for j := 0; j < n; j++ {
					c.DNSNames = append(c.DNSNames, "d"+strconv.Itoa(j)+".example.com")
				}
			})
		}
		for j, n := 0, []int{0, 0, 7, 11, 12}[rng.IntN(5)]; j < n; j++ {
			opts = append(opts, detExtension(false, 1, j))
		}
		if rng.IntN(10) == 0 {
			opts = append(opts, detExtension(true, 4, 500))
		}
		if rng.IntN(10) == 0 {
			opts = append(opts, detExtension(false, 4200, 600))
		}
		leaf := detIssue(t, fmt.Sprintf("leaf-%d", i), lk.key, parent, false, sig, opts...)
		var chain []*issued
		ls := limitSets[rng.IntN(len(limitSets))]
		switch rng.IntN(7) {
		case 6:
			// Duas infladas sem a emissora, com o limite de 8 KiB: a soma passa ou não conforme o tamanho da folha.
			a, b := rng.IntN(len(fat)), rng.IntN(len(fat))
			if a == b {
				b = (b + 1) % len(fat)
			}
			chain = []*issued{fat[a], fat[b]}
			ls = limitSets[1]
		case 0, 1:
		case 2, 3:
			if parent != nil {
				chain = []*issued{parent}
			}
		case 4:
			if parent != nil {
				chain = []*issued{parent, inter}
			}
		default:
			chain = append([]*issued{}, fat[:1+rng.IntN(len(fat))]...)
			if parent != nil {
				chain = append([]*issued{parent}, chain...)
			}
		}
		pol, err := NewClientCertPolicy(pemOf(root, inter), ls.l, func() time.Time { return certNow })
		if err != nil {
			t.Fatal(err)
		}
		// As peças: o parser em cada certificado e o x509.Verify contra o pool da CA de aparelhos.
		certs := []map[string]any{certFacts(leaf.der)}
		inters := x509.NewCertPool()
		var chainDER [][]byte
		for _, c := range chain {
			certs = append(certs, certFacts(c.der))
			inters.AddCert(c.cert)
			chainDER = append(chainDER, c.der)
		}
		verified, depth := false, 0
		if chains, err := leaf.cert.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inters, CurrentTime: certNow,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
			verified, depth = true, -1
			for _, ch := range chains {
				d := len(ch)
				if string(ch[len(ch)-1].Raw) == string(root.der) {
					d--
				}
				if depth < 0 || d < depth {
					depth = d
				}
			}
		}
		_, cerr := pol.Check(leaf.der, chainDER)
		kind := "accept"
		if cerr != nil {
			kind = "refuse"
		}
		lines = append(lines, formalobs.Line{ID: fmt.Sprintf("cert-%04d", i), Obs: map[string]any{
			"limits": map[string]any{"maxCertDer": ls.l.MaxCertDER, "maxChainDer": ls.l.MaxChainDER, "maxDepth": ls.l.MaxDepth,
				"maxSans": ls.l.MaxSANs, "maxExtensions": ls.l.MaxExtensions},
			"certs": certs, "verified": verified, "verifiedDepth": depth,
		}, Code: map[string]any{"kind": kind, "reason": reasonOf(cerr)}})
	}
	formalobs.Check(t, 2, "client-cert-observations.json", "go/server/formal_model_test.go (TestClientCertFormalModel)", lines, 1000)
}

// issuerKey é a chave que assina a folha: a da emissora, ou a própria numa autoassinada.
func issuerKey(parent *issued, own crypto.Signer) crypto.Signer {
	if parent == nil {
		return own
	}
	return parent.key
}
