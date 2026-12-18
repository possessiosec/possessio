// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// RFC 9440 é a fonte padrão do certificado (S-0062, BK-OS01..OS03): a mesma política do XFCC (BK-EX10..EX16), lida
// do Client-Cert e do Client-Cert-Chain, e só da fonte configurada.

func sf(d *devCert) string { return server.FormatClientCert(d.der) }

func rfcEval(cfg *Config, edge bool, headers map[string][]string) *eval {
	return &eval{cfg: cfg, req: &CheckRequest{EdgeCaller: edge, Headers: headers}}
}

// BK-OS03, BK-OS04; ST-862, ST-863, ST-864, ST-866.
func TestGateRFC9440Policy(t *testing.T) {
	root := devIssue(t, "root", ec(t), nil, true)
	inter := devIssue(t, "inter", ec(t), root, true)
	foreignRoot := devIssue(t, "foreign-root", ec(t), nil, true)
	onlyRoot, err := server.NewClientCertPolicy([]byte(pemText(root)), server.DefaultCertLimits, func() time.Time { return devNow })
	if err != nil {
		t.Fatal(err)
	}
	good := devIssue(t, "good", ec(t), inter, false)
	g := &Gate{}
	g.SetClientCertPolicy(onlyRoot)
	lab := &Gate{}
	def := &Config{CertificateSource: CertSourceRFC9440}
	cases := []struct {
		name    string
		g       *Gate
		cfg     *Config
		edge    bool
		headers map[string][]string
		reason  string
		x5t     bool
	}{
		{"folha e intermediária na cadeia", g, def, true, map[string][]string{"client-cert": {sf(good)}, "client-cert-chain": {sf(inter)}}, "", true},
		{"espaços opcionais nas pontas", g, def, true, map[string][]string{"client-cert": {" " + sf(good) + "\t"}, "client-cert-chain": {" " + sf(inter) + " "}}, "", true},
		{"sem intermediária com só a raiz", g, def, true, map[string][]string{"client-cert": {sf(good)}}, "cert.UNTRUSTED", false},
		{"outra CA", g, def, true, map[string][]string{"client-cert": {sf(devIssue(t, "foreign", ec(t), foreignRoot, false))}}, "cert.UNTRUSTED", false},
		{"laboratório só pela forma", lab, def, true, map[string][]string{"client-cert": {sf(good)}}, "", true},
		{"cadeia sem folha", g, def, true, map[string][]string{"client-cert-chain": {sf(inter)}}, "cert.MALFORMED", false},
		{"duas linhas de Client-Cert", g, def, true, map[string][]string{"client-cert": {sf(good), sf(good)}}, "cert.XFCC_MULTIPLE", false},
		{"sem dois-pontos", g, def, true, map[string][]string{"client-cert": {base64.StdEncoding.EncodeToString(good.der)}}, "cert.MALFORMED", false},
		{"base64 sem preenchimento", g, def, true, map[string][]string{"client-cert": {":QQ:"}}, "cert.MALFORMED", false},
		{"parâmetro", g, def, true, map[string][]string{"client-cert": {sf(good) + ";a=1"}}, "cert.MALFORMED", false},
		{"texto acima de 6 KiB", g, def, true, map[string][]string{"client-cert": {":" + strings.Repeat("A", server.MaxCertB64+4) + ":"}}, "cert.TOO_LARGE", false},
		{"cadeia acima de 24 KiB", g, def, true, map[string][]string{"client-cert": {sf(good)}, "client-cert-chain": {strings.Repeat("A", server.MaxChainB64+1)}}, "cert.TOO_LARGE", false},
		{"cadeia com membro vazio", g, def, true, map[string][]string{"client-cert": {sf(good)}, "client-cert-chain": {sf(inter) + ", "}}, "cert.MALFORMED", false},
		{"chamador que não é borda", g, def, false, map[string][]string{"client-cert": {sf(good)}, "client-cert-chain": {sf(inter)}}, "", false},
		{"fonte padrão ignora o XFCC", g, def, true, map[string][]string{xfccHeader: {xfccOf(good, inter)}}, "", false},
		{"fonte xfcc ignora o Client-Cert", g, &Config{CertificateSource: CertSourceXFCC}, true, map[string][]string{"client-cert": {sf(good)}, "client-cert-chain": {sf(inter)}}, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := rfcEval(c.cfg, c.edge, c.headers)
			c.g.certificate(e)
			if e.failure != c.reason {
				t.Fatalf("motivo %q, esperado %q", e.failure, c.reason)
			}
			if c.x5t != (e.x5t != nil) || (c.x5t && *e.x5t != server.X5tS256(good.der)) {
				t.Fatalf("x5t %v, esperado presente=%t", e.x5t, c.x5t)
			}
		})
	}
}

// Só a fonte configurada chega ao backend, e nada dela quando o chamador não é a borda (BK-OS03).
// BK-OS02, BK-OS05; ST-860, ST-861.
func TestGateCertificateHeadersRemoved(t *testing.T) {
	all := []string{"client-cert", "client-cert-chain", xfccHeader, "x-client-cert"}
	cases := []struct {
		cfg  Config
		edge bool
		keep []string
	}{
		{Config{CertificateSource: CertSourceRFC9440}, true, []string{"client-cert", "client-cert-chain"}},
		{Config{CertificateSource: CertSourceXFCC}, true, []string{xfccHeader}},
		{Config{CertificateSource: CertSourceHeader, CertificateHeader: "x-client-cert"}, true, []string{"x-client-cert"}},
		{Config{CertificateSource: CertSourceRFC9440}, false, nil},
		{Config{CertificateSource: CertSourceXFCC}, false, nil},
		{Config{CertificateSource: CertSourceHeader, CertificateHeader: "x-client-cert"}, false, nil},
	}
	g := &Gate{}
	for _, c := range cases {
		cfg := c.cfg
		e := &eval{cfg: &cfg, req: &CheckRequest{EdgeCaller: c.edge, Headers: map[string][]string{}}}
		g.identityHeaders(e)
		removed := map[string]bool{}
		for _, h := range e.remove {
			removed[h] = true
		}
		kept := map[string]bool{}
		for _, h := range c.keep {
			kept[h] = true
		}
		for _, h := range all {
			if h == "x-client-cert" && cfg.CertificateHeader == "" {
				continue
			}
			if removed[h] == kept[h] {
				t.Errorf("%s edge=%t: %s removido=%t", cfg.CertificateSource, c.edge, h, removed[h])
			}
		}
	}
}

// BK-OS01; ST-861.
func TestConfigCertificateSource(t *testing.T) {
	cases := []struct {
		cfg  Config
		want string
		err  bool
	}{
		{Config{}, CertSourceRFC9440, false},
		{Config{XfccBy: "spiffe://e"}, CertSourceXFCC, false},
		{Config{CertificateHeader: "x-client-cert"}, CertSourceHeader, false},
		{Config{XfccBy: "a", CertificateHeader: "x-client-cert"}, "", true},
		{Config{CertificateSource: "rfc9440", XfccBy: "a"}, "", true},
		{Config{CertificateSource: "xfcc", CertificateHeader: "x-client-cert"}, "", true},
		{Config{CertificateSource: "header"}, "", true},
		{Config{CertificateSource: "header", CertificateHeader: "client-cert-chain"}, "", true},
		{Config{CertificateSource: "header", CertificateHeader: "x-possessio-cert"}, "", true},
		{Config{CertificateSource: "cf"}, "", true},
	}
	for _, c := range cases {
		cfg := c.cfg
		err := cfg.certificateSource()
		if (err != nil) != c.err || (!c.err && cfg.CertificateSource != c.want) {
			t.Errorf("%+v: fonte %q erro %v", c.cfg, cfg.CertificateSource, err)
		}
	}
}

// FuzzGateClientCert: Client-Cert e Client-Cert-Chain sorteados pelo passo 3 do gate, com a CA de aparelhos.
// Recusa nunca deixa x5t; x5t só sai de um Client-Cert que a leitura estrita aceita.
// BK-OS03; ST-862.
func FuzzGateClientCert(f *testing.F) {
	caPEM, err := os.ReadFile(filepath.Join("..", "server", "testdata", "fuzz-device-ca.pem"))
	if err != nil {
		f.Fatal(err)
	}
	pol, err := server.NewClientCertPolicy(caPEM, server.DefaultCertLimits,
		func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		f.Fatal(err)
	}
	g := &Gate{}
	g.SetClientCertPolicy(pol)
	f.Add(":AAAA:", "")
	f.Add(":MIIB:", ":MIIB:, :AA==:")
	f.Add("", ":AAAA:")
	f.Fuzz(func(t *testing.T, leaf, chain string) {
		h := map[string][]string{}
		if leaf != "" {
			h["client-cert"] = []string{leaf}
		}
		if chain != "" {
			h["client-cert-chain"] = []string{chain}
		}
		e := rfcEval(&Config{CertificateSource: CertSourceRFC9440}, true, h)
		g.certificate(e)
		if e.failure != "" && e.x5t != nil {
			t.Fatalf("recusa %s com x5t preenchido", e.failure)
		}
		if e.x5t != nil {
			der, err := server.ParseClientCert([]string{leaf})
			if err != nil || *e.x5t != server.X5tS256(der) {
				t.Fatalf("x5t de um Client-Cert que a leitura estrita recusa: %q", leaf)
			}
		}
		if leaf == "" && chain != "" && e.failure == "" {
			t.Fatal("cadeia sem folha passou")
		}
	})
}
