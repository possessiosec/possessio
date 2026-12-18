// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// Atualização para S-0062 de quem usa XFCC sem declarar edge.certificateSource: a fonte vira a RFC 9440, o XFCC não é
// lido e a rota mtls recusa com cert.MISSING (falha fechada, nunca passa sem certificado). O gate avisa no log uma vez,
// com o cabeçalho que chegou e a fonte em vigor. Com a fonte declarada, o mesmo pedido passa.
func TestXfccWithoutDeclaredSourceFailsClosedAndWarns(t *testing.T) {
	p := "/pay/a"
	f := newCF(t, nil, nil, cfRoute("pay", "/pay/**", "mtls"))
	load := func(edge string) {
		raw := strings.Replace(cfRaw(t, f, nil, nil, []any{cfRoute("pay", "/pay/**", "mtls")}),
			`"edge":{"certificateHeader":"x-client-cert"}`, `"edge":{`+edge+`}`, 1)
		cfg, err := ParseConfig(raw, f.now, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.g.Reload(cfg); err != nil {
			t.Fatal(err)
		}
	}
	xfcc := func() *CheckRequest {
		r := f.req(p, f.token("ES256", bindCert, 600), false, false)
		r.Headers[xfccHeader] = []string{xfccOf(f.cert)}
		return r
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	load("")
	expect(t, "XFCC sem fonte declarada", f.g.Check(xfcc()), false, "cert.MISSING")
	expect(t, "XFCC sem fonte declarada, de novo", f.g.Check(xfcc()), false, "cert.MISSING")
	out := buf.String()
	if strings.Count(out, "aviso: a borda mandou o certificado em "+xfccHeader+", mas edge.certificateSource é rfc9440") != 1 ||
		!strings.Contains(out, "declare edge.certificateSource") {
		t.Errorf("aviso no log (uma vez): %q", out)
	}

	buf.Reset()
	load(`"certificateSource":"xfcc"`)
	expect(t, "XFCC com a fonte declarada", f.g.Check(xfcc()), true, "")
	if buf.Len() != 0 {
		t.Errorf("aviso com a fonte certa: %q", buf.String())
	}
}
