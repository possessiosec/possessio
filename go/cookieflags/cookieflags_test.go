// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cookieflags

import (
	"strings"
	"testing"

	"possessiosec.com/possessio/go/jsonstrict"
)

func pol(t *testing.T, text string) *Policy {
	v, err := jsonstrict.ParseValue(text)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(v)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// BK-CK02, BK-CK03: acrescenta o que falta, no fim, sem tocar nome, valor nem o que o legado pôs.
func TestEnforceAddsMissing(t *testing.T) {
	p := pol(t, `{"mode":"enforce"}`)
	out, fs := p.Apply("/", []string{
		"SID=a=b==; Path=/",
		"pref=1; Secure; HttpOnly; SameSite=Strict",
		"x=1; samesite=none",
	})
	want := []string{
		"SID=a=b==; Path=/; SameSite=Lax; Secure; HttpOnly",
		"pref=1; Secure; HttpOnly; SameSite=Strict",
		"x=1; samesite=none; Secure; HttpOnly",
	}
	for i := range want {
		if out[i] != want[i] {
			t.Fatalf("%d: %q, queria %q", i, out[i], want[i])
		}
	}
	if len(fs) != 2 || fs[0].Cookie != "SID" || fs[1].Cookie != "x" {
		t.Fatalf("achados: %+v", fs)
	}
}

// BK-CK04, ST-920: observe nunca muda a resposta.
func TestObserveNeverRewrites(t *testing.T) {
	p := pol(t, `{}`)
	in := []string{"SID=1; Path=/"}
	out, fs := p.Apply("/", in)
	if out[0] != in[0] || len(fs) != 1 || strings.Join(fs[0].Added, ",") != "SameSite=Lax,Secure,HttpOnly" {
		t.Fatalf("observe: %v %+v", out, fs)
	}
}

// BK-CK05, ST-921: exceção por cookie e atributo; None sem Secure ganha Secure mesmo com exceção de Secure.
func TestExempt(t *testing.T) {
	p := pol(t, `{"mode":"enforce","exempt":{"XSRF-TOKEN":["httpOnly"],"PAYRET":["sameSite","secure"]}}`)
	out, _ := p.Apply("/", []string{"XSRF-TOKEN=t; Path=/", "PAYRET=1", "PAY2=1; SameSite=None"})
	if out[0] != "XSRF-TOKEN=t; Path=/; SameSite=Lax; Secure" || out[1] != "PAYRET=1; HttpOnly" {
		t.Fatalf("exceções: %q", out)
	}
	p2 := pol(t, `{"mode":"enforce","secure":false,"exempt":{"PAY2":["secure"]}}`)
	out, _ = p2.Apply("/", []string{"PAY2=1; SameSite=None"})
	if out[0] != "PAY2=1; SameSite=None; HttpOnly; Secure" && out[0] != "PAY2=1; SameSite=None; Secure; HttpOnly" {
		t.Fatalf("None sem Secure: %q", out[0])
	}
}

// BK-CK06: rota por rota; fora dos caminhos nada muda e nada é apontado.
func TestPaths(t *testing.T) {
	p := pol(t, `{"mode":"enforce","paths":["/app/","/login"]}`)
	for path, hit := range map[string]bool{"/app/x": true, "/login": true, "/login2": false, "/api": false} {
		out, fs := p.Apply(path, []string{"a=1"})
		if (out[0] != "a=1") != hit || (len(fs) > 0) != hit {
			t.Fatalf("%s: %q %v", path, out[0], fs)
		}
	}
	off := pol(t, `{"mode":"off"}`)
	if out, fs := off.Apply("/", []string{"a=1"}); out[0] != "a=1" || fs != nil {
		t.Fatal("off mexeu")
	}
}

// BK-CK07: prefixo violado e Set-Cookie mal formado são apontados e não corrigidos além do Secure.
func TestProblems(t *testing.T) {
	p := pol(t, `{"mode":"enforce"}`)
	out, fs := p.Apply("/", []string{"__Host-s=1; Path=/app", "semigual", "__Secure-a=1"})
	if out[1] != "semigual" || len(fs) != 3 || fs[0].Problem == "" || fs[1].Problem == "" || fs[2].Problem != "" {
		t.Fatalf("problemas: %q %+v", out, fs)
	}
	if !strings.HasSuffix(out[2], "; Secure; HttpOnly") {
		t.Fatalf("__Secure- deveria ganhar Secure: %q", out[2])
	}
}

// BK-CK08: SameSite que o legado escolheu nunca muda, nem para mais forte.
func TestNeverChangesExplicitSameSite(t *testing.T) {
	p := pol(t, `{"mode":"enforce","sameSite":"strict"}`)
	out, _ := p.Apply("/", []string{"a=1; SameSite=Lax; Secure; HttpOnly", "b=1; Secure; HttpOnly"})
	if out[0] != "a=1; SameSite=Lax; Secure; HttpOnly" || out[1] != "b=1; Secure; HttpOnly; SameSite=Strict" {
		t.Fatalf("samesite: %q", out)
	}
}

// BK-CK01
func TestParse(t *testing.T) {
	for _, bad := range []string{`[]`, `{"mode":"block"}`, `{"sameSite":"none"}`, `{"secure":"sim"}`, `{"paths":["app"]}`,
		`{"exempt":{"a":[]}}`, `{"exempt":{"a":["path"]}}`, `{"outro":1}`} {
		v, err := jsonstrict.ParseValue(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(v); err == nil {
			t.Fatalf("aceitou %s", bad)
		}
	}
	if p := pol(t, `{"sameSite":"keep"}`); p.SameSite != "" || p.Mode != ModeObserve || !p.Secure || !p.HTTPOnly {
		t.Fatalf("padrões: %+v", p)
	}
}
