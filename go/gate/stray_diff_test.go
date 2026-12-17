// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

var updateStrayGolden = flag.Bool("update-stray-golden", false, "regrava testdata/stray_diff_golden.json com a varredura atual")

// diffCase é um pedido do corpus diferencial; attack marca os montados para gastar o saldo, os únicos em que uma
// recusa nova por orçamento é aceitável.
type diffCase struct {
	name   string
	attack bool
	req    *CheckRequest
}

// diffCorpus é o corpus diferencial da varredura: o legítimo de costBodies com cabeçalhos de navegador, os piores
// casos montados e 600 vetores gerados com semente fixa a partir de pedaços que escondem (ou não) um token.
func diffCorpus() []diffCase {
	var out []diffCase
	cookie := "sess=" + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(`{"cart":[1,2,3],"theme":"dark"}`, 96)))
	names := make([]string, 0)
	bodies := costBodies()
	for n := range bodies {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		b := bodies[n]
		ct := "application/json"
		if strings.HasPrefix(b, "a=") {
			ct = "application/x-www-form-urlencoded"
		}
		r := withBody(bare("POST", "/v1/files/up"), ct, []byte(b))
		r.Headers["cookie"] = []string{cookie}
		r.Headers["user-agent"] = []string{"Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36"}
		out = append(out, diffCase{"legítimo: " + n, false, r})
	}
	wn := make([]string, 0)
	worst := budgetWorstCases()
	for n := range worst {
		wn = append(wn, n)
	}
	slices.Sort(wn)
	for _, n := range wn {
		out = append(out, diffCase{"ataque: " + n, true, worst[n]})
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	jwtCnf := unsignedJWT(`{"sub":"u-1","cnf":{"jkt":"abc"}}`)
	jwtPlain := unsignedJWT(`{"sub":"u-2"}`)
	pieces := []string{
		jwtCnf, jwtPlain, "Basic " + b64("user:"+jwtCnf), b64(b64(jwtCnf)), strings.ReplaceAll(jwtCnf, ".", "%2E"),
		`ey` + jwtCnf[2:], "+AGUAeQ-" + jwtCnf[2:], strings.Join(strings.Split(jwtCnf, ""), "\x00"),
		"access_token=" + jwtPlain, "a=" + b64(jwtCnf) + "&b=1", `{"t":"` + jwtCnf + `"}`, "base64-" + b64(jwtPlain),
		strings.Repeat("ey", 40) + ".x.y", "QUJD=" + strings.Repeat("QUJD", 10), "%zz%41%2", `\"\\/`, "texto comum",
		"eyJ.." + jwtPlain, jwtCnf[:len(jwtCnf)/2] + "!" + jwtCnf[len(jwtCnf)/2:], "x+-y+AC4-z",
	}
	seed := uint64(0x5eed)
	next := func(n uint64) uint64 {
		seed ^= seed << 13
		seed ^= seed >> 7
		seed ^= seed << 17
		return seed % n
	}
	const nPieces, nWhere = 20, 7 // constantes: o gerador fica todo em uint64, sem conversão (gosec G115)
	if len(pieces) != nPieces {
		panic("diffCorpus: pieces mudou, ajuste nPieces e regrave o golden")
	}
	where := []string{"x-a", "cookie", "x-forwarded-for", "path", "body-json", "body-form", "body-text"}
	for i := range 600 {
		var v strings.Builder
		for range 1 + next(4) {
			v.WriteString(pieces[next(nPieces)])
			v.WriteString([]string{" ", "", ";", "&", ",", "."}[next(6)])
		}
		r := bare("POST", "/v1/files/up")
		switch w := where[next(nWhere)]; w {
		case "path":
			r.RawPath = "/v1/files/up?q=" + v.String()
		case "body-json":
			r = withBody(r, "application/json", []byte(`{"v":"`+v.String()+`"}`))
		case "body-form":
			r = withBody(r, "application/x-www-form-urlencoded", []byte("v="+v.String()))
		case "body-text":
			r = withBody(r, "text/plain", []byte(v.String()))
		default:
			r.Headers[w] = []string{v.String()}
		}
		name := fmt.Sprintf("vetor %03d", i)
		if readerCatches[i] {
			name = "ataque: " + name
		}
		out = append(out, diffCase{name, false, r})
	}
	return out
}

// readerCatches são os vetores com token plantado que a leitura igual à dos backends (fix/leitura-dos-decodificadores)
// passou a ver: recusa nova ou sujeito a mais. São ataques; o nome os marca no golden, e a regra do diferencial segue
// estrita para eles como para os demais.
var readerCatches = map[int]bool{
	3: true, 32: true, 114: true, 133: true, 165: true, 170: true, 216: true, 218: true, 228: true, 233: true,
	234: true, 253: true, 270: true, 278: true, 284: true, 303: true, 318: true, 329: true, 341: true, 374: true,
	414: true, 436: true, 514: true, 517: true, 527: true, 533: true, 541: true,
}

// diffResult é o que a varredura decide sobre um pedido: motivo, sujeitos (como conjunto) e corpo não inspecionado,
// e a decisão do Check.
type diffResult struct {
	Name, Reason string
	Subs         []string
	Unknown      bool
	Kind, Why    string
}

func diffScan(f *r4fix, c diffCase) diffResult {
	w := newWorkBudget()
	st := strayTokensIn(c.req.RawPath, c.req.Headers, w)
	var unknown bool
	if len(c.req.Body) > 0 {
		var bd strayToken
		bd, unknown = strayBodyIn(c.req.Body, c.req.Headers, w)
		st.merge(bd)
	}
	subs := slices.Clone(st.subs)
	slices.Sort(subs)
	d := f.g.Check(c.req)
	return diffResult{c.name, st.reason, slices.Compact(subs), unknown, d.Kind, d.Reason}
}

// A varredura otimizada decide igual à de antes (testdata/stray_diff_golden.json, gravado na árvore anterior às
// otimizações): mesmo motivo, mesmos sujeitos, mesmo corpo não inspecionado, mesma decisão do Check. A única
// divergência aceita é recusa nova por orçamento num pedido de ataque; nunca num legítimo nem num vetor.
func TestStrayScanDecisionsUnchanged(t *testing.T) {
	f := r4(t, "enforce", false)
	var got []diffResult
	cases := diffCorpus()
	for _, c := range cases {
		got = append(got, diffScan(f, c))
	}
	const golden = "testdata/stray_diff_golden.json"
	if *updateStrayGolden {
		b, err := json.MarshalIndent(got, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	var want []diffResult
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(got) {
		t.Fatalf("corpus com %d pedidos, golden com %d", len(got), len(want))
	}
	newRefusals := 0
	for i, g := range got {
		w := want[i]
		if g.Name != w.Name {
			t.Fatalf("pedido %d: %q no corpus, %q no golden", i, g.Name, w.Name)
		}
		if fmt.Sprint(g) == fmt.Sprint(w) {
			continue
		}
		if cases[i].attack && g.Reason == "request.TOO_LARGE_TO_INSPECT" && g.Why == "request.TOO_LARGE_TO_INSPECT" {
			newRefusals++
			t.Logf("%s: recusa nova por orçamento (antes %q/%q)", g.Name, w.Reason, w.Why)
			continue
		}
		t.Errorf("%s: antes %+v, agora %+v", g.Name, w, g)
	}
	t.Logf("%d pedidos comparados; %d recusas novas por orçamento em ataques", len(got), newRefusals)
}
