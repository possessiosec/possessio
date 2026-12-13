// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package botauth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

const agentURL = "https://signer.example.com"

var t0 = time.Unix(1_800_000_000, 0)

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Impressões conhecidas: a do exemplo do rascunho Web Bot Auth e a do RFC 8037 A.3.
// BK-WBA05
func TestThumbprintKnownAnswers(t *testing.T) {
	for _, c := range []struct{ x, want string }{
		{x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
			want: "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"},
		{x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
			want: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"},
	} {
		k, err := parseJWK(map[string]any{"kty": "OKP", "crv": "Ed25519", "x": c.x})
		if err != nil || k.Thumbprint != c.want {
			t.Fatalf("x=%s: impressão %q (%v), quer %q", c.x, k.Thumbprint, err, c.want)
		}
	}
}

type signer struct {
	alg Alg
	ed  ed25519.PrivateKey
	ec  *ecdsa.PrivateKey
	jwk string
	kid string
}

func newEd(t *testing.T) signer {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := parseJWK(map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64u(pub)})
	if err != nil {
		t.Fatal(err)
	}
	return signer{alg: Ed25519, ed: priv, jwk: `{"kty":"OKP","crv":"Ed25519","x":"` + b64u(pub) + `"}`, kid: k.Thumbprint}
}

func newEC(t *testing.T) signer {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := make([]byte, 32), make([]byte, 32)
	priv.X.FillBytes(x)
	priv.Y.FillBytes(y)
	k, err := parseJWK(map[string]any{"kty": "EC", "crv": "P-256", "x": b64u(x), "y": b64u(y)})
	if err != nil {
		t.Fatal(err)
	}
	return signer{alg: ECDSAP256, ec: priv, jwk: `{"kty":"EC","crv":"P-256","x":"` + b64u(x) + `","y":"` + b64u(y) + `"}`, kid: k.Thumbprint}
}

func (s signer) sign(t *testing.T, base string) []byte {
	if s.alg == Ed25519 {
		return ed25519.Sign(s.ed, []byte(base))
	}
	h := sha256.Sum256([]byte(base))
	r, ss, err := ecdsa.Sign(rand.Reader, s.ec, h[:])
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	ss.FillBytes(out[32:])
	return out
}

func dir(t *testing.T, ss ...signer) *Directory {
	keys := make([]string, len(ss))
	for i, s := range ss {
		keys[i] = s.jwk
	}
	d, err := ParseDirectory(`{"agents":[{"url":"` + agentURL + `","keys":[` + strings.Join(keys, ",") + `]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

type req struct {
	label      string
	components string // lista interna serializada
	created    int64
	expires    int64
	keyid      string
	extra      string // parâmetros a mais
	legacy     bool
	agentValue string
}

// signed monta um pedido assinado como um agente faria.
func signed(t *testing.T, s signer, q req) Request {
	if q.label == "" {
		q.label = "sig1"
	}
	if q.created == 0 {
		q.created = t0.Unix()
	}
	if q.expires == 0 {
		q.expires = q.created + 60
	}
	if q.keyid == "" {
		q.keyid = s.kid
	}
	if q.agentValue == "" {
		q.agentValue = `"` + agentURL + `"`
	}
	agentComp := `"signature-agent";key="` + q.label + `"`
	agentHeader := q.label + "=" + q.agentValue
	if q.legacy {
		agentComp = `"signature-agent"`
		agentHeader = q.agentValue
	}
	if q.components == "" {
		q.components = `"@authority" ` + agentComp
	}
	params := fmt.Sprintf(`(%s);created=%d;expires=%d;keyid="%s";tag="web-bot-auth"%s`, q.components, q.created, q.expires, q.keyid, q.extra)
	var lines []string
	for _, c := range strings.Fields(q.components) {
		var v string
		switch {
		case c == `"@authority"`:
			v = "app.example.com"
		case c == `"@method"`:
			v = "GET"
		case c == `"@path"`:
			v = "/v1/contas"
		case c == `"@query"`:
			v = "?a=1"
		case strings.HasPrefix(c, `"signature-agent"`):
			v = q.agentValue
		default:
			v = "x"
		}
		lines = append(lines, c+": "+v)
	}
	base := strings.Join(lines, "\n") + "\n" + `"@signature-params": ` + params
	sig := s.sign(t, base)
	return Request{
		Method:    "GET",
		Authority: "App.Example.com:443",
		RawPath:   "/v1/contas?a=1",
		Headers: map[string][]string{
			"signature-input": {q.label + "=" + params},
			"signature":       {q.label + "=:" + base64.StdEncoding.EncodeToString(sig) + ":"},
			"signature-agent": {agentHeader},
		},
	}
}

func verifier(t *testing.T, d *Directory, now time.Time) *Verifier {
	clock := func() time.Time { return now }
	v, err := New(Config{Clock: clock, Replay: server.NewMemoryReplayCache(clock)}, d)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// BK-WBA03, BK-WBA05; ST-800
func TestVerifiesEd25519AndP256(t *testing.T) {
	for _, s := range []signer{newEd(t), newEC(t)} {
		v := verifier(t, dir(t, s), t0.Add(10*time.Second))
		r := signed(t, s, req{components: `"@authority" "@method" "@path" "@query" "signature-agent";key="sig1"`})
		if got := v.Check(r); got.Status != Verified || got.Agent != agentURL {
			t.Fatalf("%s: %+v", s.alg, got)
		}
	}
}

// BK-WBA03
func TestLegacyStringSignatureAgent(t *testing.T) {
	s := newEd(t)
	v := verifier(t, dir(t, s), t0)
	if got := v.Check(signed(t, s, req{legacy: true})); got.Status != Verified {
		t.Fatalf("forma antiga: %+v", got)
	}
}

// BK-WBA06; ST-801
func TestReplayIsRefused(t *testing.T) {
	s := newEd(t)
	v := verifier(t, dir(t, s), t0)
	r := signed(t, s, req{})
	if got := v.Check(r); got.Status != Verified {
		t.Fatalf("primeira: %+v", got)
	}
	if got := v.Check(r); got.Status != Invalid || got.Reason != ReasonReplay {
		t.Fatalf("reuso: %+v", got)
	}
}

// BK-WBA06; ST-801: a assinatura ECDSA (r, s) também confere como (r, n−s). Trocar s não pode virar um pedido novo.
func TestReplayOfMalleatedECDSAIsRefused(t *testing.T) {
	s := newEC(t)
	v := verifier(t, dir(t, s), t0)
	r := signed(t, s, req{})
	if got := v.Check(r); got.Status != Verified {
		t.Fatalf("primeira: %+v", got)
	}
	raw := r.Headers["signature"][0]
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(raw, "sig1=:"), ":"))
	if err != nil || len(sig) != 64 {
		t.Fatalf("%v %d", err, len(sig))
	}
	n := elliptic.P256().Params().N
	other := new(big.Int).Sub(n, new(big.Int).SetBytes(sig[32:]))
	mal := append([]byte(nil), sig[:32]...)
	mal = append(mal, other.FillBytes(make([]byte, 32))...)
	r.Headers["signature"] = []string{"sig1=:" + base64.StdEncoding.EncodeToString(mal) + ":"}
	if got := v.Check(r); got.Status != Invalid || got.Reason != ReasonReplay {
		t.Fatalf("assinatura maleável passou de novo: %+v", got)
	}
}

type brokenReplay struct{}

func (brokenReplay) FirstSeen(string, string, time.Duration) (bool, error) {
	return false, errors.New("fora")
}

// BK-WBA06; ST-809
func TestReplayStoreDownFailsClosed(t *testing.T) {
	s := newEd(t)
	clock := func() time.Time { return t0 }
	v, _ := New(Config{Clock: clock, Replay: brokenReplay{}}, dir(t, s))
	if got := v.Check(signed(t, s, req{})); got.Status != Invalid || got.Reason != ReasonUnavailable {
		t.Fatalf("%+v", got)
	}
}

// BK-WBA04; ST-801
func TestTimeWindow(t *testing.T) {
	s := newEd(t)
	cases := map[string]struct {
		now time.Time
		q   req
	}{
		"expirada":     {t0.Add(2 * time.Minute), req{}},
		"velha demais": {t0.Add(10 * time.Minute), req{expires: t0.Unix() + 3600}},
		"no futuro":    {t0.Add(-5 * time.Minute), req{}},
		"expira antes": {t0, req{expires: t0.Unix() - 1}},
	}
	for name, c := range cases {
		v := verifier(t, dir(t, s), c.now)
		if got := v.Check(signed(t, s, c.q)); got.Status != Invalid {
			t.Fatalf("%s: %+v", name, got)
		}
	}
}

// BK-WBA03; ST-802
func TestComponentsRules(t *testing.T) {
	s := newEd(t)
	for name, comps := range map[string]string{
		"sem autoridade":         `"@method" "signature-agent";key="sig1"`,
		"sem signature-agent":    `"@authority" "@method"`,
		"componente estranho":    `"@authority" "signature-agent";key="sig1" "cookie"`,
		"componente repetido":    `"@authority" "@authority" "signature-agent";key="sig1"`,
		"agente de outro rótulo": `"@authority" "signature-agent";key="sig9"`,
	} {
		v := verifier(t, dir(t, s), t0)
		if got := v.Check(signed(t, s, req{components: comps})); got.Status != Invalid || got.Reason != ReasonComponents {
			t.Fatalf("%s: %+v", name, got)
		}
	}
}

// BK-WBA05; ST-800, ST-803
func TestUnknownAgentAndKey(t *testing.T) {
	s, other := newEd(t), newEd(t)
	v := verifier(t, dir(t, s), t0)
	if got := v.Check(signed(t, s, req{agentValue: `"https://outro.example.com"`})); got.Reason != ReasonAgentUnknown {
		t.Fatalf("agente: %+v", got)
	}
	if got := v.Check(signed(t, other, req{})); got.Reason != ReasonKeyUnknown {
		t.Fatalf("chave: %+v", got)
	}
	// a chave certa de outro agente não vale: a busca é pelo par (agente, impressão)
	d, err := ParseDirectory(`{"agents":[{"url":"` + agentURL + `","keys":[` + s.jwk + `]},{"url":"https://outro.example.com","keys":[` + other.jwk + `]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	v = verifier(t, d, t0)
	if got := v.Check(signed(t, other, req{})); got.Reason != ReasonKeyUnknown {
		t.Fatalf("par: %+v", got)
	}
}

// BK-WBA03, BK-WBA05; ST-800, ST-802
func TestBadSignatureAndAlg(t *testing.T) {
	s := newEd(t)
	v := verifier(t, dir(t, s), t0)
	r := signed(t, s, req{})
	r.Authority = "outra.example.com"
	if got := v.Check(r); got.Reason != ReasonSignature {
		t.Fatalf("assinatura: %+v", got)
	}
	if got := v.Check(signed(t, s, req{extra: `;alg="ecdsa-p256-sha256"`})); got.Reason != ReasonAlg {
		t.Fatalf("alg: %+v", got)
	}
}

// BK-WBA02; ST-807
func TestAbsentWhenNotAnAgentSignature(t *testing.T) {
	v := verifier(t, dir(t, newEd(t)), t0)
	if got := v.Check(Request{Headers: map[string][]string{}}); got.Status != Absent {
		t.Fatalf("vazio: %+v", got)
	}
	// assinatura do navegador (outra tag) segue o caminho dela
	h := map[string][]string{
		"signature-input": {`bsig=("@method");created=1;keyid="k";tag="possessio-browser"`},
		"signature":       {`bsig=:AAAA:`},
	}
	if got := v.Check(Request{Headers: h}); got.Status != Absent {
		t.Fatalf("navegador: %+v", got)
	}
}

// BK-WBA02; ST-807
func TestAmbiguousTwoAgentSignatures(t *testing.T) {
	s := newEd(t)
	v := verifier(t, dir(t, s), t0)
	r := signed(t, s, req{})
	in := r.Headers["signature-input"][0]
	r.Headers["signature-input"] = []string{in + ", " + strings.Replace(in, "sig1=", "sig2=", 1)}
	if got := v.Check(r); got.Reason != ReasonAmbiguous {
		t.Fatalf("%+v", got)
	}
}

// BK-WBA08; ST-805
func TestMalformedNeverPanics(t *testing.T) {
	v := verifier(t, dir(t, newEd(t)), t0)
	for _, in := range []string{
		`sig1=("@authority";tag="web-bot-auth"`,
		`sig1=("@authority");tag="web-bot-auth";created=x`,
		`sig1=("@authority");tag="web-bot-auth", sig1=("@method");tag="web-bot-auth"`,
		strings.Repeat("a", MaxHeaderBytes+1) + `;tag="web-bot-auth"`,
		"sig1=(\"@authority\");tag=\"web-bot-auth\"\x00",
	} {
		got := v.Check(Request{Headers: map[string][]string{"signature-input": {in}, "signature": {"sig1=:AAAA:"}, "signature-agent": {`sig1="` + agentURL + `"`}}})
		if got.Status != Invalid {
			t.Fatalf("%.60q: %+v", in, got)
		}
	}
}

// BK-WBA05; ST-803
func TestDirectoryRefusesBadInput(t *testing.T) {
	s := newEd(t)
	for name, doc := range map[string]string{
		"chave privada": `{"agents":[{"url":"` + agentURL + `","keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"AA"}]}]}`,
		"http":          `{"agents":[{"url":"http://signer.example.com","keys":[` + s.jwk + `]}]}`,
		"kid errado":    `{"agents":[{"url":"` + agentURL + `","keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"x"}]}]}`,
		"rsa":           `{"agents":[{"url":"` + agentURL + `","keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}]}`,
		"repetido":      `{"agents":[{"url":"` + agentURL + `","keys":[` + s.jwk + `]},{"url":"` + agentURL + `/","keys":[` + s.jwk + `]}]}`,
		"chave dupla":   `{"agents":[{"url":"` + agentURL + `","keys":[` + s.jwk + `,` + s.jwk + `]}]}`,
		"campo duplo":   `{"agents":[],"agents":[]}`,
	} {
		if _, err := ParseDirectory(doc); err == nil {
			t.Fatalf("%s: aceitou", name)
		}
	}
}

// BK-WBA05
func TestKeyValidityWindow(t *testing.T) {
	s := newEd(t)
	jwk := strings.TrimSuffix(s.jwk, "}") + fmt.Sprintf(`,"exp":%d}`, t0.Unix())
	d, err := ParseDirectory(`{"agents":[{"url":"` + agentURL + `","keys":[` + jwk + `]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	v := verifier(t, d, t0.Add(time.Second))
	if got := v.Check(signed(t, s, req{})); got.Reason != ReasonKeyNotCurrent {
		t.Fatalf("%+v", got)
	}
}

// BK-WBA05
func TestNormalizeAgent(t *testing.T) {
	for in, want := range map[string]string{
		"https://Signer.Example.com":      "https://signer.example.com",
		"https://signer.example.com:443/": "https://signer.example.com",
	} {
		if got, err := NormalizeAgent(in); err != nil || got != want {
			t.Fatalf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"http://a.example.com", "https://u@a.example.com", "https://a.example.com/?x=1", "https://a.example.com/#f", "ftp://a"} {
		if _, err := NormalizeAgent(in); err == nil {
			t.Fatalf("%s: aceitou", in)
		}
	}
}

// BK-WBA07; ST-809
func TestDirectorySwapIsAtomic(t *testing.T) {
	s := newEd(t)
	v := verifier(t, nil, t0)
	if got := v.Check(signed(t, s, req{})); got.Reason != ReasonAgentUnknown {
		t.Fatalf("sem diretório: %+v", got)
	}
	v.SetDirectory(dir(t, s))
	if got := v.Check(signed(t, s, req{created: t0.Unix() - 1})); got.Status != Verified {
		t.Fatalf("após troca: %+v", got)
	}
}
