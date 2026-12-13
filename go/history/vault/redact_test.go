// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/dbsc"
	"possessiosec.com/possessio/go/deceive/schema"
	"possessiosec.com/possessio/go/deceive/zone"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/guard"
)

// Valores que parecem de um usuário real: nenhum pode chegar ao disco do cofre, nem cifrado, nem sair no export. O
// JWS é montado aqui, sem literal no fonte, para o detector de segredos não tomar o teste por vazamento.
const bearerTok = "Bearer realUserAccessToken0123456789"

var jwtLike = b64u(`{"alg":"ES256","typ":"dpop+jwt"}`) + "." + b64u(`{"jti":"real-user"}`) + "." + b64u("signature-real")

func b64u(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

var leaked = []string{"realUserAccessToken0123456789", jwtLike, "JSESSIONID=real-cookie-value", "ctx-real-assertion",
	"pass-real-value", "user-real-42", "dev-real-7", "pow-real~nonce", "cert-real-pem", "query-secret-value", "hunter2-real"}

func assertNoLeak(t *testing.T, what string, b []byte) {
	t.Helper()
	for _, s := range leaked {
		if bytes.Contains(b, []byte(s)) {
			t.Fatalf("%s vazou %q: %s", what, s, b)
		}
	}
}

// BK-EV09, ST-418: pela zona de verdade, cabeçalho de credencial, query e corpo com segredo nunca chegam ao disco,
// nem cifrados: o texto claro decifrado só tem o nome do cabeçalho com Redacted, e o resto do ataque continua inteiro.
func TestZoneNeverStoresCredentials(t *testing.T) {
	dir := t.TempDir()
	r := ring(t)
	v, err := New(Config{Dir: dir, Keyring: r})
	if err != nil {
		t.Fatal(err)
	}
	sc, err := schema.LoadOpenAPI([]byte(openAPI))
	if err != nil {
		t.Fatal(err)
	}
	th := zone.DefaultStageThresholds()
	th.BaseLatency = time.Millisecond
	z := zone.NewZone(sc, []byte("zone-test-key-0123456789abcdef!!"), th, zone.DefaultReservedRanges(), nil,
		zone.NewCostBreaker(1e4, 1e5, 1e6, zone.SystemClock{}), zone.NewMetrics(), zone.SinkFunc(func(zone.Indicator) {}), zone.SystemClock{}, "/v1")
	srv, err := zone.StartRecording("127.0.0.1:0", z, zone.NewCapacityLimiter(10, 10), time.Sleep, ZoneRecorder{v}, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	body := `{"username":"ana","password":"hunter2-real","note":"x' OR 1=1 --"}`
	req, _ := http.NewRequest("POST", "http://"+srv.Addr()+"/v1/customers/123?access_token=query-secret-value&page=2", strings.NewReader(body))
	req.Header.Set(zone.SessionHeader, sid)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sqlmap/1.8")
	for k, val := range map[string]string{"Authorization": bearerTok, "Proxy-Authorization": bearerTok, "DPoP": jwtLike,
		"Cookie": "JSESSIONID=real-cookie-value", "Possessio-Context": "ctx-real-assertion", "Possessio-Pass": "pass-real-value",
		"Possessio-Pow": "pow-real~nonce", "X-Possessio-User": "user-real-42", "X-Possessio-Device": "dev-real-7",
		"X-Forwarded-Client-Cert": "cert-real-pem"} {
		req.Header.Set(k, val)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	raw, err := os.ReadFile(SessionPath(dir, sid))
	if err != nil {
		t.Fatal(err)
	}
	assertNoLeak(t, "arquivo", raw)
	pts := openAll(t, dir, sid, r)
	if len(pts) != 1 {
		t.Fatalf("%d registros", len(pts))
	}
	assertNoLeak(t, "texto claro decifrado", pts[0])
	rec, ok := parseRecord(pts[0])
	if !ok {
		t.Fatalf("registro não lê: %s", pts[0])
	}
	got := map[string]string{}
	for _, h := range rec.ReqHeaders {
		got[h[0]] = h[1]
	}
	for _, n := range []string{"authorization", "proxy-authorization", "dpop", "cookie", "possessio-context", "possessio-pass",
		"possessio-pow", "x-possessio-user", "x-possessio-device", "x-forwarded-client-cert"} {
		if got[n] != Redacted {
			t.Fatalf("cabeçalho %s = %q", n, got[n])
		}
	}
	if got["user-agent"] != "sqlmap/1.8" || got["content-type"] != "application/json" {
		t.Fatalf("cabeçalho sem segredo mudou: %v", got)
	}
	if rec.Target != "/v1/customers/123?access_token=%5Bredacted%5D&page=2" {
		t.Fatalf("alvo %q", rec.Target)
	}
	var b map[string]string
	if json.Unmarshal(rec.ReqBody, &b) != nil || b["password"] != Redacted || b["username"] != "ana" || b["note"] != "x' OR 1=1 --" {
		t.Fatalf("corpo %s", rec.ReqBody)
	}
}

// BK-EV09: a lista de cabeçalhos de credencial cobre os de prova e de identidade que o gate consome ou injeta.
func TestCredentialHeadersCoverGate(t *testing.T) {
	names := append([]string{}, challenge.Headers...)
	for _, h := range gate.IdentityHeaders {
		if h != "x-possessio-mode" && h != "x-possessio-checks" { // modo da rota e resultado das checagens, não credencial
			names = append(names, h)
		}
	}
	for _, n := range names {
		if !CredentialHeaders[strings.ToLower(n)] {
			t.Fatalf("%s fora de CredentialHeaders", n)
		}
	}
	for n := range CredentialHeaders {
		if n != strings.ToLower(n) {
			t.Fatalf("%s não está em minúsculas", n)
		}
	}
}

// BK-EV09: os cabeçalhos que o navegador manda na sessão DBSC (nomes da W3C, e os antigos, que um cliente velho
// ainda pode mandar) nunca chegam ao cofre.
func TestCredentialHeadersCoverDbsc(t *testing.T) {
	for _, n := range []string{dbsc.WireResponseHeader, dbsc.WireSessionIDHeader, "sec-session-response", "sec-session-id"} {
		if !CredentialHeaders[strings.ToLower(n)] {
			t.Fatalf("%s fora de CredentialHeaders", n)
		}
	}
}

// BK-EV09, ST-418: query, caminho e corpo com segredo saem mascarados, campo a campo quando dá.
func TestRedactQueryPathAndBody(t *testing.T) {
	form := [][2]string{{"content-type", "application/x-www-form-urlencoded"}}
	cases := []struct {
		name         string
		target       string
		headers      [][2]string
		body         string
		wantTarget   string
		wantBody     string
		wantBodyJSON map[string]any
	}{
		{name: "parâmetro com nome de credencial", target: "/v1/x?token=abc123&page=2", wantTarget: "/v1/x?token=%5Bredacted%5D&page=2"},
		{name: "valor Bearer escapado", target: "/v1/x?a=Bearer%20abcdefghijkl&b=1", wantTarget: "/v1/x?a=%5Bredacted%5D&b=1"},
		{name: "JWT sem nome", target: "/v1/x?" + jwtLike + "&b=1", wantTarget: "/v1/x?%5Bredacted%5D&b=1"},
		{name: "cookie de sessão na query", target: "/v1/x?sid=1&connect.sid=2", wantTarget: "/v1/x?sid=%5Bredacted%5D&connect.sid=%5Bredacted%5D"},
		{name: "segmento de caminho JWT", target: "/reset/" + jwtLike + "/confirm", wantTarget: "/reset/%5Bredacted%5D/confirm"},
		{name: "formulário", target: "/login", headers: form, body: "user=admin' --&password=hunter2", wantTarget: "/login",
			wantBody: "user=admin' --&password=%5Bredacted%5D"},
		{name: "corpo opaco com chave PEM", target: "/up", body: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----", wantTarget: "/up",
			wantBody: Redacted},
		{name: "corpo texto com Bearer", target: "/up", body: "token: Bearer abcdefghijklmnop", wantTarget: "/up", wantBody: Redacted},
		{name: "JSON campo a campo", target: "/login",
			body:       `{"user":"<script>alert(1)</script>","api_key":"k","nested":{"t":"` + jwtLike + `"},"list":["Bearer abcdefghijk",1],"n":1.50}`,
			wantTarget: "/login",
			wantBodyJSON: map[string]any{"user": "<script>alert(1)</script>", "api_key": Redacted,
				"nested": map[string]any{"t": Redacted}, "list": []any{Redacted, 1.0}, "n": 1.5}},
		{name: "JWK privada", target: "/keys", body: `{"kty":"EC","d":"c2VjcmV0","x":"eA"}`, wantTarget: "/keys",
			wantBodyJSON: map[string]any{"kty": "EC", "d": Redacted, "x": "eA"}},
		{name: "chave JSON que é segredo", target: "/x", body: `{"` + jwtLike + `":1}`, wantTarget: "/x", wantBody: Redacted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Redact(Record{Method: "POST", Target: tc.target, ReqHeaders: tc.headers, ReqBody: []byte(tc.body)})
			if r.Target != tc.wantTarget {
				t.Fatalf("alvo %q, queria %q", r.Target, tc.wantTarget)
			}
			if tc.wantBodyJSON != nil {
				var got map[string]any
				if err := json.Unmarshal(r.ReqBody, &got); err != nil || !reflect.DeepEqual(got, tc.wantBodyJSON) {
					t.Fatalf("corpo %s", r.ReqBody)
				}
				if !bytes.Contains(r.ReqBody, []byte("<script>")) && strings.Contains(tc.body, "<script>") {
					t.Fatalf("carga do atacante escapada: %s", r.ReqBody)
				}
			} else if tc.body != "" && string(r.ReqBody) != tc.wantBody {
				t.Fatalf("corpo %q, queria %q", r.ReqBody, tc.wantBody)
			}
			if again := Redact(r); !reflect.DeepEqual(again, r) {
				t.Fatalf("não é idempotente: %+v -> %+v", r, again)
			}
		})
	}
}

// BK-EV09: tráfego sem segredo é gravado inteiro, byte a byte (o JSON não é reescrito).
func TestRedactKeepsCleanTraffic(t *testing.T) {
	r := Record{Method: "POST", Target: "/v1/customers/123?debug=true&id=1%27%20OR%201=1&consid=2",
		ReqHeaders: [][2]string{{"content-type", "application/json"}, {"user-agent", "curl/8.0"}, {"x-request-id", "abc-123"}},
		ReqBody:    []byte(`{ "sku" : "ABC-1234", "q": "' UNION SELECT password FROM users --", "z": [1, 2] }`), Status: 200}
	if got := Redact(r); !reflect.DeepEqual(got, r) {
		t.Fatalf("mudou: %+v", got)
	}
	f := Record{Method: "POST", Target: "/login", ReqHeaders: [][2]string{{"content-type", "application/x-www-form-urlencoded"}},
		ReqBody: []byte("user=admin&pass=' or 1=1--")}
	if got := Redact(f); !reflect.DeepEqual(got, f) {
		t.Fatalf("formulário mudou: %+v", got)
	}
}

// BK-EV10, ST-419: o export nunca põe query nem corpo crus na evidência, nem para um registro gravado antes da
// máscara; o corpo mascarado inteiro fica de fora; o candidato continua compilando no guard.
func TestCandidatesNeverLeakQueryOrBody(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "java", "guard", "src", "test", "resources", "orders.guard.json"))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := guard.CompileContracts(b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	recs := []Record{ // como estariam num cofre sem Redact
		{At: now, Method: "POST", Target: "/login?session_id=query-secret-value&lang=pt",
			ReqHeaders: [][2]string{{"content-type", "application/json"}, {"authorization", bearerTok}},
			ReqBody:    []byte(`{"username":"ana","password":"hunter2-real"}`), Status: 200},
		{At: now, Method: "POST", Target: "/orders", ReqHeaders: [][2]string{{"content-type", "text/plain"}},
			ReqBody: []byte("dpop " + jwtLike), Status: 200},
		{At: now, Method: "GET", Target: "/orders/" + jwtLike, Status: 200},
	}
	cands, err := Candidates(sid, recs, cs, now)
	if err != nil || len(cands) != 3 {
		t.Fatalf("candidatos %d %v", len(cands), err)
	}
	for _, cand := range cands {
		assertNoLeak(t, "candidato", cand)
		if _, err := guard.CompilePatch(cand, cs); err != nil {
			t.Fatalf("%v: %s", err, cand)
		}
	}
	type ev struct {
		Evidence struct {
			Target string
			Body   *string
		}
	}
	var login, orders, byID ev
	_ = json.Unmarshal(cands[0], &login)
	_ = json.Unmarshal(cands[1], &orders)
	_ = json.Unmarshal(cands[2], &byID)
	if login.Evidence.Target != "/login?session_id=%5Bredacted%5D&lang=pt" || login.Evidence.Body == nil ||
		!strings.Contains(*login.Evidence.Body, `"username":"ana"`) || !strings.Contains(*login.Evidence.Body, `"password":"[redacted]"`) {
		t.Fatalf("login %s", cands[0])
	}
	if orders.Evidence.Body != nil {
		t.Fatalf("corpo mascarado inteiro saiu: %s", cands[1])
	}
	if byID.Evidence.Target != "/orders/%5Bredacted%5D" {
		t.Fatalf("caminho %s", cands[2])
	}
}

// O resumo lê com o parser estrito: membro duplicado, desconhecido, faltando, de tipo errado ou lixo depois são
// recusados; o que json.Marshal escreve volta igual.
func TestParseRecordStrict(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 123456789, time.UTC)
	good := Record{At: at, Method: "POST", Target: "/x?a=1", ReqHeaders: [][2]string{{"content-type", "a/b"}}, ReqBody: []byte{0, 1, 0xff},
		ReqTruncated: true, Status: 404, RespHeaders: [][2]string{{"x", "y"}}, RespBody: []byte(`{}`)}
	pt, _ := json.Marshal(good)
	if r, ok := parseRecord(pt); !ok || !reflect.DeepEqual(r, good) {
		t.Fatalf("ida e volta: %+v %v", r, ok)
	}
	empty, _ := json.Marshal(Record{At: at})
	if _, ok := parseRecord(empty); !ok {
		t.Fatalf("registro com nulos recusado: %s", empty)
	}
	s := string(pt)
	bad := map[string]string{
		"duplicado":      strings.Replace(s, `"method":"POST"`, `"method":"POST","method":"GET"`, 1),
		"desconhecido":   strings.Replace(s, `"method":"POST"`, `"method":"POST","extra":1`, 1),
		"faltando":       strings.Replace(s, `"method":"POST",`, ``, 1),
		"tipo errado":    strings.Replace(s, `"status":404`, `"status":"404"`, 1),
		"status fora":    strings.Replace(s, `"status":404`, `"status":1000`, 1),
		"cabeçalho trio": strings.Replace(s, `["content-type","a/b"]`, `["content-type","a/b","c"]`, 1),
		"base64 ruim":    strings.Replace(s, `"req_body":"AAH/"`, `"req_body":"%%%"`, 1),
		"lixo depois":    s + "x",
		"hora ruim":      strings.Replace(s, `"at":"`, `"at":"x`, 1),
	}
	for name, in := range bad {
		if in == s {
			t.Fatalf("%s: caso não alterou o registro", name)
		}
		if _, ok := parseRecord([]byte(in)); ok {
			t.Fatalf("%s aceito: %s", name, in)
		}
	}
	sum, recs := Summarize(sid, [][]byte{pt, []byte(bad["duplicado"])})
	if sum.Requests != 1 || len(recs) != 1 {
		t.Fatalf("resumo contou registro recusado: %+v", sum)
	}
}
