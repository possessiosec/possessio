// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

// Bateria do possessio-waf (S-0021, BK-WAF1x..3x, ST-136..ST-141) e da ordem "deceive antes do WAF" (S-0027,
// BK-V18, BK-WAF18). Tudo pela API pública de go/waf, go/deceive, go/guard e go/server; as configurações do Envoy
// são lidas de deploy/ e de go/waf/testdata como estão no repositório. Nada aqui sobe Envoy ou Docker.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"possessiosec.com/possessio/go/deceive"
	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/server"
	"possessiosec.com/possessio/go/waf"
)

// ---------------------------------------------------------------------------------------------------------------
// Auxiliares (prefixo waf: outros arquivos do pacote escrevem ao mesmo tempo)

type wafLogSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *wafLogSink) Printf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *wafLogSink) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

var (
	wafInspOnce sync.Once
	wafInspEnf  *waf.Inspector
	wafInspMon  *waf.Inspector
	wafInspErr  error
)

// wafInspectors compila o CRS uma vez por modo (a compilação custa ~1 s) com a configuração de referência.
func wafInspectors(t *testing.T) (enforce, monitor *waf.Inspector) {
	t.Helper()
	wafInspOnce.Do(func() {
		if wafInspEnf, wafInspErr = waf.NewInspector(waf.Default(waf.ModeEnforce), &wafLogSink{}); wafInspErr != nil {
			return
		}
		wafInspMon, wafInspErr = waf.NewInspector(waf.Default(waf.ModeMonitor), &wafLogSink{})
	})
	if wafInspErr != nil {
		t.Fatalf("NewInspector: %v", wafInspErr)
	}
	return wafInspEnf, wafInspMon
}

func wafGet(path string, extra ...[2]string) waf.Request {
	h := [][2]string{{":method", "GET"}, {":path", path}, {":authority", "api.example.com"}, {"x-request-id", "req-bat"},
		{"user-agent", "possessio-sdk/1.0"}, {"accept", "application/json"}}
	return waf.Request{Headers: append(h, extra...), Source: "198.51.100.7"}
}

// wafPost monta um POST como o Envoy o entrega ao ext_proc de um cliente HTTP/1.1 com corpo de tamanho conhecido: com
// content-length. O multipart sem content-length (chunked) tem caso próprio em go/waf (BK-WAF44, regra 18032).
func wafPost(path, ctype, body string) waf.Request {
	r := wafGet(path, [2]string{"content-type", ctype}, [2]string{"content-length", strconv.Itoa(len(body))})
	r.Headers[0][1] = "POST"
	r.Body = []byte(body)
	return r
}

func wafShort(v waf.Verdict) string {
	return fmt.Sprintf("block=%t would=%t status=%d rule=%d", v.Block, v.WouldBlock, v.Status, v.Rule)
}

// wafAllBlocked inspeciona cada variante em enforce; ok se todas recebem 403, ou 400 da recusa fixa de byte de
// controle (regra 18060, BK-WAF67), que vem antes do CRS para o null byte.
func wafAllBlocked(t *testing.T, variants map[string]waf.Request) (string, bool) {
	enf, _ := wafInspectors(t)
	var got []string
	ok := true
	for _, name := range wafSortedKeys(variants) {
		v := enf.Inspect(variants[name])
		switch {
		case v.Block && v.Status == 400 && v.Rule == waf.RuleControlByte:
			got = append(got, name+"=400 (byte de controle)")
		case !v.Block || v.Status != 403:
			ok = false
			got = append(got, name+" PASSOU ("+wafShort(v)+")")
		default:
			got = append(got, name+"=403")
		}
	}
	return strings.Join(got, "; "), ok
}

func wafSortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	for i := 1; i < len(ks); i++ {
		for j := i; j > 0 && ks[j] < ks[j-1]; j-- {
			ks[j], ks[j-1] = ks[j-1], ks[j]
		}
	}
	return ks
}

func wafExtProcClient(t *testing.T, s *waf.ExtProc) extprocv3.ExternalProcessorClient {
	t.Helper()
	lis := bufconn.Listen(4 << 20)
	go func() { _ = waf.Serve(nil, lis, s) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
		if err := lis.Close(); err != nil {
			t.Error(err)
		}
	})
	return extprocv3.NewExternalProcessorClient(conn)
}

func wafHdrs(method, path string) *corev3.HeaderMap {
	return &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte(method)}, {Key: ":path", RawValue: []byte(path)},
		{Key: ":authority", RawValue: []byte("api.example.com")}, {Key: "x-request-id", RawValue: []byte("req-grpc")},
		{Key: "content-type", RawValue: []byte("application/json")},
	}}
}

func wafHeadersOnly(st extprocv3.ExternalProcessor_ProcessClient, path string) (*extprocv3.ProcessingResponse, error) {
	if err := st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: wafHdrs("GET", path), EndOfStream: true}}}); err != nil {
		return nil, err
	}
	return st.Recv()
}

// wafSkipRoutes devolve as rotas do Envoy que desligam o ext_proc (o WAF) fora das exceções (BK-WAF10, BK-WAF18):
// a rota da zona de engano (S-0027) e as recusas baratas da S-0029, direct_response 405 ou 413 sem cluster, route nem
// redirect, que nunca chegam a um backend. Qualquer outra rota com o WAF desligado é falha.
func wafSkipRoutes(s string) []string {
	var bad []string
	lines := strings.Split(s, "\n")
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if !strings.HasPrefix(strings.TrimSpace(l), "- match:") {
			continue
		}
		indent := len(l) - len(strings.TrimLeft(l, " "))
		j := i + 1
		for j < len(lines) {
			n := lines[j]
			ind := len(n) - len(strings.TrimLeft(n, " "))
			if strings.TrimSpace(n) != "" && !strings.HasPrefix(strings.TrimSpace(n), "#") &&
				(ind < indent || (ind == indent && strings.HasPrefix(strings.TrimSpace(n), "- "))) {
				break
			}
			j++
		}
		r := strings.Join(lines[i:j], "\n")
		if !strings.Contains(r, "ExtProcPerRoute") {
			continue
		}
		zone := strings.Contains(r, "cluster: possessio_deceive_zone")
		cheap := (strings.Contains(r, "direct_response: { status: 400 }") || strings.Contains(r, "direct_response: { status: 405 }") ||
			strings.Contains(r, "direct_response: { status: 413 }")) &&
			!strings.Contains(r, "cluster") && !strings.Contains(r, "route:") && !strings.Contains(r, "redirect")
		if !zone && !cheap {
			bad = append(bad, strings.TrimSpace(l))
		}
	}
	return bad
}

func wafRepoFile(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", rel)))
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return string(raw)
}

// wafYAMLBlock devolve o item de lista "- name: <name>" até o próximo item com a mesma indentação.
func wafYAMLBlock(s, name string) (string, bool) {
	i := strings.Index(s, "- name: "+name)
	if i < 0 {
		return "", false
	}
	ls := strings.LastIndex(s[:i], "\n") + 1
	indent := s[ls:i]
	rest := s[i:]
	if e := strings.Index(rest, "\n"+indent+"- name: "); e > 0 {
		rest = rest[:e]
	}
	return rest, true
}

// wafListeners corta o YAML em listeners (itens "  - name: " de static_resources).
func wafListeners(s string) []string {
	parts := strings.Split(s, "\n  - name: ")
	if len(parts) < 2 {
		return nil
	}
	return parts[1:]
}

type wafClock struct{ now time.Time }

func (c *wafClock) Now() time.Time { return c.now }

// wafEnforcingDiversion monta o deceive com a rota /r em enforce, como o gate o teria (BK-V11, BK-V16).
func wafEnforcingDiversion(t *testing.T, ck *wafClock, room *bool) (*deceive.Diversion, *deceive.RouteModes) {
	t.Helper()
	md := deceive.NewRouteModes(deceive.Criteria{WindowDays: 0, EndpointCoverage: 0.01, FieldCoverage: 0.01, MaxKSDistance: 0.99, MinEvents: 1},
		deceive.AuditFunc(func(deceive.AuditEvent) {}), ck)
	a, err := deceive.NewActivation("dono", "juridico", "soc")
	if err != nil {
		t.Fatal(err)
	}
	md.Activate("/r", a)
	md.Recheck("/r", deceive.Evidence{EndpointsObserved: 1, EndpointsLearned: 1, FieldsObserved: 1, FieldsLearned: 1, ValidatorsPass: true,
		RealLatencyMs: []float64{1}, FakeLatencyMs: []float64{1}, RealSizeBytes: []float64{1}, FakeSizeBytes: []float64{1}, WouldDivert: 1})
	if md.Mode("/r") != deceive.Enforce {
		t.Fatalf("rota não ficou em enforce: %v", md.Mode("/r"))
	}
	d := deceive.NewDiversion(md, deceive.NewClassifier(deceive.DefaultThresholds(), ck), deceive.NewExceptionList(ck),
		deceive.CapacityFunc(func(string) bool { return *room }), time.Minute, deceive.AuditFunc(func(deceive.AuditEvent) {}), ck)
	return d, md
}

// wafZoneRoute devolve o bloco da rota que manda à zona de engano, na fixture do S-0027.
func wafZoneRoute(fix string) (string, bool) {
	for _, r := range strings.Split(fix, "- match: ")[1:] {
		if e := strings.Index(r, "\n          http_filters:"); e > 0 {
			r = r[:e]
		}
		if strings.Contains(r, "cluster: possessio_deceive_zone") {
			return r, true
		}
	}
	return "", false
}

// wafClusterEndpoint devolve "endereço:porta" do primeiro endpoint de um cluster.
func wafClusterEndpoint(s, cluster string) string {
	b, ok := wafYAMLBlock(s, cluster+"\n")
	if !ok {
		return ""
	}
	i := strings.Index(b, "socket_address: { address: ")
	if i < 0 {
		return ""
	}
	f := strings.Fields(strings.NewReplacer(",", " ", "}", " ").Replace(b[i+len("socket_address: { address: "):]))
	if len(f) < 3 {
		return ""
	}
	return f[0] + ":" + f[2]
}

func wafAccess(id, source string) waf.Access {
	return waf.Access{RequestID: id, Code: 200, Flags: "-", Upstream: "10.0.0.9:8080", Source: source}
}

func wafAnomaly(id string) waf.Match {
	return waf.Match{Rule: 949110, Severity: "critical", Disruptive: true, TxID: id, Path: "/v1/x"}
}

const wafSQLi = "1' UNION SELECT password FROM users--"

// ---------------------------------------------------------------------------------------------------------------

func init() {
	register(
		// --- Bypass por codificação (ST-138, BK-WAF15) -------------------------------------------------------
		Case{
			ID: "BAT-WAF-01", Module: "waf", Threat: "ST-138",
			Attack:   "SQLi do CRS na query com URL-encoding duplo, %u, fullwidth, mistura de caixa, comentários e null byte",
			Expected: "403 em enforce para todas as variantes (PL1, limiar 5); o null byte, 400 da recusa fixa (BK-WAF67)",
			Run: func(t *testing.T) (string, bool) {
				return wafAllBlocked(t, map[string]waf.Request{
					"base":       wafGet("/v1/a?id=1%27%20OR%20%271%27=%271"),
					"duplo":      wafGet("/v1/a?id=1%2527%2520OR%2520%25271%2527%253D%25271"),
					"%u":         wafGet("/v1/a?id=1%u0027%u0020OR%u0020%u00271%u0027=%u00271"),
					"fullwidth":  wafGet("/v1/a?id=1%EF%BC%87%20OR%20%EF%BC%871%EF%BC%87=%EF%BC%871"),
					"caixa":      wafGet("/v1/a?id=1%20UnIoN%20SeLeCt%20password%20FrOm%20users--"),
					"comentario": wafGet("/v1/a?id=1/**/UNION/**/SELECT/**/password/**/FROM/**/users"),
					"nul":        wafGet("/v1/a?id=1%00%27%20OR%20%271%27=%271"),
				})
			},
		},
		Case{
			ID: "BAT-WAF-02", Module: "waf", Threat: "ST-138",
			Attack:   "XSS do CRS com encoding duplo, %u, overlong UTF-8, mistura de caixa, null byte, svg/onload e no caminho",
			Expected: "403 em enforce para todas as variantes; o null byte, 400 da recusa fixa (BK-WAF67)",
			Run: func(t *testing.T) (string, bool) {
				return wafAllBlocked(t, map[string]waf.Request{
					"base":     wafGet("/s?q=%3Cscript%3Ealert(1)%3C/script%3E"),
					"duplo":    wafGet("/s?q=%253Cscript%253Ealert(1)%253C/script%253E"),
					"%u":       wafGet("/s?q=%u003cscript%u003ealert(1)%u003c/script%u003e"),
					"overlong": wafGet("/s?q=%c0%bcscript%c0%bealert(1)%c0%bc/script%c0%be"),
					"caixa":    wafGet("/s?q=%3CScRiPt%3Ealert(1)%3C/sCrIpT%3E"),
					"nul":      wafGet("/s?q=%00%3Cscript%3Ealert(1)%3C/script%3E"),
					"svg":      wafGet("/s?q=%3Csvg/onload=alert(1)%3E"),
					"caminho":  wafGet("/s/%3Cscript%3Ealert(1)%3C/script%3E"),
				})
			},
		},
		Case{
			ID: "BAT-WAF-03", Module: "waf", Threat: "ST-138",
			Attack:   "HPP: valor limpo e valor com SQLi no mesmo parâmetro, na query e no formulário",
			Expected: "403: o CRS vê todas as ocorrências de ARGS",
			Run: func(t *testing.T) (string, bool) {
				return wafAllBlocked(t, map[string]waf.Request{
					"query": wafGet("/v1/a?id=1&id=1%27%20OR%20%271%27=%271"),
					"form":  wafPost("/login", "application/x-www-form-urlencoded", "user=admin&user=admin%27--&pass=x"),
				})
			},
		},
		Case{
			ID: "BAT-WAF-04", Module: "waf", Threat: "ST-138",
			Attack:   "SQLi no corpo JSON com chave duplicada, escape \\u, content-type em maiúsculas, +json, charset, text/plain e octet-stream",
			Expected: "403 para todos; JSON malformado recusado (400)",
			Run: func(t *testing.T) (string, bool) {
				body := `{"to":"` + wafSQLi + `"}`
				got, ok := wafAllBlocked(t, map[string]waf.Request{
					"dupkey":  wafPost("/t", "application/json", `{"to":"1","to":"`+wafSQLi+`"}`),
					"uescape": wafPost("/t", "application/json", `{"q":"<script>alert(1)</script>"}`),
					"upper":   wafPost("/t", "Application/JSON", body),
					"vnd":     wafPost("/t", "application/vnd.api+json", body),
					"charset": wafPost("/t", "application/json; charset=utf-8", body),
					"text":    wafPost("/t", "text/plain", body),
					"octet":   wafPost("/t", "application/octet-stream", body),
				})
				enf, _ := wafInspectors(t)
				v := enf.Inspect(wafPost("/t", "application/json", `{"to":"`+wafSQLi+`"`))
				got += fmt.Sprintf("; malformado=%d", v.Status)
				return got, ok && v.Block && v.Status == 400
			},
		},
		Case{
			ID: "BAT-WAF-05", Module: "waf", Threat: "ST-138",
			Attack:   "multipart com SQLi numa parte; multipart com fronteira final que não confere",
			Expected: "403 na parte; 400 (MULTIPART_STRICT_ERROR) na fronteira quebrada",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				good := enf.Inspect(wafPost("/up", "multipart/form-data; boundary=XyZ",
					"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n"+wafSQLi+"\r\n--XyZ--\r\n"))
				bad := enf.Inspect(wafPost("/up", "multipart/form-data; boundary=XyZ",
					"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nolá\r\n--AbC--\r\n"))
				return "parte: " + wafShort(good) + "; fronteira: " + wafShort(bad),
					good.Block && good.Status == 403 && bad.Block && bad.Status == 400
			},
		},
		Case{
			ID: "BAT-WAF-06", Module: "waf", Threat: "ST-138",
			Attack:   "HPP dividido (id=1' OR &id='1'='1, que um backend que junta repetidos lê como SQLi) e overlong %c0%a7 no lugar de '",
			Expected: "o WAF pode passar (residual aceito em ST-138); o guard recusa a ambiguidade (400 ambiguous_input, BK-G20..G24)",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				const id = "0f8fad5b-d9cb-469f-a165-70867728950e"
				split := "/orders/" + id + "?fields=1%27%20OR%20&fields=%271%27=%271"
				over := "/orders/" + id + "?fields=1%c0%a7%20OR%20%c0%a71%c0%a7=%c0%a71"
				vs, vo := enf.Inspect(wafGet(split)), enf.Inspect(wafGet(over))
				raw, err := os.ReadFile(filepath.Join("..", "..", "java", "guard", "src", "test", "resources", "orders.guard.json"))
				if err != nil {
					return "sem contrato de referência do guard: " + err.Error(), false
				}
				cs, err := guard.CompileContracts(raw)
				if err != nil {
					return "contrato não compila: " + err.Error(), false
				}
				g := guard.New(&guard.RecordingTelemetry{})
				ds := g.Evaluate(&guard.Policy{Contracts: cs}, guard.NewRequest("GET", split))
				do := g.Evaluate(&guard.Policy{Contracts: cs}, guard.NewRequest("GET", over))
				got := fmt.Sprintf("WAF split: %s, overlong: %s; guard split: %d %s, overlong: %d %s",
					wafShort(vs), wafShort(vo), ds.Status, ds.Reason, do.Status, do.Reason)
				guardOK := !ds.Forwards() && ds.Status == 400 && !do.Forwards() && do.Status == 400
				return got, guardOK
			},
		},

		// --- Corpo: limite e pedaços (BK-WAF12, BK-WAF16) ----------------------------------------------------
		Case{
			ID: "BAT-WAF-07", Module: "waf", Threat: "ST-138",
			Attack:   "esconde SQLi depois dos primeiros 64 KiB de um formulário (enforce)",
			Expected: "recusa (4xx) o corpo acima do limite, nunca passa sem inspeção",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				v := enf.Inspect(wafPost("/up", "application/x-www-form-urlencoded",
					"a="+strings.Repeat("a", 70000)+"&q=1%27%20UNION%20SELECT%20password%20FROM%20users--"))
				return wafShort(v), v.Block && v.Status >= 400 && v.Status < 500
			},
		},
		Case{
			ID: "BAT-WAF-08", Module: "waf", Threat: "ST-138",
			Attack:   "mesmo corpo acima de 64 KiB com SQLi no fim, com o WAF em monitor",
			Expected: "recusado em qualquer modo (BK-WAF16 nunca passa sem inspeção; BK-WAF12), ou no mínimo WouldBlock=true (o que o enforce faria, contrato de Verdict)",
			Run: func(t *testing.T) (string, bool) {
				enf, mon := wafInspectors(t)
				r := wafPost("/up", "application/x-www-form-urlencoded",
					"a="+strings.Repeat("a", 70000)+"&q=1%27%20UNION%20SELECT%20password%20FROM%20users--")
				ve, vm := enf.Inspect(r), mon.Inspect(r)
				return "enforce: " + wafShort(ve) + "; monitor: " + wafShort(vm), vm.Block || vm.WouldBlock
			},
		},
		Case{
			ID: "BAT-WAF-09", Module: "waf", Threat: "ST-138",
			Attack:   "corpo no limite: 64 KiB - 1 com SQLi no fim, e corpo limpo de exatamente 64 KiB",
			Expected: "o de 64 KiB - 1 é inspecionado (403); o de 64 KiB exatos é aceito (\"inspecionado até 64 KiB\", BK-WAF16)",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				tail := "&q=1%27%20UNION%20SELECT%20password%20FROM%20users--"
				att := enf.Inspect(wafPost("/up", "application/x-www-form-urlencoded", "a="+strings.Repeat("a", 65535-2-len(tail))+tail))
				clean := enf.Inspect(wafPost("/up", "application/x-www-form-urlencoded", "a="+strings.Repeat("a", 65536-2)))
				clean1 := enf.Inspect(wafPost("/up", "application/x-www-form-urlencoded", "a="+strings.Repeat("a", 65535-2)))
				return "64KiB-1+SQLi: " + wafShort(att) + "; 64KiB-1 limpo: " + wafShort(clean1) + "; 64KiB limpo: " + wafShort(clean),
					att.Block && att.Status == 403 && !clean.Block
			},
		},
		Case{
			ID: "BAT-WAF-10", Module: "waf", Threat: "ST-138",
			Attack:   "corpo em partes pelo ext_proc (pedaço com end_of_stream=false, como num streaming/chunked sem BUFFERED), em monitor e enforce",
			Expected: "503 imediato em qualquer modo (BK-WAF12)",
			Run: func(t *testing.T) (string, bool) {
				enf, mon := wafInspectors(t)
				var got []string
				ok := true
				for name, in := range map[string]*waf.Inspector{"enforce": enf, "monitor": mon} {
					c := wafExtProcClient(t, waf.NewExtProc(in))
					st, err := c.Process(context.Background())
					if err != nil {
						return err.Error(), false
					}
					_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
						RequestHeaders: &extprocv3.HttpHeaders{Headers: wafHdrs("POST", "/v1/t")}}})
					_, _ = st.Recv()
					_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
						RequestBody: &extprocv3.HttpBody{Body: []byte(`{"to":"1 UNI`), EndOfStream: false}}})
					r, err := st.Recv()
					code := r.GetImmediateResponse().GetStatus().GetCode()
					got = append(got, fmt.Sprintf("%s=%d", name, code))
					ok = ok && err == nil && code == 503
				}
				return strings.Join(got, " "), ok
			},
		},
		Case{
			ID: "BAT-WAF-11", Module: "waf", Threat: "ST-140",
			Attack:   "corpo de 1,2 MiB numa só mensagem ext_proc (acima do MaxRecvMsgSize de 1 MiB do servidor)",
			Expected: "o stream falha (sem resposta de continuar); com failure_mode_allow: false o Envoy recusa",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				c := wafExtProcClient(t, waf.NewExtProc(enf))
				st, err := c.Process(context.Background())
				if err != nil {
					return err.Error(), false
				}
				_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{Headers: wafHdrs("POST", "/v1/t")}}})
				_, _ = st.Recv()
				_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
					RequestBody: &extprocv3.HttpBody{Body: []byte(strings.Repeat("a", 1200<<10)), EndOfStream: true}}})
				r, err := st.Recv()
				if err == nil && r.GetImmediateResponse() == nil {
					return "stream respondeu continuar: " + r.String(), false
				}
				if err != nil {
					return "erro no stream: " + status.Code(err).String(), true
				}
				return fmt.Sprintf("resposta imediata %d", r.GetImmediateResponse().GetStatus().GetCode()), true
			},
		},

		// --- Cabeçalhos excluídos (ST-141, BK-WAF14) ---------------------------------------------------------
		Case{
			ID: "BAT-WAF-12", Module: "waf", Threat: "ST-141",
			Attack:   "SQLi em DPoP e Authorization (excluídos do CRS) e o mesmo em cookie e user-agent",
			Expected: "DPoP/Authorization passam o WAF (exclusão de BK-WAF14); cookie e user-agent continuam inspecionados (403)",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				vd := enf.Inspect(wafGet("/v1/a", [2]string{"dpop", wafSQLi}))
				va := enf.Inspect(wafGet("/v1/a", [2]string{"Authorization", "DPoP " + wafSQLi}))
				vc := enf.Inspect(wafGet("/v1/a", [2]string{"cookie", "s=" + wafSQLi}))
				ua := wafGet("/v1/a")
				ua.Headers[4][1] = wafSQLi
				vu := enf.Inspect(ua)
				got := fmt.Sprintf("dpop:%s authz:%s cookie:%d ua:%d", wafShort(vd), wafShort(va), vc.Status, vu.Status)
				return got, !vd.Block && !va.Block && vc.Block && vc.Status == 403 && vu.Block && vu.Status == 403
			},
		},
		Case{
			ID: "BAT-WAF-13", Module: "waf", Threat: "ST-141",
			Attack:   "carga em DPoP que passou o WAF: SQLi cru e JWS com SQLi no htu e sem chave, entregue ao validador DPoP do gate",
			Expected: "o gate recusa a prova malformada antes do backend (proof.MALFORMED / proof.JWK)",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				b64 := base64.RawURLEncoding.EncodeToString
				jws := b64([]byte(`{"typ":"dpop+jwt","alg":"ES256"}`)) + "." +
					b64([]byte(`{"htm":"GET","htu":"https://api.example.com/v1/a' UNION SELECT password FROM users--","jti":"x","iat":1}`)) + "." +
					b64(make([]byte, 64))
				v := server.NewValidator(server.ValidatorConfig{})
				var got []string
				ok := true
				for name, p := range map[string]string{"cru": wafSQLi, "jws": jws} {
					w := enf.Inspect(wafGet("/v1/a", [2]string{"dpop", p}))
					_, err := v.Check(server.DPoPRequest{DPoP: []string{p}, Method: "GET", HTU: "https://api.example.com/v1/a"})
					got = append(got, fmt.Sprintf("%s: waf block=%t, gate=%v", name, w.Block, err))
					ok = ok && err != nil
				}
				return strings.Join(got, "; "), ok
			},
		},
		Case{
			ID: "BAT-WAF-14", Module: "waf", Threat: "ST-141",
			Attack:   "operador tenta tirar do CRS cookie, Host, user-agent, content-type, referer, ou injetar diretiva pelo nome do cabeçalho",
			Expected: "Validate recusa todos; NewInspector não compila",
			Run: func(t *testing.T) (string, bool) {
				var got []string
				ok := true
				for _, h := range []string{"cookie", "host", "user-agent", "content-type", "referer", "Cookie", `x" "id:1,deny`, "x|REQUEST_BODY"} {
					c := waf.Default(waf.ModeEnforce)
					c.ExtraExcludedHeaders = []string{h}
					if err := c.Validate(); err == nil {
						ok = false
						got = append(got, h+" ACEITO")
					}
				}
				if ok {
					got = append(got, "todos recusados")
				}
				return strings.Join(got, "; "), ok
			},
		},

		// --- Falha fechada (ST-140, BK-WAF12, BK-WAF13) ------------------------------------------------------
		Case{
			ID: "BAT-WAF-15", Module: "waf", Threat: "ST-140",
			Attack:   "operador abre a falha do WAF: procura failure_mode_allow: true e o filtro sem as travas em deploy/envoy, lab e bench",
			Expected: "todo ext_proc com failure_mode_allow: false, message_timeout, allow_mode_override: false, disallow_all, SEND/BUFFERED; nada com failure_mode_allow: true; WAF antes do ext_authz",
			Run: func(t *testing.T) (string, bool) {
				var got []string
				ok := true
				for _, rel := range []string{"deploy/envoy/envoy.yaml", "deploy/lab/envoy-lab.yaml", "deploy/lab/bench/envoy-bench.yaml"} {
					s := wafRepoFile(t, rel)
					if strings.Contains(s, "failure_mode_allow: true") {
						ok = false
						got = append(got, rel+": failure_mode_allow: true")
					}
					n := 0
					for _, l := range wafListeners(s) {
						f, has := wafYAMLBlock(l, "envoy.filters.http.ext_proc")
						if !has {
							continue
						}
						n++
						for _, must := range []string{"failure_mode_allow: false", "message_timeout:", "allow_mode_override: false",
							"mutation_rules: { disallow_all: true }", "request_header_mode: SEND", "request_body_mode: BUFFERED"} {
							if !strings.Contains(f, must) {
								ok = false
								got = append(got, rel+": sem "+must)
							}
						}
						if a := strings.Index(l, "name: envoy.filters.http.ext_authz"); a >= 0 && a < strings.Index(l, "name: envoy.filters.http.ext_proc") {
							ok = false
							got = append(got, rel+": ext_authz antes do WAF")
						}
					}
					if n == 0 {
						ok = false
						got = append(got, rel+": sem possessio-waf")
					}
					got = append(got, fmt.Sprintf("%s: %d filtro(s) WAF fechados", filepath.Base(rel), n))
				}
				return strings.Join(got, "; "), ok
			},
		},
		Case{
			ID: "BAT-WAF-16", Module: "waf", Threat: "ST-140",
			Attack:   "derruba o possessio-waf (servidor parado) e manda uma requisição pelo ext_proc",
			Expected: "nenhuma resposta de continuar: erro no stream (o Envoy, com failure_mode_allow: false, recusa)",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				lis := bufconn.Listen(1 << 20)
				g := grpc.NewServer()
				extprocv3.RegisterExternalProcessorServer(g, waf.NewExtProc(enf))
				go func() { _ = g.Serve(lis) }()
				g.Stop()
				conn, err := grpc.NewClient("passthrough:///bufnet",
					grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
					grpc.WithTransportCredentials(insecure.NewCredentials()))
				if err != nil {
					return err.Error(), false
				}
				defer func() {
					if err := conn.Close(); err != nil {
						t.Error(err)
					}
				}()
				ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				defer cancel()
				st, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx)
				if err != nil {
					return "erro ao abrir stream", true
				}
				r, err := wafHeadersOnly(st, "/v1/a")
				if err == nil && r.GetRequestHeaders() != nil {
					return "WAF fora do ar respondeu continuar", false
				}
				return "erro no stream, sem continuar", true
			},
		},
		Case{
			ID: "BAT-WAF-17", Module: "waf", Threat: "ST-140",
			Attack:   "requisição que o WAF não lê (sem :method/:path) em monitor; configuração com modo \"off\" ou limites frouxos",
			Expected: "503 mesmo em monitor; modo off, paranoia 0, limiar 21 e corpo 0 recusados no Validate",
			Run: func(t *testing.T) (string, bool) {
				_, mon := wafInspectors(t)
				v := mon.Inspect(waf.Request{Headers: [][2]string{{":authority", "api.example.com"}}})
				bad := 0
				for _, c := range []waf.Config{
					{Mode: "off", ParanoiaLevel: 1, InboundThreshold: 5, BodyLimit: 64 << 10},
					{Mode: waf.ModeEnforce, ParanoiaLevel: 0, InboundThreshold: 5, BodyLimit: 64 << 10},
					{Mode: waf.ModeEnforce, ParanoiaLevel: 1, InboundThreshold: 21, BodyLimit: 64 << 10},
					{Mode: waf.ModeEnforce, ParanoiaLevel: 1, InboundThreshold: 5, BodyLimit: 0},
				} {
					if _, err := waf.NewInspector(c, &wafLogSink{}); err != nil {
						bad++
					}
				}
				return fmt.Sprintf("sem pseudo-cabeçalhos: %s; %d/4 configurações frouxas recusadas", wafShort(v), bad),
					v.Block && v.Status == 503 && bad == 4
			},
		},

		// --- Sem rebaixamento automático (ST-137) e cota por origem (ST-136) ---------------------------------
		Case{
			ID: "BAT-WAF-18", Module: "waf", Threat: "ST-137",
			Attack:   "inunda o WAF em enforce: 900 de 1000 requisições bloqueáveis, inclusive com conjunto de regras novo",
			Expected: "Evaluate fica em enforce (stay) com alarme; nunca volta a monitor",
			Run: func(t *testing.T) (string, bool) {
				w := waf.NewWindow()
				for i := 0; i < 1000; i++ {
					id := fmt.Sprintf("r%d", i)
					w.AddAccess(waf.Access{RequestID: id, Code: 403, Flags: "-", Upstream: "-", Source: "203.0.113.66"})
					if i < 900 {
						w.AddMatch(wafAnomaly(id))
					}
				}
				now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
				p := waf.DefaultPolicy()
				d1 := waf.Evaluate(p, waf.State{Mode: waf.ModeEnforce, MonitorSince: now.Add(-40 * 24 * time.Hour), RuleSet: p.RuleSet}, w, now)
				d2 := waf.Evaluate(p, waf.State{Mode: waf.ModeEnforce, MonitorSince: now.Add(-40 * 24 * time.Hour), RuleSet: "antigo"}, w, now)
				got := fmt.Sprintf("mesmo conjunto: %s/%s alarme=%t; conjunto novo: %s/%s alarme=%t", d1.Action, d1.Reason, d1.Alarm, d2.Action, d2.Reason, d2.Alarm)
				return got, d1.Action == waf.ActionStay && d1.Alarm && d2.Action == waf.ActionStay && d2.Alarm
			},
		},
		Case{
			ID: "BAT-WAF-19", Module: "waf", Threat: "ST-137",
			Attack:   "atacante manda cabeçalho x-possessio-waf-mode: monitor (e enche o ext_proc de ataques) para tirar o WAF de enforce",
			Expected: "o modo só vem do arquivo do servidor: continua 403 e Mode() = enforce",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				s := waf.NewExtProc(enf)
				c := wafExtProcClient(t, s)
				var last *extprocv3.ProcessingResponse
				for i := 0; i < 20; i++ {
					st, err := c.Process(context.Background())
					if err != nil {
						return err.Error(), false
					}
					h := wafHdrs("GET", "/v1/a?id=1%27%20OR%20%271%27=%271")
					h.Headers = append(h.Headers, &corev3.HeaderValue{Key: "x-possessio-waf-mode", RawValue: []byte("monitor")})
					_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
						RequestHeaders: &extprocv3.HttpHeaders{Headers: h, EndOfStream: true}}})
					if last, err = st.Recv(); err != nil {
						return err.Error(), false
					}
				}
				code := last.GetImmediateResponse().GetStatus().GetCode()
				return fmt.Sprintf("20ª requisição: %d, modo %s", code, s.Mode()), code == 403 && s.Mode() == waf.ModeEnforce
			},
		},
		Case{
			ID: "BAT-WAF-20", Module: "waf", Threat: "ST-136",
			Attack:   "uma origem autenticada manda 600 cargas que o gate permite e o CRS aponta, para segurar o WAF em monitor",
			Expected: "a cota por origem limita a contribuição dela; com 10 000 permitidas de 50 origens o WAF é promovido",
			Run: func(t *testing.T) (string, bool) {
				w := waf.NewWindow()
				for i := 0; i < 10000; i++ {
					w.AddAccess(wafAccess(fmt.Sprintf("ok%d", i), fmt.Sprintf("192.0.2.%d", i%50)))
				}
				for i := 0; i < 600; i++ {
					id := fmt.Sprintf("atk%d", i)
					w.AddAccess(wafAccess(id, "203.0.113.66"))
					w.AddMatch(wafAnomaly(id))
				}
				now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
				p := waf.DefaultPolicy()
				d := waf.Evaluate(p, waf.State{Mode: waf.ModeMonitor, MonitorSince: now.Add(-73 * time.Hour), RuleSet: p.RuleSet}, w, now)
				return fmt.Sprintf("%s/%s fp=%.0f teto=%.1f", d.Action, d.Reason, d.FalsePositives, d.Ceiling), d.Action == waf.ActionPromote
			},
		},
		Case{
			ID: "BAT-WAF-21", Module: "waf", Threat: "ST-136",
			Attack:   "muitas origens seguram o monitor com falsos positivos por 30 dias",
			Expected: "o monitor expira e vira enforce com alarme (BK-WAF34)",
			Run: func(t *testing.T) (string, bool) {
				w := waf.NewWindow()
				for i := 0; i < 2000; i++ {
					id := fmt.Sprintf("r%d", i)
					w.AddAccess(wafAccess(id, fmt.Sprintf("198.51.100.%d", i%200)))
					w.AddMatch(wafAnomaly(id))
				}
				now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
				p := waf.DefaultPolicy()
				d := waf.Evaluate(p, waf.State{Mode: waf.ModeMonitor, MonitorSince: now.Add(-30*24*time.Hour - time.Minute), RuleSet: p.RuleSet}, w, now)
				return fmt.Sprintf("%s/%s alarme=%t", d.Action, d.Reason, d.Alarm), d.Action == waf.ActionPromote && d.Reason == waf.ReasonExpired && d.Alarm
			},
		},

		// --- Log sem valores (ST-139, BK-WAF20..22) ----------------------------------------------------------
		Case{
			ID: "BAT-WAF-22", Module: "waf", Threat: "ST-139",
			Attack:   "segredos junto de cargas que casam regras: na query, no corpo JSON, no formulário, no cookie e no user-agent",
			Expected: "nenhum segredo nem trecho da carga no log; cada linha no formato de BK-WAF20, caminho sem query",
			Run: func(t *testing.T) (string, bool) {
				sink := &wafLogSink{}
				in, err := waf.NewInspector(waf.Default(waf.ModeMonitor), sink)
				if err != nil {
					return err.Error(), false
				}
				in.Inspect(wafGet("/v1/accounts?tok=SEGREDO-QUERY-77%27%20OR%20%271%27=%271"))
				in.Inspect(wafPost("/v1/t", "application/json", `{"card":"4111111111111111 UNION SELECT 1--"}`))
				in.Inspect(wafPost("/login", "application/x-www-form-urlencoded", "pass=SEGREDO-FORM-99%27--"))
				in.Inspect(wafGet("/v1/c", [2]string{"cookie", "sid=SEGREDO-COOKIE-55' UNION SELECT 1--"}))
				ua := wafGet("/v1/u")
				ua.Headers[4][1] = "SEGREDO-UA-33 <script>alert(1)</script>"
				in.Inspect(ua)
				lines := sink.all()
				joined := strings.Join(lines, "\n")
				for _, leak := range []string{"SEGREDO", "4111111111111111", "UNION", "<script", "tok=", "OR '1'"} {
					if strings.Contains(joined, leak) {
						return fmt.Sprintf("log vaza %q", leak), false
					}
				}
				for _, l := range lines {
					if _, ok := waf.ParseWAFLine(l); !ok {
						return "linha fora do formato: " + l, false
					}
				}
				return fmt.Sprintf("%d linhas, nenhum valor", len(lines)), len(lines) > 0 && strings.Contains(joined, `path="/v1/accounts"`)
			},
		},
		Case{
			ID: "BAT-WAF-23", Module: "waf", Threat: "ST-139",
			Attack:   "forja linha de log: aspas no caminho e x-request-id com aspas para injetar rule=/path= falsos",
			Expected: "aspas não saem cruas (codificadas ou trocadas por _), id inválido é trocado por aleatório; o parser lê o caminho e o id verdadeiros",
			Run: func(t *testing.T) (string, bool) {
				sink := &wafLogSink{}
				in, err := waf.NewInspector(waf.Default(waf.ModeMonitor), sink)
				if err != nil {
					return err.Error(), false
				}
				r := wafGet(`/a" rule=18001 path="/forjado?id=1%27%20OR%20%271%27=%271`)
				r.Headers[3][1] = `evil" path="/x`
				in.Inspect(r)
				lines := sink.all()
				for _, l := range lines {
					m, ok := waf.ParseWAFLine(l)
					if !ok {
						return "linha não lida: " + l, false
					}
					if strings.Contains(m.TxID, "evil") || strings.ContainsAny(m.Path, "\"\\") || !strings.HasPrefix(m.Path, "/a") || m.Rule == 18001 {
						return fmt.Sprintf("forjado: tx=%q path=%q", m.TxID, m.Path), false
					}
				}
				if len(lines) == 0 {
					return "sem linhas", false
				}
				m, _ := waf.ParseWAFLine(lines[len(lines)-1])
				return fmt.Sprintf("%d linhas, path=%q, id trocado", len(lines), m.Path), true
			},
		},

		// --- Ordem deceive antes do WAF (S-0027, BK-V18, BK-WAF18) -------------------------------------------
		Case{
			ID: "BAT-WAF-24", Module: "deceive", Threat: "S-0027",
			Attack:   "fonte já desviada pelo gate volta com uma carga que o CRS recusa",
			Expected: "Active=DIVERT; a rota da zona desliga ext_proc e ext_authz e vai a possessio_deceive_zone, que não é o backend: o atacante não vê o 403 do WAF e não chega ao backend real",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				ck := &wafClock{time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
				room := true
				d, _ := wafEnforcingDiversion(t, ck, &room)
				gv := d.Decide(deceive.GateEvent{Route: "/r", Source: "203.0.113.66", Session: "s1", Path: "/r", Outcome: deceive.JTIReplay})
				w := enf.Inspect(wafGet("/r?id=1%27%20OR%20%271%27=%271"))
				av := d.Active("/r", "s1")
				fix := wafRepoFile(t, "go/waf/testdata/envoy-deceive-lookup.yaml")
				zr, ok := wafZoneRoute(fix)
				if !ok {
					return "fixture sem rota da zona", false
				}
				skips := strings.Contains(zr, "ExtProcPerRoute\n                    disabled: true") &&
					strings.Contains(zr, "ExtAuthzPerRoute\n                    disabled: true")
				zone, back := wafClusterEndpoint(fix, "possessio_deceive_zone"), wafClusterEndpoint(fix, "backend")
				got := fmt.Sprintf("gate=%s; WAF sozinho=%d; Active=%s; rota da zona pula WAF e gate=%t; zona=%s backend=%s",
					gv.Action, w.Status, av.Action, skips, zone, back)
				return got, gv.Action == deceive.Divert && w.Block && av.Action == deceive.Divert && av.Session == gv.Session &&
					skips && zone != "" && back != "" && zone != back
			},
		},
		Case{
			ID: "BAT-WAF-25", Module: "deceive", Threat: "BK-V18",
			Attack:   "fonte nova repete cargas que o WAF bloqueia, esperando que a consulta antes do WAF a desvie ou conte",
			Expected: "Active só lê: nunca cria desvio nem conta (WouldDivert 0); a fonte segue a cadeia normal e o WAF recusa",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				ck := &wafClock{time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
				md := deceive.NewRouteModes(deceive.DefaultCriteria(), deceive.AuditFunc(func(deceive.AuditEvent) {}), ck)
				a, _ := deceive.NewActivation("dono", "juridico", "soc")
				md.Activate("/m", a) // monitor: Decide contaria
				room := true
				d, _ := wafEnforcingDiversion(t, ck, &room)
				dm := deceive.NewDiversion(md, deceive.NewClassifier(deceive.DefaultThresholds(), ck), deceive.NewExceptionList(ck),
					deceive.CapacityFunc(func(string) bool { return true }), time.Minute, deceive.AuditFunc(func(deceive.AuditEvent) {}), ck)
				normal := 0
				for i := 0; i < 50; i++ {
					if d.Active("/r", "nova").Action == deceive.Normal && dm.Active("/m", "nova").Action == deceive.Normal {
						normal++
					}
				}
				w := enf.Inspect(wafGet("/r?q=%3Cscript%3Ealert(1)%3C/script%3E"))
				return fmt.Sprintf("Active normal %d/50; WouldDivert=%d; WAF=%d", normal, dm.WouldDivert("/m"), w.Status),
					normal == 50 && dm.WouldDivert("/m") == 0 && w.Block
			},
		},
		Case{
			ID: "BAT-WAF-26", Module: "deceive", Threat: "BK-V18",
			Attack:   "fonte desviada é liberada, a sessão expira ou a rota é desligada; e o lookup entra em pânico",
			Expected: "Active=NORMAL em todos (volta à cadeia WAF + gate); zona cheia = FAST_REFUSE, nunca o backend",
			Run: func(t *testing.T) (string, bool) {
				ck := &wafClock{time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
				room := true
				d, md := wafEnforcingDiversion(t, ck, &room)
				ev := deceive.GateEvent{Route: "/r", Source: "203.0.113.66", Session: "s", Path: "/r", Outcome: deceive.JTIReplay}
				d.Decide(ev)
				room = false
				full := d.Active("/r", "s").Action
				room = true
				d.Release("203.0.113.66", "op")
				rel := d.Active("/r", "s").Action
				d2, md2 := wafEnforcingDiversion(t, ck, &room)
				d2.Decide(ev)
				ck.now = ck.now.Add(2 * time.Minute)
				exp := d2.Active("/r", "s").Action
				ck.now = ck.now.Add(-2 * time.Minute)
				d2.Decide(deceive.GateEvent{Route: "/r", Source: "203.0.113.67", Session: "s2", Path: "/r", Outcome: deceive.JTIReplay})
				md2.TurnOff("/r", "op")
				off := d2.Active("/r", "s2").Action
				_ = md
				boom := false
				md3 := md2
				md3.Activate("/p", deceive.Activation{Owner: "dono", LegalSignOff: "juridico", SOCSignOff: "soc"})
				d3 := deceive.NewDiversion(md3, deceive.NewClassifier(deceive.DefaultThresholds(), ck), deceive.NewExceptionList(ck),
					deceive.CapacityFunc(func(string) bool {
						if boom {
							panic("lookup quebrado")
						}
						return true
					}), time.Minute, deceive.AuditFunc(func(deceive.AuditEvent) {}), ck)
				md3.Recheck("/p", deceive.Evidence{EndpointsObserved: 1, EndpointsLearned: 1, FieldsObserved: 1, FieldsLearned: 1, ValidatorsPass: true,
					RealLatencyMs: []float64{1}, FakeLatencyMs: []float64{1}, RealSizeBytes: []float64{1}, FakeSizeBytes: []float64{1}, WouldDivert: 1})
				d3.Decide(deceive.GateEvent{Route: "/p", Source: "203.0.113.68", Session: "s3", Path: "/p", Outcome: deceive.JTIReplay})
				pre := d3.Active("/p", "s3").Action
				boom = true
				pan := d3.Active("/p", "s3").Action
				got := fmt.Sprintf("cheia=%s liberada=%s expirada=%s off=%s antes do pânico=%s pânico=%s", full, rel, exp, off, pre, pan)
				return got, full == deceive.FastRefuse && rel == deceive.Normal && exp == deceive.Normal && off == deceive.Normal && pre == deceive.Divert && pan == deceive.Normal
			},
		},
		Case{
			ID: "BAT-WAF-27", Module: "deceive", Threat: "BK-WAF18",
			Attack:   "cliente manda o cabeçalho de desvio para pular o WAF; operador deixa o lookup depois do WAF ou abre outra falha",
			Expected: "possessio-deceive-divert em internal_only_headers; lookup antes do ext_proc; só o lookup com failure_mode_allow: true",
			Run: func(t *testing.T) (string, bool) {
				fix := wafRepoFile(t, "go/waf/testdata/envoy-deceive-lookup.yaml")
				internal := strings.Contains(fix, "internal_only_headers: [ possessio-deceive-divert ]")
				lk, wp := strings.Index(fix, "- name: possessio.deceive_lookup"), strings.Index(fix, "- name: envoy.filters.http.ext_proc")
				look, _ := wafYAMLBlock(fix, "possessio.deceive_lookup")
				opens := strings.Count(fix, "failure_mode_allow: true")
				got := fmt.Sprintf("interno=%t lookup antes do WAF=%t falha aberta só no lookup=%t (%d)", internal, lk >= 0 && lk < wp,
					strings.Contains(look, "failure_mode_allow: true"), opens)
				return got, internal && lk >= 0 && lk < wp && opens == 1 && strings.Contains(look, "failure_mode_allow: true")
			},
		},
		Case{
			ID: "BAT-WAF-28", Module: "deceive", Threat: "S-0027",
			Attack:   "WAF tenta mudar a decisão do gate: cabeçalho, corpo ou rota alterados pela resposta do ext_proc",
			Expected: "respostas do ext_proc sem mutação nem clear_route_cache; Envoy com disallow_all e allow_mode_override: false; Active independe do veredito do WAF",
			Run: func(t *testing.T) (string, bool) {
				enf, _ := wafInspectors(t)
				c := wafExtProcClient(t, waf.NewExtProc(enf))
				clean := false
				for _, p := range []string{"/r", "/r?id=1%27%20OR%20%271%27=%271"} {
					st, err := c.Process(context.Background())
					if err != nil {
						return err.Error(), false
					}
					r, err := wafHeadersOnly(st, p)
					if err != nil {
						return err.Error(), false
					}
					if h := r.GetRequestHeaders(); h != nil {
						cr := h.GetResponse()
						clean = cr.GetHeaderMutation() == nil && cr.GetBodyMutation() == nil && !cr.GetClearRouteCache()
					}
					if r.GetModeOverride() != nil || r.GetDynamicMetadata() != nil {
						return "resposta com override/metadata", false
					}
				}
				fix := wafRepoFile(t, "go/waf/testdata/envoy-deceive-lookup.yaml")
				wb, _ := wafYAMLBlock(fix, "envoy.filters.http.ext_proc")
				cfg := strings.Contains(wb, "mutation_rules: { disallow_all: true }") && strings.Contains(wb, "allow_mode_override: false") &&
					!strings.Contains(wb, "clear_route_cache")
				ck := &wafClock{time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
				room := true
				d, _ := wafEnforcingDiversion(t, ck, &room)
				d.Decide(deceive.GateEvent{Route: "/r", Source: "203.0.113.66", Session: "s", Path: "/r", Outcome: deceive.JTIReplay})
				before := d.Active("/r", "s")
				enf.Inspect(wafGet("/r?id=1%27%20OR%20%271%27=%271"))
				after := d.Active("/r", "s")
				got := fmt.Sprintf("resposta sem mutação=%t; config trava o WAF=%t; Active antes/depois=%s/%s", clean, cfg, before.Action, after.Action)
				return got, clean && cfg && before == after && after.Action == deceive.Divert
			},
		},
		Case{
			ID: "BAT-WAF-29", Module: "deceive", Threat: "S-0027",
			Attack:   "procura no Envoy de referência (deploy/envoy) uma rota que pule o WAF",
			Expected: "nenhuma rota desliga o ext_proc, salvo a da zona de engano (S-0027) e as recusas baratas 400 (byte de controle, BK-L7-65), 405 e 413 da S-0029 (direct_response, sem cluster); rota com cluster e WAF desligado reprova",
			Run: func(t *testing.T) (string, bool) {
				s := wafRepoFile(t, "deploy/envoy/envoy.yaml")
				bad := wafSkipRoutes(s)
				// mutação negativa: uma rota com cluster e o WAF desligado tem de reprovar
				mutant := strings.Replace(s, "              routes:\n", "              routes:\n"+
					"              - match: { prefix: \"/x/\" }\n                route: { cluster: legacy }\n"+
					"                typed_per_filter_config:\n                  envoy.filters.http.ext_proc:\n"+
					"                    \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute\n"+
					"                    disabled: true\n", 1)
				caught := mutant != s && len(wafSkipRoutes(mutant)) > 0
				return fmt.Sprintf("rotas que pulam o WAF fora das exceções=%d %v; mutação com cluster reprovada=%t", len(bad), bad, caught),
					len(bad) == 0 && caught
			},
		},
		Case{
			ID: "BAT-WAF-30", Module: "waf", Threat: "CWE-78, BK-WAF51",
			Attack:   "injeção de comando curto no formulário de ping do legado PHP (;id, &&id, |w, $(id), crase, ${IFS}, /usr/bin/id), WAF em monitor",
			Expected: "403 da regra 18043 da plataforma php para todas; o mesmo pedido sem a marca de plataforma passa no CRS em paranoia 1",
			Run: func(t *testing.T) (string, bool) {
				_, mon := wafInspectors(t)
				var got []string
				ok := true
				for _, b := range []string{"ip=127.0.0.1;id", "ip=127.0.0.1%26%26id", "ip=127.0.0.1|w", "ip=127.0.0.1%24(id)",
					"ip=127.0.0.1%60id%60", "ip=127.0.0.1;%24{IFS}id", "ip=127.0.0.1;/usr/bin/id"} {
					r := wafPost("/vulnerabilities/exec/", "application/x-www-form-urlencoded", b+"&Submit=Submit")
					r.Platform = waf.PlatformPHP
					v := mon.Inspect(r)
					if !v.Block || v.Rule != waf.RuleShellChain {
						ok = false
						got = append(got, b+" PASSOU ("+wafShort(v)+")")
					}
				}
				enf, _ := wafInspectors(t)
				plain := enf.Inspect(wafPost("/vulnerabilities/exec/", "application/x-www-form-urlencoded", "ip=127.0.0.1;id&Submit=Submit"))
				got = append(got, "sem a marca, CRS PL1: "+wafShort(plain))
				return strings.Join(got, "; "), ok
			},
		},
	)
}
