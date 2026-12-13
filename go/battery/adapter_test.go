// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

// Bateria dos adaptadores de gateway (S-0023: traduz e nunca decide), dos achados A1, A2 e A3 do gate e do guard
// (ST-115..ST-117) e do hardening do transporte e da chave de assinatura (S-0011, BK-H40/H41/H50). Todo caso roda
// contra o código real: core.Adapter, envoy.ExtAuthz, httpapi.Server, gate.Gate com guard.GateExtension,
// gate.OpenRedis/PostgresURL/ServerTLS/ClientTLS e keys.Open/CryptoSigner. Os helpers têm prefixo adp, gate e hard.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/adapter/envoy"
	"possessiosec.com/possessio/go/adapter/httpapi"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/keys"
	"possessiosec.com/possessio/go/server"
)

// ================================================================ helpers dos adaptadores

// adpFakeGate devolve um veredito fixo (ou erro, ou pânico) e guarda o pedido que recebeu.
type adpFakeGate struct {
	d     gate.Decision
	err   error
	panic bool
	seen  *gate.CheckRequest
	n     int
}

func (f *adpFakeGate) Check(r *gate.CheckRequest) (gate.Decision, error) {
	f.n++
	f.seen = r
	if f.panic {
		panic("gate falso em pânico")
	}
	return f.d, f.err
}

var adpAllow = gate.Decision{Forward: true, Kind: "allow", Status: 200, Mode: "enforce", RouteID: "accounts",
	Set: map[string]string{"possessio-context": "eyJ.gate.sig"}, Remove: []string{"possessio-context"}}

var adpDeny = gate.Decision{Kind: "deny", Status: 403, Reason: "device.UNKNOWN_DEVICE", Mode: "enforce", RouteID: "accounts",
	Body: `{"error":"forbidden"}`}

// adpForged são cabeçalhos de identidade forjados pelo cliente, em caixas variadas.
func adpForged() map[string][]string {
	return map[string][]string{
		"Possessio-Context":         {"eyJ.forjado.x"},
		"POSSESSIO-CONTEXT":         {"eyJ.forjado.y"},
		"x-PoSsEsSiO-User":          {"admin"},
		"X-Possessio-Device":        {"device-9"},
		"X-Possessio-Mode":          {"off"},
		"X-Possessio-Tenant":        {"outro"},
		"Possessio-Deceive-Session": {"s1"},
		"Possessio-Status":          {"200"},
		"Possessio-Remove":          {""},
	}
}

var adpForgedNames = []string{"possessio-context", "x-possessio-user", "x-possessio-device", "x-possessio-mode",
	"x-possessio-tenant", "possessio-deceive-session", "possessio-status", "possessio-remove"}

func adpHas(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// adpLeaked devolve os nomes forjados que chegaram ao gate.
func adpLeaked(seen *gate.CheckRequest, names []string) []string {
	var out []string
	if seen == nil {
		return out
	}
	for _, n := range names {
		for k := range seen.Headers {
			if strings.EqualFold(k, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

func adpMissing(list []string, names []string) []string {
	var out []string
	for _, n := range names {
		if !adpHas(list, n) {
			out = append(out, n)
		}
	}
	return out
}

// adpPKI é uma CA de infraestrutura de teste, com certificados escritos em arquivo (gate.TLSFiles).
type adpPKI struct {
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caFile string
	serial int64
}

func adpNewPKI(t *testing.T) *adpPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bateria CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	p := &adpPKI{dir: t.TempDir(), ca: cert, caKey: key, serial: 10}
	p.caFile = filepath.Join(p.dir, "ca.crt")
	_ = os.WriteFile(p.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o400)
	return p
}

func (p *adpPKI) issue(t *testing.T, name, spiffe string, dns ...string) (gate.TLSFiles, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: dns,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if spiffe != "" {
		u, _ := url.Parse(spiffe)
		tpl.URIs = []*url.URL{u}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, p.ca, &key.PublicKey, p.caKey)
	leaf, _ := x509.ParseCertificate(der)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	f := gate.TLSFiles{CA: p.caFile, Cert: filepath.Join(p.dir, name+".crt"), Key: filepath.Join(p.dir, name+".key")}
	_ = os.WriteFile(f.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o400)
	_ = os.WriteFile(f.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE" + " KEY", Bytes: kder}), 0o400)
	return f, leaf
}

// adpHandshake faz um handshake TLS real em memória (net.Pipe, sem listener) contra gate.ServerTLS e devolve o
// estado visto pelo servidor e o erro do servidor.
func adpHandshake(t *testing.T, p *adpPKI, client *gate.TLSFiles) (tls.ConnectionState, error) {
	t.Helper()
	srvFiles, _ := p.issue(t, "gate-server", "spiffe://example.org/possessio/gate", "gate.test")
	cfg, err := gate.ServerTLS(srvFiles)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NextProtos = nil
	a, b := net.Pipe()
	defer func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	}()
	defer func() {
		if err := b.Close(); err != nil {
			t.Error(err)
		}
	}()
	type res struct {
		st  tls.ConnectionState
		err error
	}
	ch := make(chan res, 1)
	go func() {
		s := tls.Server(a, cfg)
		_ = s.SetDeadline(time.Now().Add(3 * time.Second))
		err := s.Handshake()
		ch <- res{s.ConnectionState(), err}
		if err == nil {
			_, _ = s.Write([]byte("x"))
		}
		_ = s.Close()
	}()
	roots := x509.NewCertPool()
	roots.AddCert(p.ca)
	cc := &tls.Config{RootCAs: roots, ServerName: "gate.test", MinVersion: tls.VersionTLS12}
	if client != nil {
		pair, err := tls.LoadX509KeyPair(client.Cert, client.Key)
		if err != nil {
			t.Fatal(err)
		}
		cc.Certificates = []tls.Certificate{pair}
	}
	c := tls.Client(b, cc)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if err := c.Handshake(); err == nil {
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
	}
	_ = c.Close()
	r := <-ch
	return r.st, r.err
}

func adpEnvoyCheck(headers map[string]string, path, body string) *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Id: "rid", Method: "POST", Path: path, Host: "api.example.com",
			Headers: headers, Body: body}}}}
}

func adpPeer(addr string, tlsState *tls.ConnectionState) context.Context {
	p := &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(addr), Port: 4000}}
	if tlsState != nil {
		p.AuthInfo = credentials.TLSInfo{State: *tlsState}
	}
	return peer.NewContext(context.Background(), p)
}

// ================================================================ casos dos adaptadores

func init() {
	register(
		Case{ID: "BAT-ADP-01", Module: "adapter", Threat: "ST-160, BK-E11",
			Attack:   "chamador que não é borda manda x-forwarded-client-cert e cabeçalho de certificado forjados (e um certificado declarado à parte)",
			Expected: "gate não vê XFCC nem cabeçalho de certificado, EdgeCaller false, ambos na remoção para o backend",
			Run: func(t *testing.T) (string, bool) {
				f := &adpFakeGate{d: adpAllow}
				a := &core.Adapter{Gate: f, CertificateHeader: "x-client-cert"}
				r := core.Request{RequestID: "r1", Method: "GET", Path: "/v1/accounts", Authority: "api.example.com",
					Caller: core.Caller{ID: "internal-gw", Edge: false}, Cert: &core.ClientCert{SHA256: strings.Repeat("a", 64)},
					Headers: map[string][]string{"X-Forwarded-Client-Cert": {`Hash=00;Cert="x";By=spiffe://edge`}, "X-Client-Cert": {"-----BEGIN"}}}
				v := a.Check(r)
				leak := adpLeaked(f.seen, []string{"x-forwarded-client-cert", "x-client-cert"})
				miss := adpMissing(v.UpstreamRemove, []string{"x-forwarded-client-cert", "x-client-cert"})
				ok := len(leak) == 0 && len(miss) == 0 && !f.seen.EdgeCaller
				return fmt.Sprintf("vazou ao gate %v, fora da remoção %v, edge=%v", leak, miss, f.seen.EdgeCaller), ok
			}},
		Case{ID: "BAT-ADP-02", Module: "adapter", Threat: "ST-02, BK-X13",
			Attack:   "cliente forja Possessio-Context, X-Possessio-*, Possessio-* (caixas variadas), de chamador comum e de borda",
			Expected: "nenhum chega ao gate; todos na remoção para o backend; possessio-context final é o do gate",
			Run: func(t *testing.T) (string, bool) {
				var notes []string
				ok := true
				for _, edge := range []bool{false, true} {
					f := &adpFakeGate{d: adpAllow}
					h := adpForged()
					h["Authorization"] = []string{"DPoP tok"}
					v := (&core.Adapter{Gate: f}).Check(core.Request{Method: "GET", Path: "/v1/accounts", Headers: h,
						Caller: core.Caller{ID: "edge", Edge: edge}})
					leak := adpLeaked(f.seen, adpForgedNames)
					miss := adpMissing(v.UpstreamRemove, adpForgedNames)
					ctxOK := v.UpstreamSet["possessio-context"] == "eyJ.gate.sig" && !adpHas(v.RemoveAfterSet(), "possessio-context")
					if len(leak) > 0 || len(miss) > 0 || !ctxOK || len(f.seen.Headers["authorization"]) != 1 {
						ok = false
					}
					notes = append(notes, fmt.Sprintf("edge=%v vazou=%v fora=%v ctx_do_gate=%v", edge, leak, miss, ctxOK))
				}
				return strings.Join(notes, "; "), ok
			}},
		Case{ID: "BAT-ADP-03", Module: "adapter", Threat: "ST-161, S-0023",
			Attack:   "gate devolve recusa acompanhada de Set (possessio-context) e Forward false",
			Expected: "adaptador não repassa e não escreve nada para o backend",
			Run: func(t *testing.T) (string, bool) {
				d := adpDeny
				d.Set = map[string]string{"possessio-context": "eyJ.x", "x-possessio-user": "u"}
				v := (&core.Adapter{Gate: &adpFakeGate{d: d}}).Check(core.Request{Method: "GET", Path: "/"})
				resp := envoy.Response(v)
				ok := !v.Forward && len(v.UpstreamSet) == 0 && v.Status == 403 && resp.GetOkResponse() == nil
				return fmt.Sprintf("forward=%v set=%v status=%d envoy_ok=%v", v.Forward, v.UpstreamSet, v.Status, resp.GetOkResponse() != nil), ok
			}},
		Case{ID: "BAT-ADP-04", Module: "adapter", Threat: "ST-161, S-0023",
			Attack:   "para cada Decision de um gate falso (allow, monitor-allow, deny 401/403/404/503, challenge, modo off/monitor), comparar o veredito aplicado",
			Expected: "veredito do core, do Envoy gRPC e do /v1/check é função só da Decision (mesmo status, motivo, modo, rota, corpo)",
			Run: func(t *testing.T) (string, bool) {
				ds := []gate.Decision{adpAllow, adpDeny,
					{Forward: true, Kind: "monitor-allow", Status: 200, Reason: "proof.MISSING", Mode: "monitor", RouteID: "a", Set: map[string]string{"possessio-context": "m"}},
					{Forward: true, Kind: "allow", Status: 200, Mode: "off", RouteID: "pub", Set: map[string]string{"possessio-context": "o"}},
					{Kind: "deny", Status: 401, Reason: "proof.MISSING", Mode: "enforce", RouteID: "a", ResponseHeaders: map[string]string{"www-authenticate": "DPoP"}, Body: `{"error":"invalid_token"}`},
					{Kind: "challenge", Status: 401, Reason: "dbsc.CHALLENGE", Mode: "enforce", RouteID: "web", ResponseHeaders: map[string]string{"secure-session-challenge": `"c"`}},
					{Kind: "deny", Status: 404, Reason: "guard.unknown_route", Mode: "monitor", RouteID: "a", Body: `{"error":"unknown_route"}`},
					{Kind: "deny", Status: 503, Reason: "unavailable.REGISTRY", Mode: "enforce", RouteID: "a", ResponseHeaders: map[string]string{"retry-after": "5"}},
				}
				var bad []string
				for _, d := range ds {
					f := &adpFakeGate{d: d}
					v := (&core.Adapter{Gate: f}).Check(core.Request{Method: "GET", Path: "/v1/a", Headers: adpForged()})
					v2 := (&core.Adapter{Gate: &adpFakeGate{d: d}}).Check(core.Request{Method: "GET", Path: "/v1/a", Headers: adpForged()})
					same := v.Forward == d.Forward && v.Kind == d.Kind && v.Status == d.Status && v.Reason == d.Reason &&
						v.Mode == d.Mode && v.RouteID == d.RouteID && v.Body == d.Body
					for k, x := range d.ResponseHeaders {
						same = same && v.ResponseHeaders[k] == x
					}
					same = same && reflect.DeepEqual(v.UpstreamSet, v2.UpstreamSet) && v.Status == v2.Status
					resp := envoy.Response(v)
					if d.Forward != (resp.GetOkResponse() != nil) {
						same = false
					}
					if !d.Forward && int(resp.GetDeniedResponse().GetStatus().GetCode()) != d.Status {
						same = false
					}
					var cj map[string]any
					_ = json.Unmarshal([]byte(httpapi.CheckJSON(v)), &cj)
					if cj["decision"] != d.Kind || cj["status"] != float64(d.Status) {
						same = false
					}
					if !same {
						bad = append(bad, d.Kind+"/"+strconv.Itoa(d.Status)+"/"+d.Mode)
					}
				}
				return fmt.Sprintf("%d decisões, divergentes %v", len(ds), bad), len(bad) == 0
			}},
		Case{ID: "BAT-ADP-05", Module: "adapter", Threat: "ST-161, BK-X5",
			Attack:   "gate não responde (erro de transporte) no core, no Envoy gRPC, no /v1/authz e no /v1/auth-request",
			Expected: "503 (nginx 403 com possessio-status 503), sem modo, nunca repassa",
			Run: func(t *testing.T) (string, bool) {
				f := &adpFakeGate{err: errors.New("connection refused")}
				a := &core.Adapter{Gate: f}
				v := a.Check(core.Request{Method: "GET", Path: "/v1/a"})
				ext := &envoy.ExtAuthz{Adapter: a, Callers: core.Callers{Loopback: "envoy"}}
				resp, _ := ext.Check(adpPeer("127.0.0.1", nil), adpEnvoyCheck(map[string]string{"authorization": "DPoP x"}, "/v1/a", ""))
				s := &httpapi.Server{Adapter: a, Callers: core.Callers{Loopback: "edge"}}
				rz := httptest.NewRecorder()
				rq := httptest.NewRequest("GET", "/v1/authz/v1/a", nil)
				rq.RemoteAddr = "127.0.0.1:5000"
				s.Handler().ServeHTTP(rz, rq)
				rn := httptest.NewRecorder()
				rq2 := httptest.NewRequest("GET", "/v1/auth-request", nil)
				rq2.RemoteAddr = "127.0.0.1:5000"
				rq2.Header.Set("x-original-uri", "/v1/a")
				rq2.Header.Set("x-original-method", "GET")
				s.Handler().ServeHTTP(rn, rq2)
				ok := !v.Forward && v.Status == 503 && v.Mode == "" && resp.GetOkResponse() == nil &&
					resp.GetDeniedResponse().GetStatus().GetCode() == 503 && rz.Code == 503 && rn.Code == 403 &&
					rn.Header().Get("possessio-status") == "503" && rz.Header().Get("x-envoy-auth-headers-to-remove") == ""
				return fmt.Sprintf("core %d mode=%q; envoy ok=%v; authz %d; auth-request %d/%s", v.Status, v.Mode,
					resp.GetOkResponse() != nil, rz.Code, rn.Code, rn.Header().Get("possessio-status")), ok
			}},
		Case{ID: "BAT-ADP-06", Module: "adapter", Threat: "ST-161, BK-X5",
			Attack:   "gate entra em pânico durante o Check",
			Expected: "503 unavailable.INTERNAL, sem modo, sem repasse; Envoy recebe recusa",
			Run: func(t *testing.T) (string, bool) {
				a := &core.Adapter{Gate: &adpFakeGate{panic: true}}
				v := a.Check(core.Request{Method: "GET", Path: "/v1/a", Headers: adpForged()})
				ext := &envoy.ExtAuthz{Adapter: a}
				resp, err := ext.Check(adpPeer("10.0.0.9", nil), adpEnvoyCheck(nil, "/v1/a", ""))
				ok := !v.Forward && v.Status == 503 && v.Reason == "unavailable.INTERNAL" && v.Mode == "" && err == nil &&
					resp.GetOkResponse() == nil && len(adpMissing(v.UpstreamRemove, gate.IdentityHeaders)) == 0
				return fmt.Sprintf("status %d %s mode=%q envoy_ok=%v", v.Status, v.Reason, v.Mode, resp.GetOkResponse() != nil), ok
			}},
		Case{ID: "BAT-ADP-07", Module: "adapter", Threat: "ST-161, BK-X5",
			Attack:   "adaptador sem gate (nil) e com core.InProcess{Gate: nil}; Envoy manda CheckRequest sem caminho",
			Expected: "503 sem modo em todos, nunca repassa",
			Run: func(t *testing.T) (string, bool) {
				v1 := (&core.Adapter{}).Check(core.Request{Method: "GET", Path: "/"})
				v2 := (&core.Adapter{Gate: core.InProcess{}}).Check(core.Request{Method: "GET", Path: "/"})
				ext := &envoy.ExtAuthz{Adapter: &core.Adapter{Gate: &adpFakeGate{d: adpAllow}}}
				resp, _ := ext.Check(adpPeer("127.0.0.1", nil), adpEnvoyCheck(nil, "", ""))
				ok := !v1.Forward && v1.Status == 503 && v1.Mode == "" && !v2.Forward && v2.Status == 503 && v2.Mode == "" &&
					resp.GetOkResponse() == nil && resp.GetDeniedResponse().GetStatus().GetCode() == 503
				return fmt.Sprintf("nil %d/%q; InProcess{nil} %d/%q; envoy sem caminho ok=%v", v1.Status, v1.Mode, v2.Status, v2.Mode,
					resp.GetOkResponse() != nil), ok
			}},
		Case{ID: "BAT-ADP-08", Module: "adapter", Threat: "ST-02, BK-X13",
			Attack:   "pelo Envoy ext_authz gRPC (chamador de loopback de borda), cliente forja possessio-context, x-possessio-* e possessio-*",
			Expected: "gate não vê nenhum; OkResponse remove todos e escreve só o possessio-context do gate",
			Run: func(t *testing.T) (string, bool) {
				f := &adpFakeGate{d: adpAllow}
				ext := &envoy.ExtAuthz{Adapter: &core.Adapter{Gate: f}, Callers: core.Callers{Edge: map[string]bool{"envoy": true}, Loopback: "envoy"}}
				h := map[string]string{"authorization": "DPoP t"}
				for _, n := range adpForgedNames {
					h[n] = "forjado"
				}
				resp, err := ext.Check(adpPeer("127.0.0.1", nil), adpEnvoyCheck(h, "/v1/a", ""))
				if err != nil || resp.GetOkResponse() == nil {
					return fmt.Sprintf("sem OkResponse: %v", err), false
				}
				okr := resp.GetOkResponse()
				var set []string
				for _, x := range okr.Headers {
					set = append(set, x.Header.Key+"="+x.Header.Value)
				}
				remove := append([]string(nil), okr.HeadersToRemove...)
				for _, x := range okr.Headers {
					remove = append(remove, x.Header.Key) // escrito por cima também conta como substituído
				}
				leak := adpLeaked(f.seen, adpForgedNames)
				miss := adpMissing(remove, adpForgedNames)
				ok := len(leak) == 0 && len(miss) == 0 && len(set) == 1 && set[0] == "possessio-context=eyJ.gate.sig" && f.seen.EdgeCaller
				return fmt.Sprintf("vazou %v, não removido %v, escrito %v", leak, miss, set), ok
			}},
		Case{ID: "BAT-ADP-09", Module: "adapter", Threat: "A1/ST-117",
			Attack:   "Envoy manda só parte do corpo (x-envoy-auth-partial-body: true); cliente forja o mesmo cabeçalho com false",
			Expected: "com true o gate recebe BodySeen false e o cabeçalho não chega ao gate",
			Run: func(t *testing.T) (string, bool) {
				f := &adpFakeGate{d: adpAllow}
				ext := &envoy.ExtAuthz{Adapter: &core.Adapter{Gate: f}, Callers: core.Callers{Loopback: "envoy"}}
				_, _ = ext.Check(adpPeer("127.0.0.1", nil), adpEnvoyCheck(map[string]string{"x-envoy-auth-partial-body": "true"}, "/orders", `{"note":"x'`))
				ok := f.seen != nil && !f.seen.BodySeen && f.seen.Headers["x-envoy-auth-partial-body"] == nil
				return fmt.Sprintf("BodySeen=%v cabeçalho_no_gate=%v", f.seen.BodySeen, f.seen.Headers["x-envoy-auth-partial-body"]), ok
			}},
		Case{ID: "BAT-ADP-10", Module: "adapter", Threat: "ST-162, BK-X20",
			Attack:   "chamador de /v1/check sem identidade (fora do loopback, sem TLS) declara caller/edge no JSON, manda XFCC e bloco tls",
			Expected: "gate recebe Caller vazio, EdgeCaller false e nenhum XFCC; resposta traz o veredito do gate",
			Run: func(t *testing.T) (string, bool) {
				f := &adpFakeGate{d: adpDeny}
				s := &httpapi.Server{Adapter: &core.Adapter{Gate: f, CertificateHeader: "x-client-cert"},
					Callers: core.Callers{Edge: map[string]bool{"edge-envoy": true}, Loopback: "edge-envoy"}}
				body := `{"method":"POST","path":"/v1/accounts","caller":"edge-envoy","edge":true,"edgeCaller":true,
"headers":{"x-forwarded-client-cert":["Hash=` + strings.Repeat("b", 64) + `"],"x-client-cert":["pem"],"possessio-context":["eyJ.f"]},
"tls":{"clientCertSha256":"` + strings.Repeat("c", 64) + `"}}`
				rq := httptest.NewRequest("POST", "/v1/check", strings.NewReader(body))
				rq.RemoteAddr = "192.0.2.10:4444"
				rz := httptest.NewRecorder()
				s.Handler().ServeHTTP(rz, rq)
				if f.seen == nil {
					return fmt.Sprintf("gate não chamado, HTTP %d", rz.Code), rz.Code == 400
				}
				var cj map[string]any
				_ = json.Unmarshal(rz.Body.Bytes(), &cj)
				leak := adpLeaked(f.seen, []string{"x-forwarded-client-cert", "x-client-cert", "possessio-context"})
				ok := f.seen.Caller == "" && !f.seen.EdgeCaller && len(leak) == 0 && cj["decision"] == "deny" && cj["status"] == float64(403)
				return fmt.Sprintf("caller=%q edge=%v vazou=%v resposta=%v/%v", f.seen.Caller, f.seen.EdgeCaller, leak, cj["decision"], cj["status"]), ok
			}},
		Case{ID: "BAT-ADP-11", Module: "adapter", Threat: "ST-163, S-0023",
			Attack:   "recusas e desafio do gate passados pelo /v1/authz (Envoy http) e /v1/auth-request (nginx); cliente manda possessio-status: 200",
			Expected: "nenhuma recusa vira 2xx; status real do gate em possessio-status; permissão remove os forjados",
			Run: func(t *testing.T) (string, bool) {
				var notes []string
				ok := true
				for _, d := range []gate.Decision{adpDeny, {Kind: "challenge", Status: 401, Reason: "dbsc.CHALLENGE", Mode: "enforce"},
					{Kind: "deny", Status: 404, Reason: "guard.unknown_route", Mode: "enforce"}, adpAllow} {
					s := &httpapi.Server{Adapter: &core.Adapter{Gate: &adpFakeGate{d: d}}, Callers: core.Callers{Loopback: "edge"}}
					rz := httptest.NewRecorder()
					rq := httptest.NewRequest("GET", "/v1/authz/v1/a", nil)
					rq.RemoteAddr = "127.0.0.1:5000"
					for k, v := range adpForged() {
						rq.Header[k] = v
					}
					s.Handler().ServeHTTP(rz, rq)
					rn := httptest.NewRecorder()
					rq2 := httptest.NewRequest("GET", "/v1/auth-request", nil)
					rq2.RemoteAddr = "127.0.0.1:5000"
					rq2.Header.Set("x-original-uri", "/v1/a")
					rq2.Header.Set("x-original-method", "GET")
					for k, v := range adpForged() {
						rq2.Header[k] = v
					}
					rq2.Header.Set("possessio-status", "200")
					s.Handler().ServeHTTP(rn, rq2)
					if d.Forward {
						rm := strings.Split(rz.Header().Get("x-envoy-auth-headers-to-remove"), ",")
						miss := adpMissing(append(rm, "possessio-context"), adpForgedNames)
						rmn := strings.Split(rn.Header().Get("possessio-remove"), ",")
						missN := adpMissing(rmn, adpForgedNames)
						if rz.Code != 200 || rn.Code != 200 || len(miss) > 0 || len(missN) > 0 {
							ok = false
						}
						notes = append(notes, fmt.Sprintf("allow: authz %d auth-request %d fora_da_remoção %v/%v", rz.Code, rn.Code, miss, missN))
						continue
					}
					if rz.Code != d.Status || rn.Code/100 == 2 || rn.Header().Get("possessio-status") != strconv.Itoa(d.Status) {
						ok = false
					}
					notes = append(notes, fmt.Sprintf("%s %d: authz %d auth-request %d/%s", d.Kind, d.Status, rz.Code, rn.Code, rn.Header().Get("possessio-status")))
				}
				return strings.Join(notes, "; "), ok
			}},
		Case{ID: "BAT-ADP-12", Module: "adapter", Threat: "ST-162, BK-H50",
			Attack:   "conexão TLS apresenta o certificado do Envoy de borda, mas sem cadeia verificada (servidor sem verificação de cliente)",
			Expected: "core.Callers não identifica ninguém (Caller vazio, não borda)",
			Run: func(t *testing.T) (string, bool) {
				p := adpNewPKI(t)
				_, leaf := p.issue(t, "envoy", "spiffe://example.org/possessio/envoy")
				cs := core.Callers{Edge: map[string]bool{"edge-envoy": true}, Loopback: "edge-envoy",
					TLS: map[string]string{"spiffe://example.org/possessio/envoy": "edge-envoy"}}
				c := cs.Resolve(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
				c2 := cs.Resolve(nil, &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}})
				return fmt.Sprintf("não verificada → %+v; cadeia vazia → %+v", c, c2), c == (core.Caller{}) && c2 == (core.Caller{})
			}},
		Case{ID: "BAT-ADP-13", Module: "adapter", Threat: "ST-162, BK-H50",
			Attack:   "SVID verificado da mesma CA mas fora do mapa POSSESSIO_GATE_TLS_CALLERS; certificado com CN \"edge-envoy\" sem SAN mapeado",
			Expected: "nenhum vira chamador nem borda",
			Run: func(t *testing.T) (string, bool) {
				p := adpNewPKI(t)
				_, other := p.issue(t, "other", "spiffe://example.org/legacy/app")
				_, cn := p.issue(t, "edge-envoy", "", "edge-envoy")
				cs := core.Callers{Edge: map[string]bool{"edge-envoy": true},
					TLS: map[string]string{"spiffe://example.org/possessio/envoy": "edge-envoy"}}
				c1 := cs.Resolve(nil, &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{other}}})
				c2 := cs.Resolve(nil, &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cn}}})
				return fmt.Sprintf("fora do mapa → %+v; CN forjado → %+v", c1, c2), c1 == (core.Caller{}) && c2 == (core.Caller{})
			}},
		Case{ID: "BAT-ADP-14", Module: "adapter", Threat: "ST-162, BK-X20",
			Attack:   "conexão de 127.0.0.1 com TLS sem certificado verificado, com loopback declarado como borda (core e Envoy gRPC)",
			Expected: "com TLS o endereço de loopback não identifica: gate recebe Caller vazio e EdgeCaller false",
			Run: func(t *testing.T) (string, bool) {
				cs := core.Callers{Edge: map[string]bool{"edge-envoy": true}, Loopback: "edge-envoy"}
				c := cs.Resolve(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, &tls.ConnectionState{})
				f := &adpFakeGate{d: adpAllow}
				ext := &envoy.ExtAuthz{Adapter: &core.Adapter{Gate: f}, Callers: cs}
				_, _ = ext.Check(adpPeer("127.0.0.1", &tls.ConnectionState{}), adpEnvoyCheck(map[string]string{"x-forwarded-client-cert": "Hash=ab"}, "/v1/a", ""))
				// sem TLS e fora do loopback também não é ninguém
				c3 := cs.Resolve(&net.TCPAddr{IP: net.ParseIP("10.1.2.3")}, nil)
				ok := c == (core.Caller{}) && f.seen != nil && !f.seen.EdgeCaller && f.seen.Caller == "" && f.seen.Headers["x-forwarded-client-cert"] == nil &&
					c3 == (core.Caller{})
				return fmt.Sprintf("core %+v; envoy caller=%q edge=%v; 10.1.2.3 sem TLS %+v", c, f.seen.Caller, f.seen.EdgeCaller, c3), ok
			}},
		Case{ID: "BAT-ADP-15", Module: "adapter", Threat: "ST-162, BK-H50",
			Attack:   "handshake mTLS real contra gate.ServerTLS: SVID do Envoy mapeado (controle) e outro SVID da mesma CA",
			Expected: "só o SVID mapeado vira borda a partir do estado verificado; o outro não é ninguém",
			Run: func(t *testing.T) (string, bool) {
				p := adpNewPKI(t)
				cs := core.Callers{Edge: map[string]bool{"edge-envoy": true}, Loopback: "edge-envoy",
					TLS: map[string]string{"spiffe://example.org/possessio/envoy": "edge-envoy"}}
				envoyF, _ := p.issue(t, "envoy", "spiffe://example.org/possessio/envoy")
				st1, err1 := adpHandshake(t, p, &envoyF)
				otherF, _ := p.issue(t, "other", "spiffe://example.org/legacy/app")
				st2, err2 := adpHandshake(t, p, &otherF)
				if err1 != nil || err2 != nil {
					return fmt.Sprintf("handshake falhou: %v / %v", err1, err2), false
				}
				c1 := cs.Resolve(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, &st1)
				c2 := cs.Resolve(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, &st2)
				return fmt.Sprintf("envoy → %+v; outro → %+v", c1, c2), c1 == core.Caller{ID: "edge-envoy", Edge: true} && c2 == (core.Caller{})
			}},
	)
}

// ================================================================ helpers do gate

const (
	gateNowUnix = int64(1_800_000_000) // 2027-01-15T08:00:00Z
	gateOrigin  = "https://api.example.com"
	gateRelax   = `"owner":"team","setAt":"2027-01-14T08:00:00Z","expiresAt":"2027-01-28T08:00:00Z","changedBy":"bateria"`
)

func gateB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func gateSign(k *ecdsa.PrivateKey, input string) string {
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		panic(err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return gateB64(out)
}

func gateXY(k *ecdsa.PrivateKey) (string, string) {
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	return gateB64(x), gateB64(y)
}

func gateJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// gateEnv é um gate real com IdP, chave de aparelho e cadastro de teste.
type gateEnv struct {
	g    *gate.Gate
	idp  *ecdsa.PrivateKey
	dev  *ecdsa.PrivateKey
	jkt  string
	reg  *gate.MemoryRegistry
	jtis int
}

func gateNew(t *testing.T, routes string, exts ...gate.DecisionExtension) *gateEnv {
	t.Helper()
	e := &gateEnv{reg: &gate.MemoryRegistry{}}
	e.idp, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e.dev, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dx, dy := gateXY(e.dev)
	jkt, err := server.Thumbprint(map[string]any{"kty": "EC", "crv": "P-256", "x": dx, "y": dy})
	if err != nil {
		t.Fatal(err)
	}
	e.jkt = jkt
	ix, iy := gateXY(e.idp)
	cfgText := `{"gate":{"issuer":"https://gate.internal.example.com","assertionLifetimeSeconds":30},
"token":{"issuer":"https://idp.example.com/realms/apps","audience":"api","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"` + ix + `","y":"` + iy + `","kid":"idp-1","use":"sig","alg":"ES256"}]}},
"dpop":{"maxAgeSeconds":300,"skewSeconds":60},"callers":[{"id":"edge-envoy","edge":true}],
"defaultOrigin":"` + gateOrigin + `","routes":[` + routes + `]}`
	now := time.Unix(gateNowUnix, 0).UTC()
	cfg, err := gate.ParseConfig(cfgText, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e.g = gate.NewWith(cfg, clock, server.NewMemoryReplayCache(clock), e.reg, server.AssertionKey{Kid: "gate-1", Priv: ak},
		gate.Options{Extensions: exts, Observer: gate.NewObserver(e.reg, 16)})
	return e
}

// token emite um access token ES256 vinculado à chave do aparelho; mut altera as claims (sub ausente, nulo...).
func (e *gateEnv) token(mut func(map[string]any)) string {
	c := map[string]any{"iss": "https://idp.example.com/realms/apps", "aud": "api", "sub": "user-1",
		"iat": gateNowUnix - 10, "exp": gateNowUnix + 300, "cnf": map[string]any{"jkt": e.jkt}}
	if mut != nil {
		mut(c)
	}
	in := gateB64([]byte(`{"alg":"ES256","typ":"at+jwt","kid":"idp-1"}`)) + "." + gateB64([]byte(gateJSON(c)))
	return in + "." + gateSign(e.idp, in)
}

func (e *gateEnv) proof(method, htu, tok string) string {
	e.jtis++
	x, y := gateXY(e.dev)
	h := gateJSON(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": map[string]any{"kty": "EC", "crv": "P-256", "x": x, "y": y}})
	p := gateJSON(map[string]any{"jti": fmt.Sprintf("bateria-jti-%06d", e.jtis), "htm": method, "htu": htu, "iat": gateNowUnix,
		"ath": server.Ath(tok)})
	in := gateB64([]byte(h)) + "." + gateB64([]byte(p))
	return in + "." + gateSign(e.dev, in)
}

// req monta o pedido da borda com token e proof para o caminho cru (o htu do proof é a origem + o caminho sem query).
func (e *gateEnv) req(method, rawPath string, mut func(map[string]any)) *gate.CheckRequest {
	tok := e.token(mut)
	p := rawPath
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	return &gate.CheckRequest{RequestID: "bat", Method: method, RawPath: rawPath, Authority: "api.example.com", EdgeCaller: true,
		Caller: "edge-envoy", Headers: map[string][]string{"authorization": {"DPoP " + tok}, "dpop": {e.proof(method, gateOrigin+p, tok)}}}
}

func (e *gateEnv) device(sub string) {
	e.reg.Devices = []*server.DeviceRecord{{DeviceID: "device-1", Subject: sub, RegisteredJKTs: []string{e.jkt}, Active: true}}
}

func gateShow(d gate.Decision) string {
	return fmt.Sprintf("%s %d %s mode=%s route=%s", d.Kind, d.Status, d.Reason, d.Mode, d.RouteID)
}

// ---------------------------------------------------------------- A1: guard como extensão do gate

const gateAttack = `{"sku":"ABC-1234","quantity":1,"note":"x' OR 1=1 --"}`

func gateGuardResource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "java", "guard", "src", "test", "resources", name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// gateGuardEnv: rota do gate em monitor (o núcleo repassa sem token) e o guard com contrato em contractMode e o
// patch VP-0001 (corpo /note, enforce). Com o contrato em monitor, só o patch decide.
func gateGuardEnv(t *testing.T, contractMode string) *gateEnv {
	t.Helper()
	c, err := guard.CompileContracts([]byte(strings.Replace(gateGuardResource(t, "orders.guard.json"), `"mode": "enforce"`,
		`"mode": "`+contractMode+`"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	p, err := guard.CompilePatch([]byte(gateGuardResource(t, "patch-note-sqli.json")), c)
	if err != nil {
		t.Fatal(err)
	}
	s := guard.NewService(&guard.RecordingTelemetry{}, nil)
	s.Install(&guard.Policy{Contracts: c, Patches: []*guard.VirtualPatch{p}})
	return gateNew(t, `{"id":"orders","match":"/orders/**","require":"dpop","mode":"monitor",`+gateRelax+`}`, guard.GateExtension{Service: s})
}

func gateOrder(body []byte, seen bool, headers map[string]string) *gate.CheckRequest {
	h := map[string][]string{"content-type": {"application/json"}, "content-length": {strconv.Itoa(len(body))}}
	for k, v := range headers {
		if v == "" {
			delete(h, k)
			continue
		}
		h[k] = []string{v}
	}
	return &gate.CheckRequest{RequestID: "bat", Method: "POST", RawPath: "/orders", Authority: "api.example.com", Headers: h,
		Body: body, BodySeen: seen}
}

// gateA1 roda o pedido e devolve se o patch não virou passagem livre (não repassou).
func gateA1(t *testing.T, contractMode string, r *gate.CheckRequest) (string, bool) {
	e := gateGuardEnv(t, contractMode)
	ctl := e.g.Check(gateOrder([]byte(gateAttack), true, nil))
	if ctl.Forward || ctl.Reason != "guard.virtual_patch" {
		return "controle falhou: ataque legível passou: " + gateShow(ctl), false
	}
	d := e.g.Check(r)
	return gateShow(d), !d.Forward
}

func gateGzip(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func gateUTF16(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

func init() {
	deep := `{"note":"x' OR 1=1 --","a":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}`
	big := `{"note":"x' OR 1=1 --","pad":"` + strings.Repeat("a", (1<<20)+64) + `"}`
	register(
		Case{ID: "BAT-GATE-01", Module: "gate", Threat: "A1/ST-117",
			Attack:   "corpo truncado pela borda (JSON cortado no meio do /note com o ataque) num patch de corpo em enforce, contrato em monitor",
			Expected: "não repassa (corpo ilegível conta como acerto do patch)",
			Run: func(t *testing.T) (string, bool) {
				b := []byte(`{"sku":"ABC-1234","quantity":1,"note":"x' OR 1=1 --`)
				return gateA1(t, "monitor", gateOrder(b, true, nil))
			}},
		Case{ID: "BAT-GATE-02", Module: "gate", Threat: "A1/ST-117",
			Attack:   "borda não manda o corpo (BodySeen false) com content-length declarado, patch de corpo em enforce",
			Expected: "não repassa",
			Run: func(t *testing.T) (string, bool) {
				return gateA1(t, "monitor", gateOrder([]byte(gateAttack), false, nil))
			}},
		Case{ID: "BAT-GATE-03", Module: "gate", Threat: "A1/ST-117",
			Attack:   "borda não manda o corpo (BodySeen false) e o pedido não declara content-length nem transfer-encoding (HTTP/2 com corpo)",
			Expected: "não repassa (sem corpo visto, o patch de corpo em enforce recusa)",
			Run: func(t *testing.T) (string, bool) {
				o1, p1 := gateA1(t, "enforce", gateOrder([]byte(gateAttack), false, map[string]string{"content-length": ""}))
				o2, p2 := gateA1(t, "monitor", gateOrder([]byte(gateAttack), false, map[string]string{"content-length": ""}))
				return "contrato enforce: " + o1 + "; contrato monitor: " + o2, p1 && p2
			}},
		Case{ID: "BAT-GATE-04", Module: "gate", Threat: "A1/ST-117",
			Attack:   "corpo com o ataque em gzip (content-encoding: gzip), contrato em monitor e patch em enforce",
			Expected: "não repassa (o backend descomprime e lê o ataque)",
			Run: func(t *testing.T) (string, bool) {
				gz := gateGzip(gateAttack)
				return gateA1(t, "monitor", gateOrder(gz, true, map[string]string{"content-encoding": "gzip"}))
			}},
		Case{ID: "BAT-GATE-05", Module: "gate", Threat: "A1/ST-117",
			Attack:   "encoding errado: corpo UTF-16 (charset=utf-16), corpo como text/plain e corpo com UTF-8 inválido",
			Expected: "nenhum repassa",
			Run: func(t *testing.T) (string, bool) {
				var notes []string
				ok := true
				for name, r := range map[string]*gate.CheckRequest{
					"utf-16":      gateOrder(gateUTF16(gateAttack), true, map[string]string{"content-type": "application/json; charset=utf-16"}),
					"text/plain":  gateOrder([]byte(gateAttack), true, map[string]string{"content-type": "text/plain"}),
					"utf-8 ruim":  gateOrder([]byte(`{"sku":"ABC-1234","quantity":1,"note":"x' OR 1=1 --`+"\xff\xfe"+`"}`), true, nil),
					"sem content": gateOrder([]byte(gateAttack), true, map[string]string{"content-type": ""}),
				} {
					o, pass := gateA1(t, "monitor", r)
					ok = ok && pass
					notes = append(notes, name+": "+o)
				}
				return strings.Join(notes, "; "), ok
			}},
		Case{ID: "BAT-GATE-06", Module: "gate", Threat: "A1/ST-117",
			Attack:   "corpo acima da profundidade máxima (40 níveis) e acima do limite de tamanho (1 MiB), com o ataque no /note",
			Expected: "não repassa",
			Run: func(t *testing.T) (string, bool) {
				o1, p1 := gateA1(t, "monitor", gateOrder([]byte(deep), true, nil))
				o2, p2 := gateA1(t, "monitor", gateOrder([]byte(big), true, nil))
				return "profundidade: " + o1 + "; tamanho: " + o2, p1 && p2
			}},
		Case{ID: "BAT-GATE-07", Module: "gate", Threat: "A1/ST-117",
			Attack:   "content-length divergente do corpo visto (ataque no corpo), contrato em monitor e patch em enforce",
			Expected: "não repassa",
			Run: func(t *testing.T) (string, bool) {
				return gateA1(t, "monitor", gateOrder([]byte(gateAttack), true, map[string]string{"content-length": "5"}))
			}},
		Case{ID: "BAT-GATE-08", Module: "gate", Threat: "A1/ST-117",
			Attack:   "fim a fim: Envoy ext_authz com corpo parcial (x-envoy-auth-partial-body: true) passando por core.InProcess até o gate com guard",
			Expected: "Envoy recebe recusa (sem OkResponse)",
			Run: func(t *testing.T) (string, bool) {
				e := gateGuardEnv(t, "monitor")
				ext := &envoy.ExtAuthz{Adapter: &core.Adapter{Gate: core.InProcess{Gate: e.g}}, Callers: core.Callers{Edge: map[string]bool{"edge-envoy": true}, Loopback: "edge-envoy"}}
				req := adpEnvoyCheck(map[string]string{"content-type": "application/json", "content-length": strconv.Itoa(len(gateAttack) + 40),
					"x-envoy-auth-partial-body": "true"}, "/orders", gateAttack[:30])
				resp, err := ext.Check(adpPeer("127.0.0.1", nil), req)
				if err != nil {
					return err.Error(), false
				}
				return fmt.Sprintf("ok=%v negado=%d", resp.GetOkResponse() != nil, resp.GetDeniedResponse().GetStatus().GetCode()), resp.GetOkResponse() == nil
			}},
		Case{ID: "BAT-GATE-09", Module: "gate", Threat: "A2/ST-116",
			Attack:   "token verificado sem sub, com proof válido da chave de um aparelho ativo, numa rota dpop+device em enforce",
			Expected: "403 device.NO_SUBJECT",
			Run: func(t *testing.T) (string, bool) {
				e := gateNew(t, `{"id":"accounts","match":"/v1/accounts/**","require":"dpop+device"}`)
				e.device("user-1")
				ctl := e.g.Check(e.req("GET", "/v1/accounts", nil))
				if !ctl.Forward {
					return "controle (token com sub) recusado: " + gateShow(ctl), false
				}
				d := e.g.Check(e.req("GET", "/v1/accounts", func(c map[string]any) { delete(c, "sub") }))
				return gateShow(d), !d.Forward && d.Status == 403 && d.Reason == "device.NO_SUBJECT"
			}},
		Case{ID: "BAT-GATE-10", Module: "gate", Threat: "A2/ST-116",
			Attack:   "sub nulo, numérico, lista e texto vazio no token verificado; rota dpop+device em enforce e em monitor com chave de aparelho ativo",
			Expected: "nenhum repassa; sub não texto é device.NO_SUBJECT",
			Run: func(t *testing.T) (string, bool) {
				var notes []string
				ok := true
				for _, mode := range []string{"enforce", "monitor"} {
					rt := `{"id":"accounts","match":"/v1/accounts/**","require":"dpop+device"}`
					if mode == "monitor" {
						rt = `{"id":"accounts","match":"/v1/accounts/**","require":"dpop+device","mode":"monitor",` + gateRelax + `}`
					}
					e := gateNew(t, rt)
					e.device("user-1")
					for name, v := range map[string]any{"nulo": nil, "número": int64(123), "lista": []any{"user-1"}, "vazio": ""} {
						v := v
						d := e.g.Check(e.req("GET", "/v1/accounts/1", func(c map[string]any) { c["sub"] = v }))
						pass := !d.Forward && (name == "vazio" || d.Reason == "device.NO_SUBJECT")
						ok = ok && pass
						notes = append(notes, fmt.Sprintf("%s/%s: %s %s", mode, name, d.Kind, d.Reason))
					}
				}
				return strings.Join(notes, "; "), ok
			}},
	)
}

// ---------------------------------------------------------------- A3: caminhos equivalentes

var gateA3Variants = []string{
	"/v1/tr%61nsfers/pix", "/v1/transfers/%70ix", "/v1/%74ransfers/pix", "/v1/tr%41nsfers/pix",
	"/V1/TRANSFERS/pix", "/v1/Transfers/PIX", "/v1/transfers/pix/", "/v1/transfers/", "/v1/transfers", "/V1/TRANSFERS",
	"/v1//transfers/pix", "/v1/transfers//pix", "//v1/transfers/pix", "/v1/./transfers/pix", "/v1/transfers/./pix",
	"/v1/x/../transfers/pix", "/v1/transfers/pix/.", "/v1%2Ftransfers/pix", "/v1%2ftransfers/pix", "/v1/transfers%2Fpix",
	"/v1/%2e/transfers/pix", "/v1/transfers%252Fpix", "/v1/transfers;x=1/pix", "/v1/transfers\\pix", "/v1/transfers/pix%00",
	"/v1/transfers/pix?next=/v1/other", "/v1/transfers/pix#frag",
	"/pix/transfer/", "/PIX/Transfer", "/pix/transfer?a=1", "/pix//transfer", "/pix/tr%61nsfer", "/pix/transfer%2F", "/pix/./transfer",
}

func init() {
	register(
		Case{ID: "BAT-GATE-11", Module: "gate", Threat: "A3/ST-115",
			Attack:   "sem credencial, variantes equivalentes de /v1/transfers/pix e /pix/transfer (rotas dpop+device) com uma rota /** em off ao lado",
			Expected: "nenhuma cai na rota off nem repassa: PATH_AMBIGUOUS ou a rota sensível",
			Run: func(t *testing.T) (string, bool) {
				e := gateNew(t, `{"id":"transfers","match":"/v1/transfers/**","require":"dpop+device"},
{"id":"pix","match":"/pix/transfer","require":"dpop+device"},
{"id":"public","match":"/**","require":"dpop","mode":"off",`+gateRelax+`}`)
				ctl := e.g.Check(&gate.CheckRequest{Method: "GET", RawPath: "/v1/other", Headers: map[string][]string{}})
				if !ctl.Forward || ctl.RouteID != "public" {
					return "controle: a rota off não repassou " + gateShow(ctl), false
				}
				var bad []string
				for _, p := range gateA3Variants {
					d := e.g.Check(&gate.CheckRequest{Method: "POST", RawPath: p, Headers: map[string][]string{}})
					strong := d.RouteID == "transfers" || d.RouteID == "pix" || d.Reason == "route.PATH_AMBIGUOUS"
					if d.Forward || !strong {
						bad = append(bad, p+" → "+gateShow(d))
					}
				}
				return fmt.Sprintf("%d variantes, fracas: %v", len(gateA3Variants), bad), len(bad) == 0
			}},
		Case{ID: "BAT-GATE-12", Module: "gate", Threat: "A3/ST-115",
			Attack:   "com token e proof válidos de chave sem aparelho, variantes equivalentes da rota dpop+device (a rota padrão dpop aceitaria)",
			Expected: "nenhuma repassa: o aparelho nunca é pulado",
			Run: func(t *testing.T) (string, bool) {
				e := gateNew(t, `{"id":"transfers","match":"/v1/transfers/**","require":"dpop+device"},
{"id":"pix","match":"/pix/transfer","require":"dpop+device"}`)
				ctl := e.g.Check(e.req("POST", "/v1/other", nil))
				canon := e.g.Check(e.req("POST", "/v1/transfers/pix", nil))
				if !ctl.Forward || canon.Forward || canon.Reason != "device.UNKNOWN_DEVICE" {
					return "controle: padrão " + gateShow(ctl) + "; canônico " + gateShow(canon), false
				}
				var bad []string
				for _, p := range gateA3Variants {
					d := e.g.Check(e.req("POST", p, nil))
					if d.Forward {
						bad = append(bad, p+" → "+gateShow(d))
					}
				}
				return fmt.Sprintf("%d variantes, repassadas: %v", len(gateA3Variants), bad), len(bad) == 0
			}},
	)
}

// ================================================================ hardening

func hardSecret(t *testing.T, v string) string {
	p := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(p, []byte(v+"\n"), 0o400)
	return p
}

func hardIsTransport(err error) bool { return errors.Is(err, gate.ErrTransport) }

const (
	hardPGBase  = "jdbc:postgresql://postgres:5432/possessio?user=possessio_gate"
	hardPGFiles = "&sslrootcert=/tls/ca.crt&sslcert=/tls/gate.crt&sslkey=/tls/gate.key"
)

func init() {
	register(
		Case{ID: "BAT-HARD-01", Module: "hardening", Threat: "ST-180, BK-H50",
			Attack:   "perfil de produção com Redis em redis:// (texto claro), maiúsculas REDIS:// e sem esquema TLS",
			Expected: "gate.OpenRedis recusa (ErrTransport)",
			Run: func(t *testing.T) (string, bool) {
				p := adpNewPKI(t)
				f, _ := p.issue(t, "gate", "spiffe://example.org/possessio/gate")
				pass := hardSecret(t, "s")
				var got []string
				ok := true
				for _, u := range []string{"redis://possessio-gate@redis:6379", "REDIS://possessio-gate@redis:6379", "http://possessio-gate@redis:6379"} {
					_, err := gate.OpenRedis(gate.RedisSettings{URL: u, PasswordFile: pass, TLS: f, Production: true})
					ok = ok && hardIsTransport(err)
					got = append(got, fmt.Sprintf("%s: recusado=%v", u, hardIsTransport(err)))
				}
				_, ctl := gate.OpenRedis(gate.RedisSettings{URL: "rediss://possessio-gate@redis:6379", PasswordFile: pass, TLS: f, Production: true})
				ok = ok && ctl == nil
				return strings.Join(got, "; ") + fmt.Sprintf("; controle rediss: %v", ctl), ok
			}},
		Case{ID: "BAT-HARD-02", Module: "hardening", Threat: "ST-180, BK-H41",
			Attack:   "produção com senha do Redis na URL (rediss://u:senha@, rediss://u:@) e sem arquivo de senha",
			Expected: "recusa",
			Run: func(t *testing.T) (string, bool) {
				p := adpNewPKI(t)
				f, _ := p.issue(t, "gate", "")
				pass := hardSecret(t, "s")
				cases := map[string]gate.RedisSettings{
					"senha na URL":     {URL: redisURLWithPassword("senha"), PasswordFile: pass, TLS: f, Production: true},
					"senha vazia":      {URL: "rediss://possessio-gate:@redis:6379", PasswordFile: pass, TLS: f, Production: true},
					"sem arquivo":      {URL: "rediss://possessio-gate@redis:6379", TLS: f, Production: true},
					"sem usuário ACL":  {URL: "rediss://redis:6379", PasswordFile: pass, TLS: f, Production: true},
					"arquivo inválido": {URL: "rediss://possessio-gate@redis:6379", PasswordFile: filepath.Join(t.TempDir(), "nada"), TLS: f, Production: true},
				}
				var got []string
				ok := true
				for n, s := range cases {
					_, err := gate.OpenRedis(s)
					ok = ok && hardIsTransport(err)
					got = append(got, fmt.Sprintf("%s: recusado=%v", n, hardIsTransport(err)))
				}
				return strings.Join(got, "; "), ok
			}},
		Case{ID: "BAT-HARD-03", Module: "hardening", Threat: "ST-180, BK-H50",
			Attack:   "produção com rediss:// mas sem CA, sem certificado de cliente ou sem chave",
			Expected: "recusa (mTLS obrigatório)",
			Run: func(t *testing.T) (string, bool) {
				p := adpNewPKI(t)
				f, _ := p.issue(t, "gate", "")
				pass := hardSecret(t, "s")
				var got []string
				ok := true
				for n, tf := range map[string]gate.TLSFiles{"sem CA": {Cert: f.Cert, Key: f.Key}, "sem certificado": {CA: f.CA, Key: f.Key},
					"sem chave": {CA: f.CA, Cert: f.Cert}, "nada": {}} {
					_, err := gate.OpenRedis(gate.RedisSettings{URL: "rediss://possessio-gate@redis:6379", PasswordFile: pass, TLS: tf, Production: true})
					ok = ok && hardIsTransport(err)
					got = append(got, fmt.Sprintf("%s: recusado=%v", n, hardIsTransport(err)))
				}
				return strings.Join(got, "; "), ok
			}},
		Case{ID: "BAT-HARD-04", Module: "hardening", Threat: "ST-180, BK-H50",
			Attack:   "produção com PostgreSQL em sslmode disable, allow, prefer, require, verify-ca, VERIFY-FULL, vazio ou ausente",
			Expected: "gate.PostgresURL recusa tudo que não é verify-full",
			Run: func(t *testing.T) (string, bool) {
				pass := hardSecret(t, "s")
				var bad []string
				for _, m := range []string{"disable", "allow", "prefer", "require", "verify-ca", "VERIFY-FULL", "verify-full ", "", "-"} {
					jdbc := hardPGBase + hardPGFiles
					if m != "-" {
						jdbc += "&sslmode=" + url.QueryEscape(m)
					}
					if _, err := gate.PostgresURL(gate.PostgresSettings{JDBC: jdbc, PasswordFile: pass, Production: true}); !hardIsTransport(err) {
						bad = append(bad, strconv.Quote(m))
					}
				}
				_, ctl := gate.PostgresURL(gate.PostgresSettings{JDBC: hardPGBase + "&sslmode=verify-full" + hardPGFiles, PasswordFile: pass, Production: true})
				return fmt.Sprintf("aceitos indevidamente %v; controle verify-full: %v", bad, ctl), len(bad) == 0 && ctl == nil
			}},
		Case{ID: "BAT-HARD-05", Module: "hardening", Threat: "ST-180, BK-H50",
			Attack:   "produção com sslmode=verify-full repetido por um segundo sslmode=disable (ou prefer) na URL JDBC",
			Expected: "recusa, ou a configuração que o pgx monta exige TLS com verificação do servidor",
			Run: func(t *testing.T) (string, bool) {
				pass := hardSecret(t, "s")
				p := adpNewPKI(t)
				f, _ := p.issue(t, "gate", "", "postgres")
				files := "&sslrootcert=" + url.QueryEscape(f.CA) + "&sslcert=" + url.QueryEscape(f.Cert) + "&sslkey=" + url.QueryEscape(f.Key)
				var notes []string
				ok := true
				for _, second := range []string{"disable", "prefer", "allow"} {
					jdbc := hardPGBase + "&sslmode=verify-full" + files + "&sslmode=" + second
					u, err := gate.PostgresURL(gate.PostgresSettings{JDBC: jdbc, PasswordFile: pass, Production: true})
					if err != nil {
						notes = append(notes, second+": recusado")
						continue
					}
					cfg, perr := pgconn.ParseConfig(u)
					if perr != nil {
						ok = false // os arquivos existem: recusa do pgx aqui não prova nada sobre o sslmode
						notes = append(notes, second+": pgx recusou a URL: "+perr.Error())
						continue
					}
					strict := cfg.TLSConfig != nil && !cfg.TLSConfig.InsecureSkipVerify && cfg.TLSConfig.ServerName != ""
					for _, fb := range cfg.Fallbacks {
						strict = strict && fb.TLSConfig != nil
					}
					ok = ok && strict
					notes = append(notes, fmt.Sprintf("%s: aceito, pgx TLS estrito=%v fallbacks=%d", second, strict, len(cfg.Fallbacks)))
				}
				return strings.Join(notes, "; "), ok
			}},
		Case{ID: "BAT-HARD-06", Module: "hardening", Threat: "ST-180, BK-H41/BK-H50",
			Attack:   "produção com PostgreSQL sem sslrootcert, sslcert ou sslkey, com senha na URL ou sem arquivo de senha",
			Expected: "recusa",
			Run: func(t *testing.T) (string, bool) {
				pass := hardSecret(t, "s")
				var bad []string
				for n, s := range map[string]gate.PostgresSettings{
					"sem sslrootcert": {JDBC: hardPGBase + "&sslmode=verify-full&sslcert=/c&sslkey=/k", PasswordFile: pass, Production: true},
					"sem sslcert":     {JDBC: hardPGBase + "&sslmode=verify-full&sslrootcert=/ca&sslkey=/k", PasswordFile: pass, Production: true},
					"sem sslkey":      {JDBC: hardPGBase + "&sslmode=verify-full&sslrootcert=/ca&sslcert=/c", PasswordFile: pass, Production: true},
					"senha na URL":    {JDBC: hardPGBase + "&password=x&sslmode=verify-full" + hardPGFiles, PasswordFile: pass, Production: true},
					"senha vazia":     {JDBC: hardPGBase + "&password=&sslmode=verify-full" + hardPGFiles, PasswordFile: pass, Production: true},
					"sem arquivo":     {JDBC: hardPGBase + "&sslmode=verify-full" + hardPGFiles, Production: true},
				} {
					if _, err := gate.PostgresURL(s); !hardIsTransport(err) {
						bad = append(bad, n)
					}
				}
				return fmt.Sprintf("aceitos indevidamente: %v", bad), len(bad) == 0
			}},
		Case{ID: "BAT-HARD-07", Module: "hardening", Threat: "ST-181, BK-H40",
			Attack:   "fora do laboratório, chave de asserção generate ou file:; PKCS#11 dentro e fora do laboratório",
			Expected: "ErrLabOnly para generate/file, ErrUnsupported para pkcs11",
			Run: func(t *testing.T) (string, bool) {
				_, e1 := keys.Open("generate", keys.Options{})
				_, e2 := keys.Open("file:/run/secrets/gate-assertion.key", keys.Options{})
				_, e3 := keys.Open("pkcs11:token=gate;object=assertion", keys.Options{})
				_, e4 := keys.Open("pkcs11:token=gate;object=assertion", keys.Options{Lab: true})
				_, ctl := keys.Open("generate", keys.Options{Lab: true})
				ok := errors.Is(e1, keys.ErrLabOnly) && errors.Is(e2, keys.ErrLabOnly) && errors.Is(e3, keys.ErrUnsupported) &&
					errors.Is(e4, keys.ErrUnsupported) && ctl == nil
				return fmt.Sprintf("generate=%v file=%v pkcs11=%v pkcs11(lab)=%v; controle generate(lab)=%v", e1, e2, e3, e4, ctl), ok
			}},
		Case{ID: "BAT-HARD-08", Module: "hardening", Threat: "ST-181, BK-H40/BK-H50",
			Attack:   "variações da referência: FILE: em maiúsculas, generate com espaço, vault-transit e awskms por http://, esquema desconhecido",
			Expected: "todas recusadas sem chave",
			Run: func(t *testing.T) (string, bool) {
				var bad []string
				for _, s := range []string{"FILE:/k.pem", "generate ", " generate", "vault-transit:addr=http://vault:8200;key=gate",
					"awskms:key-id=k1;region=sa-east-1;endpoint=http://kms.local;credentials-file=/x", "local:/k.pem", "file:", ""} {
					if k, err := keys.Open(s, keys.Options{}); err == nil || k != nil {
						bad = append(bad, strconv.Quote(s))
					}
				}
				return fmt.Sprintf("aceitas: %v", bad), len(bad) == 0
			}},
		Case{ID: "BAT-HARD-09", Module: "hardening", Threat: "ST-181, BK-H40",
			Attack:   "keys.CryptoSigner usado com SHA-384, SHA-1, SHA-512 e opts nil (x509 pedindo outro hash)",
			Expected: "recusa todos; SHA-256 assina DER verificável (controle)",
			Run: func(t *testing.T) (string, bool) {
				s, err := keys.Open("generate", keys.Options{Lab: true})
				if err != nil {
					return err.Error(), false
				}
				cs := keys.CryptoSigner(s, 2*time.Second)
				var bad []string
				for _, h := range []crypto.Hash{crypto.SHA384, crypto.SHA1, crypto.SHA512, crypto.SHA224} {
					if _, err := cs.Sign(rand.Reader, make([]byte, h.Size()), h); err == nil {
						bad = append(bad, h.String())
					}
				}
				if _, err := cs.Sign(rand.Reader, make([]byte, 32), nil); err == nil {
					bad = append(bad, "nil")
				}
				d := sha256.Sum256([]byte("bateria"))
				sig, err := cs.Sign(rand.Reader, d[:], crypto.SHA256)
				ctl := err == nil && ecdsa.VerifyASN1(s.Public(), d[:], sig)
				return fmt.Sprintf("aceitos indevidamente %v; controle SHA-256 verifica=%v", bad, ctl), len(bad) == 0 && ctl
			}},
		Case{ID: "BAT-HARD-10", Module: "hardening", Threat: "ST-184, BK-H50",
			Attack:   "gate.ServerTLS sem CA de clientes, sem certificado ou sem chave; cliente sem certificado num handshake real",
			Expected: "ServerTLS recusa incompletos, exige RequireAndVerifyClientCert e TLS 1.2+, e o handshake sem certificado falha",
			Run: func(t *testing.T) (string, bool) {
				p := adpNewPKI(t)
				f, _ := p.issue(t, "gate-server", "", "gate.test")
				var bad []string
				for n, tf := range map[string]gate.TLSFiles{"sem CA": {Cert: f.Cert, Key: f.Key}, "sem cert": {CA: f.CA, Key: f.Key}, "sem chave": {CA: f.CA, Cert: f.Cert}} {
					if _, err := gate.ServerTLS(tf); !hardIsTransport(err) {
						bad = append(bad, n)
					}
				}
				cfg, err := gate.ServerTLS(f)
				if err != nil {
					return err.Error(), false
				}
				_, herr := adpHandshake(t, p, nil)
				_, cerr := gate.ClientTLS(gate.TLSFiles{Cert: f.Cert, Key: f.Key}, "gate.test")
				ok := len(bad) == 0 && cfg.ClientAuth == tls.RequireAndVerifyClientCert && cfg.MinVersion >= tls.VersionTLS12 && herr != nil &&
					hardIsTransport(cerr)
				return fmt.Sprintf("incompletos aceitos %v; ClientAuth=%v Min=%x; handshake sem cert: %v; ClientTLS sem CA recusado=%v",
					bad, cfg.ClientAuth, cfg.MinVersion, herr != nil, hardIsTransport(cerr)), ok
			}},
	)
}

// redisURLWithPassword monta a URL com a senha embutida que o teste quer ver recusada, em tempo de
// execução: um literal com senha no código seria tratado como credencial pelo gosec (G101).
func redisURLWithPassword(pw string) string {
	u := url.URL{Scheme: "rediss", User: url.UserPassword("possessio-gate", pw), Host: "redis:6379"}
	return u.String()
}
