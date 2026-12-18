// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-bench é a ferramenta de medição do gate. Gera chaves de teste (IdP e aparelho),
// tokens e proofs frescos (um jti por requisição) e mede o gate por HTTP (pelo Envoy) ou direto pelo
// ext_authz gRPC. Só laboratório: as chaves geradas são descartáveis.
//
//	possessio-bench setup  -dir D                     # chaves, possessio-gate.json com o JWKS e o SQL do aparelho
//	possessio-bench run    -dir D -target URL|grpc://127.0.0.1:9191 -scenario refuse|valid -n 20000 -warmup 5000
//	possessio-bench study  -dir D -rounds 20 -rate 200 -n 2000   # laço aberto, braços sorteados, intervalo de 95% (study.go)
//	possessio-bench firstok -dir D -target grpc://127.0.0.1:9191 -since <unix ns>   # partida até a 1ª decisão correta
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json" // só para os arquivos de teste que esta ferramenta mesma escreve; nunca entrada de segurança
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"possessiosec.com/possessio/go/server"
)

var b64 = base64.RawURLEncoding

type keyFile struct {
	IdpD, DeviceD string
	Sub, Device   string
}

func priv(d string) *ecdsa.PrivateKey {
	b, err := b64.DecodeString(d)
	must(err)
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), b)
	must(err)
	return k
}

// scalar é a chave privada crua (32 bytes, base64url) que vai para keys.json.
func scalar(k *ecdsa.PrivateKey) string {
	b, err := k.Bytes()
	must(err)
	return b64.EncodeToString(b)
}

func pubJWK(k *ecdsa.PrivateKey) map[string]any {
	raw, err := k.PublicKey.Bytes() // 0x04 || X || Y
	must(err)
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(raw[1:33]), "y": b64.EncodeToString(raw[33:])}
}

func sign(k *ecdsa.PrivateKey, header, payload any) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, k, sum[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64.EncodeToString(sig)
}

// Nomes que setup grava e que deploy/lab/bench/compose.yaml (serviço bench-files) entrega aos contêineres.
const (
	gateConfigFile = "possessio-gate.json"
	deviceSQLFile  = "20-bench-device.sql"
	jwksFile       = "jwks.json" // JWKS do IdP de teste para o filtro jwt_authn do Envoy (braço de comparação do estudo)
)

// createBenchDir cria o diretório de trabalho (só o último nível, 0700; o pai tem de existir) pela raiz do pai e o abre
// como raiz. Um -dir que já existe é aceito; um link simbólico no último nível que saia do pai, não.
func createBenchDir(dir string) *os.Root {
	p, err := filepath.Abs(dir)
	must(err)
	parent, err := os.OpenRoot(filepath.Dir(p))
	must(err)
	defer func() { _ = parent.Close() }() // a raiz do diretório criado continua aberta
	if err := parent.Mkdir(filepath.Base(p), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		panic(err)
	}
	r, err := parent.OpenRoot(filepath.Base(p))
	must(err)
	return r
}

// benchDir abre o diretório de trabalho (-dir, escolhido pelo operador do laboratório) como raiz: os nomes lidos e
// escritos são fixos e nenhum acesso sai dele (os.Root recusa .. e links simbólicos para fora).
func benchDir(dir string) *os.Root {
	r, err := os.OpenRoot(filepath.Clean(dir))
	must(err)
	return r
}

// writeIn grava name dentro da raiz; uma escrita perdida deixaria o laboratório com chaves e configuração desencontradas.
func writeIn(r *os.Root, name string, data []byte, perm os.FileMode) {
	must(r.WriteFile(name, data, perm))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func load(dir string) (keyFile, *ecdsa.PrivateKey, *ecdsa.PrivateKey, string) {
	r := benchDir(dir)
	defer func() { _ = r.Close() }() // raiz aberta para nomes fixos; nada a perder no fechamento
	raw, err := r.ReadFile("keys.json")
	must(err)
	var kf keyFile
	_ = json.Unmarshal(raw, &kf)
	dev := priv(kf.DeviceD)
	jkt, _ := server.Thumbprint(pubJWK(dev))
	return kf, priv(kf.IdpD), dev, jkt
}

func setup(dir string) {
	r := createBenchDir(dir)
	defer func() { _ = r.Close() }() // raiz aberta para nomes fixos; nada a perder no fechamento
	idp, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kf := keyFile{IdpD: scalar(idp), DeviceD: scalar(dev), Sub: "lab-user-1", Device: "lab-device-1"}
	raw, _ := json.MarshalIndent(kf, "", "  ")
	writeIn(r, "keys.json", raw, 0o600)
	jwk := pubJWK(idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "lab-idp-1", "sig", "ES256"
	cfg := map[string]any{
		"gate":    map[string]any{"issuer": "https://gate.lab.example.com", "assertionLifetimeSeconds": 30},
		"token":   map[string]any{"issuer": "https://idp.lab.example.com/realms/lab", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"dpop":    map[string]any{"maxAgeSeconds": 300, "skewSeconds": 60},
		"callers": []any{map[string]any{"id": "edge-envoy", "edge": true}},
		// o Envoy de referência escreve o XFCC (SANITIZE_SET): fonte xfcc, o adaptador opcional (S-0062)
		"edge":          map[string]any{"certificateSource": "xfcc"},
		"defaultOrigin": "http://127.0.0.1:8080",
		"routes": []any{map[string]any{"id": "accounts", "match": "/v1/accounts/**", "backend": "accounts-api",
			"require": "dpop+device", "mode": "enforce"}},
	}
	raw, _ = json.MarshalIndent(cfg, "", "  ")
	// 0600 como tudo daqui: o serviço bench-files de deploy/lab/bench/compose.yaml entrega o arquivo ao gate (65532).
	writeIn(r, gateConfigFile, raw, 0o600)
	raw, _ = json.Marshal(map[string]any{"keys": []any{jwk}})
	writeIn(r, jwksFile, raw, 0o600)
	jkt, _ := server.Thumbprint(pubJWK(dev))
	sql := fmt.Sprintf("-- Só laboratório: aparelho de teste do laboratório de medição.\nINSERT INTO possessio_devices (device_id, sub, jkt_current, state) VALUES ('%s', '%s', '%s', 'active');\n", kf.Device, kf.Sub, jkt)
	// 0600: bench-files entrega o SQL ao PostgreSQL (dono postgres) no volume bench-pg.
	writeIn(r, deviceSQLFile, []byte(sql), 0o600)
	fmt.Println("jkt", jkt)
}

type req struct {
	headers map[string]string
}

const htu = "http://127.0.0.1:8080/v1/accounts/1"
const path = "/v1/accounts/1"

func makeRequests(dir, scenario string, n int) []req {
	out := make([]req, n)
	if scenario == "refuse" {
		for i := range out {
			out[i] = req{map[string]string{}}
		}
		return out
	}
	kf, idp, dev, jkt := load(dir)
	now := time.Now().Unix()
	token := sign(idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "lab-idp-1"},
		map[string]any{"iss": "https://idp.lab.example.com/realms/lab", "aud": "api", "sub": kf.Sub, "iat": now, "exp": now + 3600,
			"cnf": map[string]any{"jkt": jkt}})
	ath := server.Ath(token)
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	run := b64.EncodeToString(nonce)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < n; i += 4 {
				proof := sign(dev, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(dev)},
					map[string]any{"jti": fmt.Sprintf("bench-%s-%08d", run, i), "htm": "GET", "htu": htu, "iat": now, "ath": ath})
				out[i] = req{map[string]string{"authorization": "DPoP " + token, "dpop": proof}}
			}
		}(w)
	}
	wg.Wait()
	return out
}

type caller interface {
	call(r req) (int, error)
}

type httpCaller struct {
	c   *http.Client
	url string
}

func (h *httpCaller) call(r req) (int, error) {
	q, _ := http.NewRequest("GET", h.url, nil)
	for k, v := range r.headers {
		q.Header.Set(k, v)
	}
	resp, err := h.c.Do(q)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close() // corpo já drenado; o fechamento não muda a medida
	return resp.StatusCode, nil
}

// detail faz o mesmo pedido e, quando a resposta não é 2xx, devolve de onde ela veio: o cabeçalho retry-after e o
// começo do corpo. O 503 do gate traz {"error":"temporarily_unavailable","reason":...}; o do Envoy (ext_authz sem
// resposta no prazo) vem sem corpo.
func (h *httpCaller) detail(r req) (int, string, error) {
	q, _ := http.NewRequest("GET", h.url, nil)
	for k, v := range r.headers {
		q.Header.Set(k, v)
	}
	resp, err := h.c.Do(q)
	if err != nil {
		return 0, "", err
	}
	head, _ := io.ReadAll(io.LimitReader(resp.Body, 160))
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, "", nil
	}
	return resp.StatusCode, fmt.Sprintf("retry-after=%q body=%q", resp.Header.Get("retry-after"), head), nil
}

// nullAuthz é um serviço ext_authz que permite tudo sem olhar nada: o braço que mede só o custo de o Envoy
// perguntar a alguém por gRPC.
type nullAuthz struct {
	authv3.UnimplementedAuthorizationServer
}

func (nullAuthz) Check(context.Context, *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	return &authv3.CheckResponse{Status: &rpcstatus.Status{Code: 0}, HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{}}}, nil
}

func serveNullAuthz(listen string) {
	l, err := net.Listen("tcp", listen)
	must(err)
	g := grpc.NewServer()
	authv3.RegisterAuthorizationServer(g, nullAuthz{})
	must(g.Serve(l))
}

// envoyStats imprime os contadores do Envoy que dizem quem respondeu errado: 5xx por listener e por cluster, e
// os resultados do ext_authz. O endereço do admin é o de envoy-bench.yaml.
func envoyStats() {
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://127.0.0.1:9901/stats?filter=(ext_authz|rq_5xx|rq_503|rq_timeout|overflow|cx_connect_fail)")
	must(err)
	_, _ = io.Copy(os.Stdout, resp.Body)
	_ = resp.Body.Close()
}

type grpcCaller struct{ c authv3.AuthorizationClient }

func (g *grpcCaller) call(r req) (int, error) {
	h := map[string]string{":authority": "127.0.0.1:8080", ":method": "GET", ":path": path, "x-forwarded-proto": "http"}
	for k, v := range r.headers {
		h[k] = v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := g.c.Check(ctx, &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Path: path, Host: "127.0.0.1:8080", Headers: h, Id: fmt.Sprint(time.Now().UnixNano())}}}})
	if err != nil {
		return 0, err
	}
	if ok := resp.GetOkResponse(); ok != nil {
		return 200, nil
	}
	return int(resp.GetDeniedResponse().GetStatus().GetCode()), nil
}

func newCaller(target string, conc int) caller {
	if strings.HasPrefix(target, "grpc://") {
		cc, err := grpc.NewClient(strings.TrimPrefix(target, "grpc://"), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			panic(err)
		}
		return &grpcCaller{authv3.NewAuthorizationClient(cc)}
	}
	tr := &http.Transport{MaxIdleConnsPerHost: conc, MaxConnsPerHost: conc, DisableCompression: true}
	return &httpCaller{&http.Client{Transport: tr, Timeout: 5 * time.Second}, target}
}

func pct(d []time.Duration, p float64) time.Duration {
	i := int(float64(len(d))*p+0.5) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(d) {
		i = len(d) - 1
	}
	return d[i]
}

func ms(d time.Duration) string { return fmt.Sprintf("%.3f", float64(d.Microseconds())/1000) }

func runBench(dir, target, scenario string, n, warmup, conc int, label string) {
	want := 401
	if scenario == "valid" {
		want = 200
	}
	c := newCaller(target, conc)
	if warmup > 0 {
		wr := makeRequests(dir, scenario, warmup)
		measure(c, wr, conc)
	}
	rs := makeRequests(dir, scenario, n)
	lat, bad, elapsed := measure(c, rs, conc)
	_ = want
	wrong := 0
	for _, s := range bad {
		if s != want {
			wrong++
		}
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	fmt.Printf("%s\tscenario=%s\tn=%d\tconc=%d\tp50=%s\tp90=%s\tp99=%s\tp99.9=%s\tmax=%s\trps=%.0f\twrong=%d\n", label, scenario, n, conc,
		ms(pct(lat, .5)), ms(pct(lat, .9)), ms(pct(lat, .99)), ms(pct(lat, .999)), ms(lat[len(lat)-1]), float64(n)/elapsed.Seconds(), wrong)
}

func measure(c caller, rs []req, conc int) ([]time.Duration, []int, time.Duration) {
	lat := make([]time.Duration, len(rs))
	status := make([]int, len(rs))
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < len(rs); i += conc {
				t0 := time.Now()
				s, err := c.call(rs[i])
				lat[i] = time.Since(t0)
				if err != nil {
					s = -1
				}
				status[i] = s
			}
		}(w)
	}
	wg.Wait()
	return lat, status, time.Since(start)
}

func firstOK(dir, target string, since int64) {
	c := newCaller(target, 1)
	for {
		rs := makeRequests(dir, "valid", 1)
		if s, err := c.call(rs[0]); err == nil && s == 200 {
			fmt.Printf("first-correct-decision-ms=%.1f\n", float64(time.Now().UnixNano()-since)/1e6)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fixture escreve fixture.json para os microbenchmarks das três linguagens: um proof, o token, o JWKS do IdP.
func fixture(dir string) {
	kf, idp, dev, jkt := load(dir)
	now := time.Now().Unix()
	token := sign(idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "lab-idp-1"},
		map[string]any{"iss": "https://idp.lab.example.com/realms/lab", "aud": "api", "sub": kf.Sub, "iat": now, "exp": now + 365*86400,
			"cnf": map[string]any{"jkt": jkt}})
	proof := sign(dev, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(dev)},
		map[string]any{"jti": "bench-fixture-0001", "htm": "GET", "htu": htu, "iat": now, "ath": server.Ath(token)})
	jwk := pubJWK(idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "lab-idp-1", "sig", "ES256"
	jwks, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
	out, _ := json.MarshalIndent(map[string]any{"now": now, "proof": proof, "method": "GET", "htu": htu, "accessToken": token,
		"jkt": jkt, "jwks": string(jwks), "issuer": "https://idp.lab.example.com/realms/lab", "audience": "api"}, "", "  ")
	r := benchDir(dir)
	defer func() { _ = r.Close() }() // raiz aberta para nomes fixos; nada a perder no fechamento
	writeIn(r, "fixture.json", out, 0o600)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "uso: possessio-bench setup|run|study|firstok ...")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", ".", "diretório das chaves e da configuração")
	target := fs.String("target", "http://127.0.0.1:8080/v1/accounts/1", "URL ou grpc://host:porta")
	scenario := fs.String("scenario", "refuse", "refuse (401 sem token) ou valid (token + proof, verificação de assinatura)")
	n := fs.Int("n", 20000, "requisições medidas")
	warmup := fs.Int("warmup", 5000, "requisições de aquecimento (fora da medida)")
	conc := fs.Int("c", 1, "conexões/requisições concorrentes")
	label := fs.String("label", "", "rótulo da linha")
	since := fs.Int64("since", 0, "instante da partida (unix ns)")
	rounds := fs.Int("rounds", 20, "study: rodadas")
	rate := fs.Int("rate", 200, "study: pedidos por segundo, em laço aberto")
	seed := fs.Uint64("seed", 1, "study: semente do sorteio da ordem dos braços e da reamostragem")
	_ = fs.Parse(os.Args[2:])
	switch os.Args[1] {
	case "setup":
		setup(*dir)
	case "run":
		runBench(*dir, *target, *scenario, *n, *warmup, *conc, *label)
	case "fixture":
		fixture(*dir)
	case "study":
		study(*dir, *rounds, *rate, *n, *warmup, *seed)
	case "firstok":
		firstOK(*dir, *target, *since)
	case "nullauthz":
		serveNullAuthz(*target)
	case "envoystats":
		envoyStats()
	}
}
