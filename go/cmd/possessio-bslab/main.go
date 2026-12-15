// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-bslab é o laboratório da assinatura do navegador (S-0046). Só laboratório: chaves sorteadas,
// cadastro e replay em memória, cookies sem Secure em http://localhost. Biblioteca padrão apenas.
//
//	possessio-bslab proxy  -listen 127.0.0.1:18443 -backend http://127.0.0.1:18090 -cookies PHPSESSID [-headers authorization] [-mode enforce]
//	possessio-bslab legacy -listen 127.0.0.1:18091 [-app-sw]
//
// proxy faz o papel do Envoy com ext_authz: cada pedido vai ao gate.Check em processo (com o corpo inteiro), e o
// veredito é aplicado como a borda aplica (resposta própria, ou repasse com Set/Remove e cookies na resposta). Uma
// linha JSON por decisão em stdout. legacy é uma aplicação legada mínima: login com cookie de sessão, formulário,
// fetch, XHR, WebSocket, CSP estrita e, com -app-sw, um Service Worker próprio.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json" // só as linhas de resultado do laboratório; nunca entrada de segurança
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/bsig"
	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "uso: possessio-bslab proxy|legacy [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "proxy":
		proxy(os.Args[2:])
	case "legacy":
		legacy(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "subcomando desconhecido:", os.Args[1])
		os.Exit(2)
	}
}

func proxy(args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:18443", "endereço do proxy (a origem que o navegador vê)")
	backend := fs.String("backend", "http://127.0.0.1:18091", "aplicação legada")
	origin := fs.String("origin", "", "origem pública (padrão http://<listen>)")
	cookies := fs.String("cookies", "PHPSESSID", "cookies de sessão da aplicação, separados por vírgula")
	mode := fs.String("mode", "enforce", "modo da rota do navegador: enforce ou monitor")
	appSW := fs.String("app-sw", "", "caminhos de Service Worker da aplicação, separados por vírgula")
	headers := fs.String("headers", "", "cabeçalhos com a credencial de sessão (ex.: authorization), separados por vírgula")
	underAttack := fs.Bool("challenge", false, "liga o desafio anti-robô em modo sob ataque (o SW resolve sozinho)")
	tlsCA := fs.String("tls-ca", "", "serve HTTPS com uma CA de laboratório sorteada e grava a CA neste arquivo")
	_ = fs.Parse(args)
	scheme := "http://"
	if *tlsCA != "" {
		scheme = "https://"
	}
	if *origin == "" {
		*origin = scheme + strings.Replace(*listen, "127.0.0.1", "localhost", 1)
	}
	target, err := url.Parse(*backend)
	if err != nil {
		log.Fatal(err)
	}
	route := map[string]any{"id": "web", "match": "/**", "backend": "legacy", "require": "browser-sig"}
	if *mode != "enforce" {
		route["mode"], route["owner"], route["setAt"] = *mode, "laboratorio", time.Now().UTC().Format(time.RFC3339)
		route["expiresAt"] = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	}
	idp, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := ecXY(idp)
	jwk := map[string]any{"kty": "EC", "crv": "P-256", "kid": "lab", "use": "sig", "alg": "ES256",
		"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y)}
	conf := map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"defaultOrigin": *origin,
		"routes":        []any{route},
	}
	if *underAttack {
		conf["challenge"] = map[string]any{"underAttackBits": 14, "difficultyBits": 12}
	}
	raw, _ := json.Marshal(conf)
	cfg, err := gate.ParseConfig(string(raw), time.Now(), map[string]bool{"browser-sig": true})
	if err != nil {
		log.Fatal(err)
	}
	clock := time.Now
	replay := server.NewMemoryReplayCache(clock)
	tk := make([]byte, 32)
	_, _ = rand.Read(tk)
	var workers []string
	if *appSW != "" {
		workers = strings.Split(*appSW, ",")
	}
	var sessHeaders []string
	if *headers != "" {
		sessHeaders = strings.Split(*headers, ",")
	}
	svc, err := bsig.New(bsig.Config{Clock: clock, Replay: replay, SessionCookies: strings.Split(*cookies, ","),
		SessionHeaders: sessHeaders, TicketKey: tk, Insecure: strings.HasPrefix(*origin, "http://"), AppWorkers: workers})
	if err != nil {
		log.Fatal(err)
	}
	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g := gate.NewWith(cfg, clock, replay, &gate.MemoryRegistry{}, server.AssertionKey{Kid: "lab", Priv: ak},
		gate.Options{BrowserSignature: svc})
	if *underAttack {
		posture := &challenge.MutablePosture{}
		posture.Set(true)
		ch, err := challenge.New(*cfg.Challenge, challenge.Options{Key: tk, Clock: clock, Replay: replay, Posture: posture})
		if err != nil {
			log.Fatal(err)
		}
		g.WithChallenge(ch)
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	var seq atomic.Int64
	out := json.NewEncoder(os.Stdout)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
		if err != nil {
			http.Error(w, "corpo", 400)
			return
		}
		seen := len(body) <= 1<<20
		if !seen {
			body = body[:1<<20]
		}
		hdr := map[string][]string{}
		for k, v := range r.Header {
			hdr[strings.ToLower(k)] = v
		}
		if r.Host != "" {
			hdr["host"] = []string{r.Host}
		}
		d := g.Check(&gate.CheckRequest{RequestID: fmt.Sprintf("lab-%d", seq.Add(1)), Method: r.Method, RawPath: r.RequestURI,
			Authority: r.Host, SourceAddress: hostOnly(r.RemoteAddr), Headers: hdr, Body: body, BodySeen: seen, EdgeCaller: true})
		gateTime := time.Since(start)
		line := map[string]any{"t": time.Now().UTC().Format(time.RFC3339Nano), "method": r.Method, "path": r.URL.Path,
			"kind": d.Kind, "status": d.Status, "reason": d.Reason, "signed": len(hdr["signature"]) > 0,
			"ua": uaFamily(r.UserAgent()), "gate_us": gateTime.Microseconds(), "rate_key": d.RateKey != ""}
		_ = out.Encode(line)
		for k, v := range d.ResponseHeaders {
			w.Header().Set(k, v)
		}
		for _, c := range d.ResponseCookies {
			w.Header().Add("Set-Cookie", c)
		}
		if !d.Forward {
			if w.Header().Get("content-type") == "" {
				w.Header().Set("content-type", "application/json")
			}
			w.WriteHeader(d.Status)
			_, _ = io.WriteString(w, d.Body)
			return
		}
		for _, n := range d.Remove {
			r.Header.Del(n)
		}
		for _, n := range []string{"signature", "signature-input", "content-digest"} {
			r.Header.Del(n) // a assinatura é do gate; o legado não precisa dela
		}
		for k, v := range d.Set {
			r.Header.Set(k, v)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		rp.ServeHTTP(w, r)
	})
	log.Printf("possessio-bslab proxy: %s → %s (origem %s, modo %s)", *listen, *backend, *origin, *mode)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	if *tlsCA != "" {
		tc, err := labTLS(*tlsCA)
		if err != nil {
			log.Fatal(err)
		}
		srv.TLSConfig = tc
	}
	// também em [::1] na mesma porta: o simulador do iPhone resolve localhost para IPv6 primeiro
	_, port, _ := net.SplitHostPort(*listen)
	addrs := []string{*listen}
	if strings.HasPrefix(*listen, "127.0.0.1:") {
		addrs = append(addrs, "[::1]:"+port)
	}
	errs := make(chan error, len(addrs))
	for _, a := range addrs {
		l, err := net.Listen("tcp", a)
		if err != nil {
			log.Printf("sem %s: %v", a, err)
			continue
		}
		go func() {
			if *tlsCA != "" {
				errs <- srv.ServeTLS(l, "", "")
			} else {
				errs <- srv.Serve(l)
			}
		}()
	}
	log.Fatal(<-errs)
}

func hostOnly(a string) string {
	h, _, err := net.SplitHostPort(a)
	if err != nil {
		return a
	}
	return h
}

func uaFamily(ua string) string {
	switch {
	case strings.Contains(ua, "Firefox/"):
		return "firefox"
	case strings.Contains(ua, "Edg/"):
		return "edge"
	case strings.Contains(ua, "Chrome/"):
		return "chromium"
	case strings.Contains(ua, "iPhone"):
		return "safari-ios"
	case strings.Contains(ua, "Safari/"):
		return "webkit"
	}
	return "outro"
}

// ecXY devolve as coordenadas X e Y (32 bytes cada) da chave pública P-256, pela forma não comprimida 0x04||X||Y.
func ecXY(k *ecdsa.PrivateKey) (x, y []byte) {
	pt, err := k.PublicKey.Bytes()
	if err != nil || len(pt) != 65 {
		panic("chave P-256 inválida")
	}
	return pt[1:33], pt[33:]
}
