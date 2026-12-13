// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-relay é o segundo salto entre a borda e uma aplicação legada (spec/suite/relay.md, BK-RY): só repassa o
// pedido com Possessio-Context assinado pelo gate e preso a ele, e tira a marca antes de repassar.
//
//	possessio-relay serve -upstream http://app:8080 -origin https://app.example.com -audience NOME -jwks gate-jwks.json
//	                      -observation relay-observation.json [-mode observe|block] [-issuer https://gate.internal]
//	                      [-listen 0.0.0.0:8080] [-health 0.0.0.0:9006] [-upstream-ca ca.crt] [-min-observe 24h]
//	                      [-accept-unobserved "motivo"] [-body-limit 65536]
//	possessio-relay check -observation relay-observation.json -origin … -audience … [-issuer …] [-min-observe 24h]
//
// block só sobe com observação registrada que baste (BK-RY23); check diz se basta.
// Saída: 0 ok; 1 falha; 2 uso; 3 observação insuficiente para o block.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/pcontext"
	"possessiosec.com/possessio/go/relay"
	"possessiosec.com/possessio/go/server"
)

// minObserveFloor é o menor -min-observe aceito: menos que isso não é observação.
const minObserveFloor = time.Hour

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		return usage(stderr)
	}
	switch args[0] {
	case "serve":
		o, code := parse("serve", args[1:], stderr)
		if code != 0 {
			return code
		}
		return serve(o, stderr)
	case "check":
		o, code := parse("check", args[1:], stderr)
		if code != 0 {
			return code
		}
		return check(o, stdout, stderr)
	}
	return usage(stderr)
}

func usage(w io.Writer) int {
	_, _ = fmt.Fprintln(w, "uso: possessio-relay serve -upstream URL -origin URL -audience NOME -jwks ARQ -observation ARQ [-mode observe|block] …")
	_, _ = fmt.Fprintln(w, "     possessio-relay check -observation ARQ -origin URL -audience NOME [-issuer URL] [-min-observe 24h]")
	return 2
}

type opts struct {
	listen, health, upstream, upstreamCA, origin, audience, issuer, jwks, mode, observation, acceptUnobserved string
	minObserve                                                                                                time.Duration
	bodyLimit                                                                                                 int64
}

func parse(name string, args []string, stderr io.Writer) (opts, int) {
	var o opts
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.observation, "observation", "", "arquivo de observação (escrito em observe, lido pelo block)")
	fs.StringVar(&o.origin, "origin", "", "origem pública da aplicação, a mesma da rota no gate (https://host)")
	fs.StringVar(&o.audience, "audience", "", "audiência da marca: o backend da rota no gate (nome da aplicação)")
	fs.StringVar(&o.issuer, "issuer", "https://gate.internal", "emissor da marca (gate.issuer)")
	fs.DurationVar(&o.minObserve, "min-observe", 24*time.Hour, "observação mínima antes do block (pelo menos 1h)")
	if name == "serve" {
		fs.StringVar(&o.listen, "listen", "0.0.0.0:8080", "endereço que a borda chama")
		fs.StringVar(&o.health, "health", "0.0.0.0:9006", "endereço de /readyz (vazio desliga)")
		fs.StringVar(&o.upstream, "upstream", "", "aplicação legada: http[s]://host[:porta]")
		fs.StringVar(&o.upstreamCA, "upstream-ca", "", "CA da aplicação, quando https (padrão: as do sistema)")
		fs.StringVar(&o.jwks, "jwks", "", "JWKS público do gate (relido a cada 5 min)")
		fs.StringVar(&o.mode, "mode", relay.Observe, "observe ou block")
		fs.StringVar(&o.acceptUnobserved, "accept-unobserved", "", "liga o block sem observação suficiente; o motivo vai ao log a cada início")
		fs.Int64Var(&o.bodyLimit, "body-limit", relay.DefaultBodyLimit, "corpo que o gate vê inteiro (with_request_body da borda)")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return o, 2
	}
	missing := o.observation == "" || o.origin == "" || o.audience == "" || o.issuer == ""
	if name == "serve" {
		missing = missing || o.upstream == "" || o.jwks == ""
	}
	if missing {
		_, _ = fmt.Fprintln(stderr, "possessio-relay: faltam parâmetros obrigatórios")
		return o, usage(stderr)
	}
	if o.minObserve < minObserveFloor {
		_, _ = fmt.Fprintln(stderr, "possessio-relay: -min-observe de pelo menos 1h")
		return o, 2
	}
	if o.bodyLimit < 0 || o.bodyLimit > 16<<20 {
		_, _ = fmt.Fprintln(stderr, "possessio-relay: -body-limit de 0 a 16 MiB")
		return o, 2
	}
	return o, 0
}

func (o opts) identity() relay.Identity {
	return relay.Identity{Audience: o.audience, Issuer: o.issuer, Origin: strings.TrimSuffix(o.origin, "/")}
}

func check(o opts, stdout, stderr io.Writer) int {
	rec, err := relay.ReadRecord(o.observation)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "possessio-relay:", err)
		return 3
	}
	sum, err := relay.ReadyForBlock(rec, o.identity(), time.Now(), o.minObserve)
	_, _ = fmt.Fprintln(stdout, "observação:", sum)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "possessio-relay: block recusado:", err)
		return 3
	}
	_, _ = fmt.Fprintln(stdout, "block: a observação basta")
	return 0
}

func serve(o opts, stderr io.Writer) int {
	logger := log.New(stderr, "", 0)
	fail := func(err error) int { logger.Printf("possessio-relay: %v", err); return 1 }
	up, err := url.Parse(o.upstream)
	if err != nil {
		return fail(fmt.Errorf("destino: %w", err))
	}
	id := o.identity()
	now := time.Now()
	var rec *relay.Observation
	switch o.mode {
	case relay.Observe:
		obs, reset, err := relay.OpenObservation(o.observation, id, now)
		if err != nil {
			return fail(err)
		}
		if reset {
			logger.Printf("possessio-relay: observação de outra aplicação em %s; recomeçada do zero", o.observation)
		}
		if err := obs.Flush(); err != nil {
			return fail(fmt.Errorf("observação: %w", err))
		}
		rec = obs
	case relay.Block:
		r, err := relay.ReadRecord(o.observation)
		sum := ""
		if err == nil {
			sum, err = relay.ReadyForBlock(r, id, now, o.minObserve)
		}
		logger.Printf("possessio-relay: observação: %s", sum)
		if err != nil {
			if strings.TrimSpace(o.acceptUnobserved) == "" {
				logger.Printf("possessio-relay: block recusado: %v", err)
				return 3
			}
			logger.Printf("possessio-relay: block sem observação suficiente (%v), aceito por: %s", err, o.acceptUnobserved)
		}
	default:
		_, _ = fmt.Fprintln(stderr, "possessio-relay: -mode observe ou block")
		return 2
	}
	transport, err := upstreamTransport(up, o.upstreamCA)
	if err != nil {
		return fail(err)
	}
	clock := server.Clock(time.Now)
	jwksPath := filepath.Clean(o.jwks)
	keys := server.NewJwksResolver(func() (string, error) { return readSmall(jwksPath) }, 10*time.Second, clock)
	if _, err := keys.Resolve("", "ES256"); !keys.Available() {
		return fail(fmt.Errorf("JWKS do gate em %s ilegível: %v", jwksPath, err))
	}
	h, err := relay.New(relay.Config{
		Verifier: &pcontext.Verifier{Keys: keys, Issuer: o.issuer, Audience: o.audience, Clock: clock,
			Replay: server.NewMemoryReplayCache(clock)},
		Origin: o.origin, Upstream: up, Mode: o.mode, BodyLimit: o.bodyLimit, Transport: transport, Log: logger, Record: rec,
	})
	if err != nil {
		return fail(err)
	}
	srv := &http.Server{Addr: o.listen, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: logger}
	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		return fail(err)
	}
	var hsrv *http.Server
	if o.health != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
			if !keys.Available() {
				_, _ = keys.Resolve("", "ES256")
			}
			if !keys.Available() {
				http.Error(w, "jwks", http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, "ok\n")
		})
		hsrv = &http.Server{Addr: o.health, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		hln, err := net.Listen("tcp", o.health)
		if err != nil {
			return fail(err)
		}
		go func() { _ = hsrv.Serve(hln) }()
	}
	logger.Printf("possessio-relay: %s em %s → %s, audiência %s, origem %s", o.mode, ln.Addr(), up.Redacted(), o.audience, id.Origin)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if rec != nil {
				if err := rec.Flush(); err != nil {
					logger.Printf("possessio-relay: observação não gravada: %v", err)
				}
			}
		case <-stop:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = srv.Shutdown(ctx)
			if hsrv != nil {
				_ = hsrv.Shutdown(ctx)
			}
			cancel()
			if rec != nil {
				if err := rec.Flush(); err != nil {
					return fail(err)
				}
			}
			return 0
		case err := <-done:
			if errors.Is(err, http.ErrServerClosed) {
				return 0
			}
			return fail(err)
		}
	}
}

// upstreamTransport fala só HTTP/1.1 com a aplicação (BK-WAF42), sem proxy do ambiente; com https, TLS 1.2 ou mais e
// o nome do destino conferido.
func upstreamTransport(up *url.URL, caFile string) (*http.Transport, error) {
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	if up.Scheme == "https" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: up.Hostname()}
		if caFile != "" {
			pem, err := readSmall(filepath.Clean(caFile))
			if err != nil {
				return nil, fmt.Errorf("CA da aplicação: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(pem)) {
				return nil, errors.New("CA da aplicação sem certificado PEM")
			}
			cfg.RootCAs = pool
		}
		t.TLSClientConfig = cfg
	} else if caFile != "" {
		return nil, errors.New("-upstream-ca só com destino https")
	}
	return t, nil
}

// readSmall lê um arquivo de configuração de até 256 KiB.
func readSmall(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err != nil {
		return "", err
	}
	if len(b) > 256<<10 {
		return "", fmt.Errorf("%s maior que 256 KiB", path)
	}
	return string(b), nil
}
