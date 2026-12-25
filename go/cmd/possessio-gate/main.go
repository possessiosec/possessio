// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-gate é o gate (variáveis de ambiente em go/gate/README.md §7), para o perfil A do
// laboratório e o perfil de produção endurecido do S-0011 (BK-H40, BK-H41, BK-H50):
// chave da asserção no KMS, segredos em arquivo e mTLS no ext_authz, no Redis e no PostgreSQL.
//
//	possessio-gate              sobe o gate
//	possessio-gate healthcheck  sonda /healthz no loopback (imagem sem shell nem curl)
//	possessio-gate jwks         imprime o JWKS público da asserção (para o possessio-relay, BK-RY33)
//	possessio-gate guard ...    confere ou monta o arquivo de contratos (deploy/container/guard.sh, BK-G94); sem chave
package main

import (
	"strconv"

	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"possessiosec.com/possessio/go/internal/handover"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/adapter/envoy"
	"possessiosec.com/possessio/go/adapter/httpapi"
	"possessiosec.com/possessio/go/adapter/internalapi"
	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/keys"
	"possessiosec.com/possessio/go/server"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func env(k, d string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return d
}

func fatal(msg string, err error) {
	log.Printf("possessio-gate: não subo: %s: %s", msg, logSafe(err.Error()))
	os.Exit(2)
}

// logSafe deixa o texto numa linha só: quebra de linha e caractere de controle viram escape, para um valor
// da configuração não forjar linhas no log. Segredo não chega aqui: os erros de transporte só citam o
// caminho do arquivo e a URL com a senha mascarada.
func logSafe(s string) string {
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

// startup é o que o processo vai abrir, validado antes de qualquer conexão.
type startup struct {
	lab, tls       bool
	listen, health string
	grpcPort       string
	decisionPort   string
	internalPort   string
	serverTLS      gate.TLSFiles
	internalPQ     string // S-0057: política PQ do listener interno; padrão a do ext_authz
	callers        map[string]string
	loopbackCaller string
	memoryReplay   bool
	memoryRegistry bool
	redis          gate.RedisSettings
	postgres       gate.PostgresSettings
}

var errPlan = errors.New("configuração de inicialização recusada")

// plan lê o ambiente. Produção (POSSESSIO_GATE_LAB diferente de true e POSSESSIO_GATE_PROFILE diferente de lab):
// ext_authz só em mTLS com chamadores por SAN, Redis e PostgreSQL só em mTLS com senha de arquivo, nada em memória.
func plan(lookup func(string) (string, bool)) (*startup, error) {
	env := func(k, d string) string {
		if v, ok := lookup(k); ok {
			return v
		}
		return d
	}
	p := &startup{
		lab:            env("POSSESSIO_GATE_LAB", "false") == "true" || env("POSSESSIO_GATE_PROFILE", "") == "lab",
		listen:         env("POSSESSIO_GATE_LISTEN", "127.0.0.1"),
		grpcPort:       env("POSSESSIO_GATE_GRPC_PORT", "9191"),
		decisionPort:   env("POSSESSIO_GATE_DECISION_PORT", "9001"),
		internalPort:   env("POSSESSIO_GATE_INTERNAL_PORT", "9002"),
		health:         env("POSSESSIO_GATE_HEALTH_PORT", "9003"),
		loopbackCaller: env("POSSESSIO_GATE_LOOPBACK_CALLER", ""),
		memoryReplay:   env("POSSESSIO_REPLAY", "redis") == "memory",
		memoryRegistry: env("POSSESSIO_REGISTRY", "postgres") == "memory",
		serverTLS: gate.TLSFiles{CA: env("POSSESSIO_GATE_TLS_CLIENT_CA_FILE", ""), Cert: env("POSSESSIO_GATE_TLS_CERT_FILE", ""),
			Key: env("POSSESSIO_GATE_TLS_KEY_FILE", ""), PQ: env("POSSESSIO_GATE_TLS_PQ", "strict")},
	}
	prod := !p.lab
	p.tls = p.serverTLS != (gate.TLSFiles{PQ: p.serverTLS.PQ})
	if p.serverTLS.PQ != "strict" && p.serverTLS.PQ != "prefer" {
		return nil, fmt.Errorf("%w: POSSESSIO_GATE_TLS_PQ deve ser strict ou prefer (S-0057)", errPlan)
	}
	p.internalPQ = env("POSSESSIO_GATE_INTERNAL_TLS_PQ", p.serverTLS.PQ)
	if p.internalPQ != "strict" && p.internalPQ != "prefer" {
		return nil, fmt.Errorf("%w: POSSESSIO_GATE_INTERNAL_TLS_PQ deve ser strict ou prefer (S-0057)", errPlan)
	}
	if p.tls || prod {
		if p.serverTLS.CA == "" || p.serverTLS.Cert == "" || p.serverTLS.Key == "" {
			return nil, fmt.Errorf("%w: ext_authz exige POSSESSIO_GATE_TLS_CERT_FILE, _KEY_FILE e _CLIENT_CA_FILE (mTLS, BK-H50)", errPlan)
		}
		callers, err := gate.ParseTLSCallers(env("POSSESSIO_GATE_TLS_CALLERS", ""))
		if err != nil || len(callers) == 0 {
			return nil, fmt.Errorf("%w: POSSESSIO_GATE_TLS_CALLERS vazio ou malformado", errPlan)
		}
		p.callers = callers
	}
	if !p.tls && !net.ParseIP(p.listen).IsLoopback() {
		return nil, fmt.Errorf("%w: ext_authz em texto claro só no loopback", errPlan)
	}
	if prod {
		if p.memoryReplay || p.memoryRegistry {
			return nil, fmt.Errorf("%w: replay e cadastro em memória só no laboratório", errPlan)
		}
		if p.loopbackCaller != "" {
			return nil, fmt.Errorf("%w: POSSESSIO_GATE_LOOPBACK_CALLER é do perfil A do laboratório", errPlan)
		}
	}
	if !p.memoryReplay {
		p.redis = redisSettings(lookup, prod)
		if _, err := gate.OpenRedis(p.redis); err != nil {
			return nil, err
		}
	}
	if !p.memoryRegistry {
		p.postgres = gate.PostgresSettings{JDBC: env("POSSESSIO_REGISTRY_JDBC_URL", ""), PasswordFile: env("POSSESSIO_REGISTRY_PASSWORD_FILE", ""),
			Production: prod}
		if _, err := gate.PostgresURL(p.postgres); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// printJWKS abre a chave da asserção pela mesma referência do gate e imprime só a parte pública (BK-RY33).
func printJWKS(w io.Writer, lookup func(string) (string, bool), lab bool) int {
	spec, _ := lookup("POSSESSIO_GATE_ASSERTION_KEY")
	signer, err := keys.Open(spec, keys.Options{Lab: lab})
	if err != nil {
		log.Printf("possessio-gate: chave da asserção: %s", logSafe(err.Error()))
		return 1
	}
	if _, err := fmt.Fprintln(w, server.AssertionKey{Kid: signer.KeyID(), Signer: signer}.PublicJWKS()); err != nil {
		return 1
	}
	return 0
}

func healthcheck(port string) int {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	_ = resp.Body.Close() // healthcheck: só o status importa
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	lookup := os.LookupEnv
	if len(os.Args) > 1 && os.Args[1] == "check-ssf-redis" {
		if len(os.Args) != 2 {
			_, _ = fmt.Fprintln(os.Stderr, "usage: possessio-gate check-ssf-redis")
			os.Exit(2)
		}
		os.Exit(checkSSFRedis(lookup, os.Stdout))
	}
	if len(os.Args) > 1 && os.Args[1] == "sync-trust" {
		os.Exit(syncTrust(os.Args[2:], os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		port, ok := lookup("POSSESSIO_GATE_HEALTH_PORT")
		if !ok {
			port = "9003"
		}
		os.Exit(healthcheck(port))
	}
	if len(os.Args) > 1 && os.Args[1] == "guard" {
		os.Exit(guardCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	p, err := plan(lookup)
	if err != nil {
		fatal("ambiente", err)
	}
	if len(os.Args) > 1 && os.Args[1] == "jwks" {
		os.Exit(printJWKS(os.Stdout, lookup, p.lab))
	}
	cfgPath, ok := lookup("POSSESSIO_GATE_CONFIG")
	if !ok {
		cfgPath = "/etc/possessio/possessio-gate.json"
	}
	raw, err := os.ReadFile(filepath.Clean(cfgPath)) // POSSESSIO_GATE_CONFIG, do operador
	if err != nil {
		fatal("configuração", err)
	}
	modules := map[string]bool{}
	if v, _ := lookup("POSSESSIO_BSIG_CONFIG"); v != "" {
		modules["browser-sig"] = true
	}
	if reonboardEnabled(lookup) {
		modules["reonboard"] = true // rotas "require": "reonboard" (S-0018)
	}
	cfg, err := gate.ParseConfig(string(raw), time.Now(), modules)
	if err != nil {
		fatal("configuração inválida", err)
	}
	clock := time.Now
	// BK-H40: referência à chave (KMS, Vault Transit; arquivo ou generate só no laboratório), nunca a chave.
	spec, _ := lookup("POSSESSIO_GATE_ASSERTION_KEY")
	signer, err := keys.Open(spec, keys.Options{Lab: p.lab})
	if err != nil {
		fatal("chave da asserção", err)
	}
	// S-0045 (BK-KM05): chave em software fora do laboratório só abre com aceite de risco; mesmo assim, avisa a
	// cada partida, com o kid, para o aviso chegar ao SIEM pelo log do contêiner.
	if keys.IsSoftware(signer) && !p.lab {
		log.Printf("possessio-gate: AVISO: chave da asserção em software (KMS virtual, kid %s): não recomendado em produção; migre para KMS ou HSM (possessio-keys plan)", signer.KeyID())
	}
	key := server.AssertionKey{Kid: signer.KeyID(), Signer: signer}

	var replay server.ReplayCache
	if p.memoryReplay {
		replay = server.NewMemoryReplayCache(clock)
	} else {
		r, err := gate.OpenRedis(p.redis)
		if err != nil {
			fatal("Redis", err)
		}
		// S-0070: com appSessions ligado, ACL sem o dono da sessão impede a subida, com o que falta na mensagem
		stop, warn := gate.SessionOwnersAtStart(cfg, r)
		if stop != nil {
			fatal("Redis", stop)
		}
		if warn != nil {
			log.Printf("possessio-gate: AVISO: dono da sessão da aplicação sem Redis na partida; pedidos com sessão são recusados até ele voltar: %s", logSafe(warn.Error()))
		}
		replay = r
	}
	var registry gate.Registry
	if p.memoryRegistry {
		registry = &gate.MemoryRegistry{}
	} else {
		pg, err := gate.PostgresURL(p.postgres)
		if err != nil {
			fatal("PostgreSQL", err)
		}
		r, err := gate.NewPostgresRegistry(pg)
		if err != nil {
			fatal("cadastro", err)
		}
		registry = gate.NewCachingRegistry(r, 30*time.Second, clock)
	}
	// log de decisão sempre ligado (BK-X31): uma linha JSON por decisão em stdout, encadeada por hash a partir
	// do hash da configuração, para o coletor do SIEM
	// POSSESSIO_DECISION_LOG_FILE grava num arquivo só de acréscimo (0600) que o possessio-telemetry segue (S-0019)
	// Só um gate por vez escreve no arquivo: na troca lado a lado, quem chega guarda as linhas em memória até quem sai
	// largar a trava, e então continua a corrente (BK-OP62).
	openLog := func() (io.Writer, string) { return os.Stdout, cfg.Hash }
	stopWaiting := func() {}
	if path, ok := lookup("POSSESSIO_DECISION_LOG_FILE"); ok && path != "" {
		// gira sozinho por tamanho e idade (S-0055, BK-LG02); o possessio-telemetry segue o nome através da rotação
		// e a cota de disco do possessio-ops apaga os arquivos antigos
		maxB, maxAge, err := rotation(lookup, "POSSESSIO_DECISION_LOG")
		if err != nil {
			fatal("log de decisão", err)
		}
		shared, err := openShared(path, maxB, maxAge, 0) // POSSESSIO_DECISION_LOG_FILE, do operador
		if err != nil {
			fatal("log de decisão", err)
		}
		// roda depois de audit.Close (defer em ordem inversa), com o log já drenado; perda no fechamento vai para o stderr
		defer shared.close()
		stopWaiting = shared.cancel
		openLog = func() (io.Writer, string) {
			w, own := shared.open()
			if own {
				return w, cfg.Hash
			}
			// continua a corrente do arquivo: um reinício não é quebra (audit.chain_broken só para dano de verdade)
			return w, resumeChain(path, cfg.Hash)
		}
	}
	audit := gate.NewJSONDecisionLogFrom(openLog, 65536)
	defer func() { stopWaiting(); audit.Close() }()
	opts := gate.Options{Audit: audit}
	// feed da história do aparelho (S-0043, BK-DH19): só com POSSESSIO_HISTORY_FEED_FILE; caminho normalizado e nomes
	// da query, nunca valores; o log de decisão continua sem caminho (BK-S4)
	if path, ok := lookup("POSSESSIO_HISTORY_FEED_FILE"); ok && path != "" {
		maxB, maxAge, err := rotation(lookup, "POSSESSIO_HISTORY_FEED")
		if err != nil {
			fatal("feed de histórico", err)
		}
		// o possessio-history segue o arquivo ao vivo: um giro anterior basta (BK-DH19)
		shared, err := openShared(path, maxB, maxAge, 1) // POSSESSIO_HISTORY_FEED_FILE, do operador
		if err != nil {
			fatal("feed de histórico", err)
		}
		feed := gate.NewHistoryFeedFrom(func() io.Writer { w, _ := shared.open(); return w }, 65536)
		defer func() {
			shared.cancel()
			feed.Close()
			shared.close()
		}()
		opts.HistoryFeed = feed
	}
	// sync do plano de controle (BK-R10..R17): desligado sem POSSESSIO_SYNC_CONFIG
	sync, err := loadSync(env("POSSESSIO_SYNC_CONFIG", ""), string(raw), time.Now())
	if err != nil {
		fatal("sync do plano de controle", err)
	}
	if sync != nil {
		opts.JwksFetch = sync.jwks(gate.DefaultJwksFetch(cfg))
		opts.Extensions = append(opts.Extensions, sync.crl)
		if sync.telemetry != nil {
			opts.Audit = cpsync.Tee(audit, sync.telemetry)
		}
	}
	// licença e medição (S-0049, BK-LC*): sempre montadas; só leem decisões já tomadas e nunca mudam uma
	var gateRef atomic.Pointer[gate.Gate]
	lic, err := setupLicense(lookup, sync, eventSink{audit}, routeOrigin(&gateRef))
	if err != nil {
		fatal("licença", err)
	}
	opts.Audit = cpsync.Tee(opts.Audit, lic.Meter())
	// sinal de caminho aprendido (S-0030): só em monitor; registra no log de decisão e nunca muda a decisão
	if cfg.Flow.Mode == "monitor" {
		// flow.model, flow.approvers e <modelo>.approval, do operador: absolutos e limpos, lidos pela raiz do diretório
		m, info, err := gate.LoadFlowModel(&cfg.Flow, readInDir)
		if err != nil {
			fatal("modelo do sinal de caminho", err)
		}
		opts.FlowModel = m
		if len(info.Signers) == 0 {
			log.Printf("possessio-gate: sinal de caminho em monitor (só registra), modelo %s sha256 %s SEM aprovação conferida (configure flow.approvers)", cfg.Flow.Model, info.Digest)
		} else {
			log.Printf("possessio-gate: sinal de caminho em monitor (só registra), modelo %s sha256 %s aprovado por %v (anterior %s)", cfg.Flow.Model, info.Digest, info.Signers, info.Previous)
		}
	}
	// assinatura transparente do navegador (S-0046): só com POSSESSIO_BSIG_CONFIG
	bs, err := browserSig(lookup, p.lab, clock, replay)
	if err != nil {
		fatal("assinatura do navegador", err)
	}
	if bs != nil {
		opts.BrowserSignature = bs
		log.Printf("possessio-gate: assinatura do navegador ligada (S-0046)")
	}
	// sinais SSF/CAEP/RISC do provedor de identidade (S-0063): só com POSSESSIO_SSF_CONFIG
	recv, ssfPush, ssfPoll, ssfMon, err := ssfSetup(lookup, clock, replay, cfg.TokenIssuer, audit)
	if err != nil {
		fatal("receptor SSF", err)
	}
	if recv != nil {
		opts.Revocations = recv
		log.Printf("possessio-gate: receptor SSF ligado (S-0063), push=%v poll=%v", ssfPush != nil, ssfPoll != nil)
	}
	if ssfPoll != nil {
		go ssfPoll(context.Background())
	}
	if ssfMon != nil {
		go ssfMon(context.Background())
	}
	// agentes de IA que assinam os pedidos (S-0058): só com o bloco agents ligado; o diretório é relido a cada minuto
	ag, err := newAgents(cfg.Agents, clock, replay)
	if err != nil {
		fatal("diretório de agentes", err)
	}
	if ag != nil {
		opts.Agents = ag.v
		go ag.run(context.Background(), time.Minute)
		log.Printf("possessio-gate: agentes assinados em %s (S-0058)", cfg.Agents.Mode)
	}
	// re-onboarding com passkey (S-0018): só com POSSESSIO_REONBOARD_CONFIG; as páginas do Possessio na frente da aplicação
	ro, err := reonboardSetup(lookup, p.lab, clock, audit)
	if err != nil {
		fatal("re-onboarding", err)
	}
	if ro != nil {
		opts.Browser = ro.host
		go ro.run(context.Background())
		log.Printf("possessio-gate: re-onboarding com passkey ligado (S-0018): páginas em /.possessio/onboard e /.possessio/passkey")
	}
	// contratos por aplicação (BK-G94): arquivo local assinado pelo operador; sem arquivo válido o gate segue sem eles
	if gw := startGuard(lookup, audit, clock); gw != nil {
		opts.Extensions = append(opts.Extensions, gw.ext)
		go gw.run(context.Background(), reloadEvery(lookup))
	}
	g := gate.NewWith(cfg, clock, replay, registry, key, opts)
	gateRef.Store(g)
	go lic.Run(context.Background(), time.Hour)
	// desafio anti-robô (S-0032): sempre montado; sem bloco na configuração, nativo e só sob ataque (BK-CH01)
	chKey, chPrev, err := challengeKeys(lookup)
	if err != nil {
		fatal("desafio anti-robô", err)
	}
	chSecret, err := challengeSecret(lookup)
	if err != nil {
		fatal("desafio anti-robô", err)
	}
	// Sem sync, a camada de runtime da postura só existe se alguém a publicar; ausente, conta como ataque e o desafio
	// pega todo pedido. Com sync, a postura vem do primeiro bundle e, até lá, a dúvida segue apertando.
	if sync == nil {
		if wrote, err := seedPosture(cfg.Challenge.PostureRoot, cfg.Challenge.StaticAttack); err != nil {
			groups, _ := os.Getgroups()
			log.Printf("possessio-gate: aviso: postura inicial não publicada em %s (segue como sob ataque, a borda desafia todo pedido): %v%s",
				cfg.Challenge.PostureRoot, err, postureHint(err, os.Getuid(), os.Getgid(), groups))
		} else if wrote {
			log.Printf("possessio-gate: postura inicial da configuração publicada em %s", cfg.Challenge.PostureRoot)
		}
	}
	ch, err := challenge.New(*cfg.Challenge, challenge.Options{Key: chKey, Previous: chPrev, Clock: clock, Replay: replay,
		Posture: challenge.PostureFor(*cfg.Challenge, clock), Secret: chSecret})
	if err != nil {
		fatal("desafio anti-robô", err)
	}
	g.WithChallenge(ch)
	deviceCAFile, _ := lookup("POSSESSIO_GATE_DEVICE_CA_FILE")
	certs, err := deviceCAPolicy(cfg, deviceCAFile, !p.lab, clock)
	if err != nil {
		fatal("CA de aparelhos", err)
	}
	g.SetClientCertPolicy(certs)
	// recarga do arquivo em execução (BK-X6): a cada POSSESSIO_GATE_RELOAD_SECONDS (máximo e padrão 60) e no SIGHUP.
	// Com o sync ligado a política vem dos bundles, que já trocam as rotas sem reiniciar; o arquivo só vale na partida.
	if sync == nil {
		rl := &reloader{path: cfgPath, gate: g, audit: audit, clock: time.Now, prod: !p.lab, deviceCA: certs != nil, lastText: string(raw), modules: modules}
		go rl.run(context.Background(), reloadEvery(lookup))
	} else {
		log.Printf("possessio-gate: recarga do arquivo desligada; com o sync ligado a política vem dos bundles")
	}
	if sync != nil {
		sync.postureRoot = cfg.Challenge.PostureRoot
		if err := sync.start(context.Background(), g, audit); err != nil {
			fatal("sync do plano de controle", err)
		}
		log.Printf("possessio-gate (Go): sync do plano de controle ligado para a org %s", sync.fetcher.Org())
	}

	// SIGTERM: avisa a borda, continua respondendo até ela desviar e só então termina, com o log drenado (BK-OP61)
	leave := handover.OnTerm()
	lis, err := net.Listen("tcp", net.JoinHostPort(p.listen, p.grpcPort))
	if err != nil {
		fatal("porta do ext_authz", err)
	}
	go func() {
		mux := healthMux(leave)
		// Com prazos: um cliente lento no health não segura goroutines para sempre (slowloris).
		srv := &http.Server{
			Addr:              "127.0.0.1:" + p.health,
			Handler:           mux,
			ReadHeaderTimeout: 2 * time.Second,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      5 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		if err := srv.ListenAndServe(); err != nil {
			log.Printf("health: %v", err)
		}
	}()
	// adaptadores (S-0001, S-0023): ext_authz gRPC e o listener HTTP de decisão (/v1/check, /v1/authz,
	// /v1/auth-request) sobre o mesmo núcleo. Com mTLS (BK-H50), o chamador é o SAN verificado mapeado em
	// POSSESSIO_GATE_TLS_CALLERS e o endereço não conta; sem TLS, só loopback e só o chamador declarado (perfil A).
	adapter := &core.Adapter{Gate: core.InProcess{Gate: g}, CertificateSource: cfg.CertificateSource, CertificateHeader: cfg.CertificateHeader}
	callers := core.Callers{Edge: cfg.Callers, Loopback: p.loopbackCaller, TLS: p.callers}
	var tc, itc *tls.Config
	decisionHost := "127.0.0.1"
	if p.tls {
		if tc, err = gate.ServerTLS(p.serverTLS); err != nil {
			fatal("TLS do ext_authz", err)
		}
		// S-0057: o listener interno pode ir a prefer sozinho (IdP sem ML-KEM); o ext_authz não muda.
		itc = tc
		if p.internalPQ != p.serverTLS.PQ {
			internalTLS := p.serverTLS
			internalTLS.PQ = p.internalPQ
			if itc, err = gate.ServerTLS(internalTLS); err != nil {
				fatal("TLS do listener interno", err)
			}
		}
		if p.internalPQ == "prefer" {
			log.Printf("aviso: listener interno em prefer aceita IdP sem troca de chaves híbrida (BK-PQ05)")
		}
		if p.serverTLS.PQ == "prefer" {
			log.Printf("aviso: POSSESSIO_GATE_TLS_PQ=prefer aceita chamador sem troca de chaves híbrida (BK-PQ05)")
		}
		decisionHost = p.listen
	}
	decision, err := net.Listen("tcp", net.JoinHostPort(decisionHost, p.decisionPort))
	if err != nil {
		fatal("porta de decisão HTTP", err)
	}
	decisionSrv := &http.Server{Handler: (&httpapi.Server{Adapter: adapter, Callers: callers}).Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	leave.HTTP(decisionSrv)
	go func() {
		var err error
		if tc != nil {
			decisionSrv.TLSConfig = tc.Clone()
			err = decisionSrv.ServeTLS(decision, "", "")
		} else {
			err = decisionSrv.Serve(decision)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			fatal("listener de decisão HTTP", err)
		}
	}()
	// listener interno (BK-X12, BK-I24): JWKS da asserção e /v1/device-binding para o IdP. Com TLS, exige o
	// certificado do cliente como os outros; o chamador de /v1/device-binding passa por mTLS com SAN em
	// POSSESSIO_GATE_TLS_CALLERS ou pelo corpo assinado com deviceBindingKeys.
	internal, err := net.Listen("tcp", net.JoinHostPort(decisionHost, p.internalPort))
	if err != nil {
		fatal("porta do listener interno", err)
	}
	internalSrv := &http.Server{Handler: (&internalapi.Server{Gate: g, Callers: callers, Clock: clock, SSF: ssfPush}).Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	leave.HTTP(internalSrv)
	go func() {
		var err error
		if itc != nil {
			internalSrv.TLSConfig = itc.Clone()
			err = internalSrv.ServeTLS(internal, "", "")
		} else {
			err = internalSrv.Serve(internal)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			fatal("listener interno", err)
		}
	}()
	log.Printf("possessio-gate: listener interno %s (/v1/jwks, /v1/device-binding, /v1/ssf/push com receptor SSF em push)", internal.Addr())
	ext := &envoy.ExtAuthz{Adapter: adapter, Callers: callers}
	if tc != nil {
		log.Printf("possessio-gate (Go): ext_authz mTLS %s, decisão HTTPS %s, kid %s, config %s", lis.Addr(), decision.Addr(), key.Kid, cfg.Hash)
		err = envoy.ServeUntil(leave, lis, ext, grpc.Creds(credentials.NewTLS(tc)), grpc.ConnectionTimeout(5*time.Second))
	} else {
		log.Printf("possessio-gate (Go, laboratório): ext_authz %s, decisão HTTP %s, kid %s, config %s", lis.Addr(), decision.Addr(), key.Kid, cfg.Hash)
		err = envoy.ServeUntil(leave, lis, ext)
	}
	if err != nil {
		fatal("ext_authz", err)
	}
}

// deviceCAPolicy abre a CA de aparelhos (BK-EX12). Produção com rota dpop+device+mtls não sobe sem ela; sem
// arquivo, o gate só confere a forma do certificado (BK-EX13). Nunca usa o pool do sistema.
func deviceCAPolicy(cfg *gate.Config, file string, prod bool, clock server.Clock) (*server.ClientCertPolicy, error) {
	if file == "" {
		if prod && cfg.HasMutualTLSRoute() {
			return nil, fmt.Errorf("%w: rota dpop+device+mtls exige POSSESSIO_GATE_DEVICE_CA_FILE (BK-EX12)", errPlan)
		}
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Clean(file)) // caminho do operador (variável de ambiente), não do cliente
	if err != nil {
		return nil, err
	}
	return server.NewClientCertPolicy(raw, server.DefaultCertLimits, clock)
}

// challengeKeys lê a chave HMAC do desafio, a mesma em todas as instâncias (POSSESSIO_CHALLENGE_KEY, base64url, ao
// menos 32 bytes), e as anteriores, separadas por vírgula, aceitas só para verificar durante a rotação
// (POSSESSIO_CHALLENGE_KEY_PREVIOUS, BK-CH16). Sem a chave, o processo sorteia a sua: o desafio continua ligado,
// mas um passe só vale na instância que o emitiu.
// challengeSecret é o segredo do Turnstile ou do reCAPTCHA (BK-CH41): POSSESSIO_CHALLENGE_SECRET ou, em produção,
// POSSESSIO_CHALLENGE_SECRET_FILE (segredo do Compose gravado no servidor por apps.sh challenge-secret, BK-CO32).
// Os dois juntos são erro. Arquivo vazio é "sem segredo": com provedor externo o desafio recusa a partida.
func challengeSecret(lookup func(string) (string, bool)) (string, error) {
	v, _ := lookup("POSSESSIO_CHALLENGE_SECRET")
	f, _ := lookup("POSSESSIO_CHALLENGE_SECRET_FILE")
	if f == "" {
		return v, nil
	}
	if v != "" {
		return "", fmt.Errorf("%w: use POSSESSIO_CHALLENGE_SECRET ou POSSESSIO_CHALLENGE_SECRET_FILE, não os dois", errPlan)
	}
	b, err := os.ReadFile(filepath.Clean(f)) // caminho do operador (segredo do Compose)
	if err != nil {
		return "", fmt.Errorf("%w: POSSESSIO_CHALLENGE_SECRET_FILE: %v", errPlan, err)
	}
	if len(b) > 1024 {
		return "", fmt.Errorf("%w: POSSESSIO_CHALLENGE_SECRET_FILE grande demais", errPlan)
	}
	return strings.TrimSpace(string(b)), nil
}

func challengeKeys(lookup func(string) (string, bool)) ([]byte, [][]byte, error) {
	decode := func(name, v string) ([]byte, error) {
		k, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(k) < 32 {
			return nil, fmt.Errorf("%w: %s precisa ser base64url sem padding com ao menos 32 bytes", errPlan, name)
		}
		return k, nil
	}
	var key []byte
	if v, _ := lookup("POSSESSIO_CHALLENGE_KEY"); v == "" {
		log.Printf("possessio-gate: POSSESSIO_CHALLENGE_KEY ausente; chave do desafio sorteada só para este processo")
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, nil, err
		}
	} else {
		k, err := decode("POSSESSIO_CHALLENGE_KEY", v)
		if err != nil {
			return nil, nil, err
		}
		key = k
	}
	var previous [][]byte
	prev, _ := lookup("POSSESSIO_CHALLENGE_KEY_PREVIOUS")
	for _, v := range strings.Split(prev, ",") {
		if v == "" {
			continue
		}
		k, err := decode("POSSESSIO_CHALLENGE_KEY_PREVIOUS", v)
		if err != nil {
			return nil, nil, err
		}
		previous = append(previous, k)
	}
	return key, previous, nil
}

// healthMux é o listener de saúde, separado dos de decisão: só /healthz, nunca faz proxy nem decide (BK-E46).
func healthMux(d *handover.Drainer) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !d.Ready() { // saindo (BK-OP61): ainda responde a quem está ligado, mas não quer pedido novo
			http.Error(w, "leaving", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

// rotation lê PREFIX_MAX_BYTES (padrão 64 MiB, 0 desliga) e PREFIX_MAX_AGE (padrão 24h, 0 desliga) de um arquivo que
// o gate grava continuamente (S-0055, BK-LG02).
func rotation(lookup func(string) (string, bool), prefix string) (int64, time.Duration, error) {
	maxB, maxAge := int64(64<<20), 24*time.Hour
	if v, ok := lookup(prefix + "_MAX_BYTES"); ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > 1<<40 {
			return 0, 0, fmt.Errorf("%s_MAX_BYTES inválido", prefix)
		}
		maxB = n
	}
	if v, ok := lookup(prefix + "_MAX_AGE"); ok && v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return 0, 0, fmt.Errorf("%s_MAX_AGE inválido", prefix)
		}
		maxAge = d
	}
	return maxB, maxAge, nil
}
