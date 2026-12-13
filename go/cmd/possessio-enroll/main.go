// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-enroll é o serviço de matrícula de aparelhos (spec/suite/enroll.md): o único que escreve no
// cadastro. Liga a biblioteca go/enroll ao HTTP (go/enroll/httpapi), ao cadastro em PostgreSQL, à CA de aparelhos
// e aos verificadores de atestação de go/attest. Variáveis de ambiente em go/enroll/README.md.
//
// O listener do operador só escuta em loopback e não tem autenticação própria: chega-se a ele por um túnel ou
// sidecar autenticado (deploy/lab/legacy mostra um sidecar no mesmo namespace de rede).
//
// Limite conhecido: os desafios e o cache de repetição das provas DPoP ficam na memória do processo, então o
// serviço roda como uma instância só. O cadastro e a auditoria ficam no PostgreSQL.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/attest"
	"possessiosec.com/possessio/go/enroll"
	"possessiosec.com/possessio/go/enroll/httpapi"
	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/labca"
	"possessiosec.com/possessio/go/server"
)

func env(k, d string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return d
}

func fatal(msg string, err error) {
	detail := ""
	if err != nil {
		detail = ": " + strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, err.Error())
	}
	log.Printf("possessio-enroll: não subo: %s%s", msg, detail)
	os.Exit(2)
}

// readFile lê um arquivo da configuração do operador pela raiz do diretório dele: o nome lido é só o último
// elemento, e um link simbólico que saia do diretório é recusado.
func readFile(path string) ([]byte, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // raiz só de leitura: nada a perder no fechamento
	return r.ReadFile(filepath.Base(p))
}

// writeFile grava pela raiz do diretório, como readFile lê.
func writeFile(path string, data []byte) error {
	p, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return err
	}
	if err := r.WriteFile(filepath.Base(p), data, 0o644); err != nil {
		_ = r.Close() // o erro que importa é o da escrita
		return err
	}
	return r.Close()
}

func pemCerts(path string) ([]*x509.Certificate, error) {
	raw, err := readFile(path)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("nenhum certificado em " + path)
	}
	return out, nil
}

func ecKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := readFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, errors.New("PEM ilegível em " + path)
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	k8, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	k, ok := k8.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("a chave precisa ser EC")
	}
	return k, nil
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func jwksFetch(lab bool) func() (string, error) {
	if f := env("POSSESSIO_ENROLL_JWKS_FILE", ""); f != "" {
		return func() (string, error) { b, err := readFile(f); return string(b), err }
	}
	uri := env("POSSESSIO_ENROLL_JWKS_URI", "")
	if !strings.HasPrefix(uri, "https://") && !(lab && strings.HasPrefix(uri, "http://")) {
		fatal("POSSESSIO_ENROLL_JWKS_URI precisa ser https (http só no laboratório), ou use POSSESSIO_ENROLL_JWKS_FILE", nil)
	}
	c := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func() (string, error) {
		resp, err := c.Get(uri)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
		if resp.StatusCode != 200 {
			return "", io.ErrUnexpectedEOF
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return string(b), err
	}
}

// issuer monta a CA de aparelhos: step-ca em produção, CA local só no laboratório. Devolve também o conjunto de
// certificados em que o mTLS do listener confia.
func issuer(lab bool, profile pki.DeviceProfile, clock func() time.Time) (pki.DeviceCertificateIssuer, func() *x509.Certificate, *x509.CertPool) {
	pool := x509.NewCertPool()
	switch env("POSSESSIO_ENROLL_CA", "stepca") {
	case "lab":
		if !lab {
			fatal("POSSESSIO_ENROLL_CA=lab só com POSSESSIO_ENROLL_LAB=true", nil)
		}
		var ca *labca.Issuer
		var err error
		if c, k := env("POSSESSIO_ENROLL_LAB_CA_CERT_FILE", ""), env("POSSESSIO_ENROLL_LAB_CA_KEY_FILE", ""); c != "" && k != "" {
			ca, err = labca.Load(c, k, profile)
		} else {
			ca, err = labca.Generate(clock(), 365*24*time.Hour, profile)
		}
		if err != nil {
			fatal("CA de laboratório", err)
		}
		if out := env("POSSESSIO_ENROLL_LAB_CA_OUT", ""); out != "" {
			if err := writeFile(out, ca.CAPEM()); err != nil { // certificado público da CA de laboratório
				fatal("gravar o certificado da CA de laboratório", err)
			}
		}
		log.Print("possessio-enroll: AVISO: CA de aparelhos LOCAL, só para laboratório")
		pool.AddCert(ca.CA())
		return ca, ca.CA, pool
	case "stepca":
		chain, err := pemCerts(env("POSSESSIO_ENROLL_DEVICE_CA_FILE", ""))
		if err != nil {
			fatal("POSSESSIO_ENROLL_DEVICE_CA_FILE (intermediária emissora, depois a raiz)", err)
		}
		for _, c := range chain {
			pool.AddCert(c)
		}
		key, err := ecKey(env("POSSESSIO_ENROLL_STEPCA_PROVISIONER_KEY_FILE", ""))
		if err != nil {
			fatal("POSSESSIO_ENROLL_STEPCA_PROVISIONER_KEY_FILE", err)
		}
		roots, err := pemCerts(env("POSSESSIO_ENROLL_STEPCA_ROOT_FILE", ""))
		if err != nil {
			fatal("POSSESSIO_ENROLL_STEPCA_ROOT_FILE", err)
		}
		caRoots := x509.NewCertPool()
		for _, c := range roots {
			caRoots.AddCert(c)
		}
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caRoots, MinVersion: tls.VersionTLS12}}}
		var signer crypto.Signer = key
		s, err := pki.NewStepCaIssuer(env("POSSESSIO_ENROLL_STEPCA_URL", ""), env("POSSESSIO_ENROLL_STEPCA_PROVISIONER", "possessio-enroll"),
			&key.PublicKey, signer, profile, client, clock)
		if err != nil {
			fatal("step-ca", err)
		}
		return s, func() *x509.Certificate { return chain[0] }, pool
	}
	fatal("POSSESSIO_ENROLL_CA precisa ser stepca ou lab", nil)
	return nil, nil, nil
}

// attestation monta os verificadores de plataforma com as raízes embutidas da Apple e do Google.
func attestation(lab bool) enroll.PlatformAttestation {
	var p enroll.PlatformAttestation
	if team, bundle := env("POSSESSIO_ENROLL_APPATTEST_TEAM_ID", ""), env("POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID", ""); team != "" || bundle != "" {
		root, err := attest.AppleAppAttestationRoot()
		if err != nil {
			fatal("raiz do App Attest", err)
		}
		dev := env("POSSESSIO_ENROLL_APPATTEST_ALLOW_DEVELOPMENT", "false") == "true"
		if dev && !lab {
			fatal("POSSESSIO_ENROLL_APPATTEST_ALLOW_DEVELOPMENT só com POSSESSIO_ENROLL_LAB=true", nil)
		}
		v, err := attest.NewAppAttestVerifier(attest.AppAttestConfig{TeamID: team, BundleID: bundle, Roots: []*x509.Certificate{root}, AllowDevelopment: dev})
		if err != nil {
			fatal("App Attest", err)
		}
		p.AppAttest = v
	}
	if env("POSSESSIO_ENROLL_ANDROID_KEY", "false") == "true" {
		roots, err := attest.GoogleKeyAttestationRoots()
		if err != nil {
			fatal("raízes da Key Attestation", err)
		}
		v, err := attest.NewAndroidKeyVerifier(attest.AndroidKeyConfig{Roots: roots})
		if err != nil {
			fatal("Key Attestation", err)
		}
		p.AndroidKey = v
	}
	return p
}

func main() {
	log.SetFlags(log.LUTC | log.Ldate | log.Ltime)
	lab := env("POSSESSIO_ENROLL_LAB", "false") == "true"
	clock := time.Now

	origin := env("POSSESSIO_ENROLL_PUBLIC_ORIGIN", "")
	if !strings.HasPrefix(origin, "https://") || strings.HasSuffix(origin, "/") {
		fatal("POSSESSIO_ENROLL_PUBLIC_ORIGIN precisa ser a origem https pública, sem barra final", nil)
	}
	listen, opListen := env("POSSESSIO_ENROLL_LISTEN", "127.0.0.1:9443"), env("POSSESSIO_ENROLL_OPERATOR_LISTEN", "127.0.0.1:9444")
	if !loopback(opListen) {
		fatal("POSSESSIO_ENROLL_OPERATOR_LISTEN precisa ser loopback: as operações do operador não têm autenticação própria", nil)
	}

	cfg := enroll.DefaultEnrollmentConfig().WithFirstDeviceStepUp(env("POSSESSIO_ENROLL_FIRST_DEVICE_STEP_UP", "true") != "false")
	// Só aceita adiar a atestação num formato que este serviço consegue conferir depois: sem o verificador, a
	// matrícula ficaria pendente até a varredura revogar, e o usuário passaria a contar como quem já teve aparelho
	//. Pedir explicitamente um formato sem verificador é erro de configuração.
	att := attestation(lab)
	has := map[string]bool{"apple-appattest": att.AppAttest != nil, "android-key": att.AndroidKey != nil}
	var deferred []string
	if asked, set := os.LookupEnv("POSSESSIO_ENROLL_DEFERRED_FORMATS"); set {
		for _, f := range strings.Fields(strings.ReplaceAll(asked, ",", " ")) {
			if !has[f] {
				fatal("POSSESSIO_ENROLL_DEFERRED_FORMATS", errors.New("formato sem verificador configurado: "+f))
			}
			deferred = append(deferred, f)
		}
	} else {
		for _, f := range []string{"apple-appattest", "android-key"} {
			if has[f] {
				deferred = append(deferred, f)
			}
		}
	}
	cfg = cfg.WithDeferredFormats(deferred...)
	if env("POSSESSIO_ENROLL_ALLOW_UNATTESTED", "false") == "true" {
		if !lab {
			fatal("POSSESSIO_ENROLL_ALLOW_UNATTESTED só com POSSESSIO_ENROLL_LAB=true", nil)
		}
		log.Print("possessio-enroll: AVISO: matrícula sem atestação permitida, só para laboratório")
		cfg = cfg.WithAllowUnattested(true)
	}
	stepClaim := env("POSSESSIO_ENROLL_STEP_UP_CLAIM", "acr")
	stepValues := strings.Fields(strings.ReplaceAll(env("POSSESSIO_ENROLL_STEP_UP_VALUES", ""), ",", " "))
	if len(stepValues) == 0 {
		log.Print("possessio-enroll: AVISO: POSSESSIO_ENROLL_STEP_UP_VALUES vazio; nenhuma chamada conta como passo a mais")
	}
	stepMaxAge, err := time.ParseDuration(env("POSSESSIO_ENROLL_STEP_UP_MAX_AGE", "5m"))
	if err != nil || stepMaxAge < 0 {
		fatal("POSSESSIO_ENROLL_STEP_UP_MAX_AGE", errors.New("duração inválida"))
	}
	issuerName, audience := env("POSSESSIO_ENROLL_TOKEN_ISSUER", ""), env("POSSESSIO_ENROLL_TOKEN_AUDIENCE", "")
	if issuerName == "" || audience == "" {
		fatal("POSSESSIO_ENROLL_TOKEN_ISSUER e POSSESSIO_ENROLL_TOKEN_AUDIENCE são obrigatórios", nil)
	}

	profile := pki.DefaultDeviceProfile()
	ca, issuing, clientCAs := issuer(lab, profile, clock)

	challenges := enroll.NewInMemoryChallengeStore()
	deps := enroll.Deps{Config: cfg, Clock: clock, Challenges: challenges, Attestation: enroll.NoEnrollmentTimeAttestation{},
		InstalledKey: att, Issuer: enroll.NewPkiCertificateIssuer(pki.NewCheckedIssuer(ca, profile, clock), issuing)}
	var registry enroll.DeviceRegistry
	switch env("POSSESSIO_REGISTRY", "postgres") {
	case "memory":
		if !lab {
			fatal("POSSESSIO_REGISTRY=memory só com POSSESSIO_ENROLL_LAB=true", nil)
		}
		mem := enroll.NewInMemoryDeviceRegistry()
		registry, deps.Registry, deps.Audit = mem, mem, &enroll.InMemoryAuditLog{}
	case "postgres":
		url := env("POSSESSIO_REGISTRY_URL", "")
		if f := env("POSSESSIO_REGISTRY_URL_FILE", ""); f != "" {
			b, err := readFile(f)
			if err != nil {
				fatal("POSSESSIO_REGISTRY_URL_FILE", err)
			}
			url = strings.TrimSpace(string(b))
		}
		store, err := enroll.NewPostgresEnrollmentStore(url)
		if err != nil {
			fatal("cadastro no PostgreSQL", errors.New("URL inválida ou banco fora do ar"))
		}
		defer store.Close()
		registry, deps.Registry, deps.Audit, deps.Tx = store, store, store, store
	default:
		fatal("POSSESSIO_REGISTRY precisa ser postgres ou memory", nil)
	}
	// aviso ao IdP do cliente pelo Shared Signals (S-0059): só com POSSESSIO_SSF_CONFIG; falha de entrega nunca
	// desfaz a escrita no cadastro
	signals, err := sharedSignals(os.LookupEnv, lab, clock)
	if err != nil {
		fatal("aviso ao IdP (Shared Signals)", err)
	}
	if signals != nil {
		deps.Notifier = signals
		go signals.Run(context.Background())
		log.Print("possessio-enroll: avisos CAEP ao IdP ligados (S-0059)")
	}
	svc, err := enroll.NewEnrollmentService(deps)
	if err != nil {
		fatal("serviço de matrícula", err)
	}

	api := &httpapi.Server{Service: svc, Registry: registry, Clock: clock,
		Tokens: &server.TokenVerifier{Keys: server.NewJwksResolver(jwksFetch(lab), 30*time.Second, clock), Issuer: issuerName, Audience: audience, Clock: clock,
			Skew: 60 * time.Second},
		Proofs: server.NewValidator(server.ValidatorConfig{Clock: clock, Replay: server.NewMemoryReplayCache(clock)}),
		Config: httpapi.Config{PublicOrigin: origin, Scopes: strings.Fields(strings.ReplaceAll(env("POSSESSIO_ENROLL_SCOPES", "possessio:enroll"), ",", " ")),
			StepUpClaim: stepClaim, StepUpValues: stepValues, StepUpMaxAge: stepMaxAge}}

	go func() {
		for range time.Tick(time.Minute) {
			challenges.Purge(clock()) // desafios vencidos e nunca usados não se acumulam
			if n := svc.Sweep(); n > 0 {
				log.Printf("possessio-enroll: varredura revogou %d certificado(s)", n)
			}
		}
	}()

	server5 := func(addr string, h http.Handler) *http.Server {
		return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
			IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	}
	go func() {
		log.Printf("possessio-enroll: listener do operador em %s", opListen)
		fatal("listener do operador", server5(opListen, api.Operator()).ListenAndServe())
	}()
	public := server5(listen, withSSF(signals, api.Public()))
	// o certificado do aparelho é opcional no handshake: a matrícula nasce sem ele; renovação, rebind e atestação
	// exigem, e a camada HTTP só enxerga o que o TLS verificou contra a CA de aparelhos
	public.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientCAs}
	cert, key := env("POSSESSIO_ENROLL_TLS_CERT_FILE", ""), env("POSSESSIO_ENROLL_TLS_KEY_FILE", "")
	if cert == "" || key == "" {
		fatal("POSSESSIO_ENROLL_TLS_CERT_FILE e POSSESSIO_ENROLL_TLS_KEY_FILE são obrigatórios: o listener público só fala TLS", nil)
	}
	log.Printf("possessio-enroll: listener público em %s (origem %s)", listen, origin)
	fatal("listener público", public.ListenAndServeTLS(cert, key))
}
