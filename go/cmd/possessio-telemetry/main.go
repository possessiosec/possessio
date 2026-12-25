// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-telemetry é o componente de telemetria e auditoria (S-0019, telemetry.md): ingere o log de
// decisão do gate, o audit log do Coraza, as linhas do coletor e o export do Tetragon, mantém a trilha encadeada com
// checkpoints Ed25519, exporta por syslog aos destinos SIEM e serve a API do painel com mTLS.
//
//	possessio-telemetry run -config telemetry.json
//	possessio-telemetry verify-audit -dir DIR -id ID -key KID=PUB.pem [-key ...]
//	possessio-telemetry gen-audit-key -out KEY.pem        (laboratório: imprime a chave pública)
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/ingest"
	"possessiosec.com/possessio/go/telemetry/panel"
	"possessiosec.com/possessio/go/telemetry/secretref"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

func main() {
	if err := cli(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "possessio-telemetry:", err)
		os.Exit(1)
	}
}

func cli(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: possessio-telemetry run|verify-audit|gen-audit-key")
	}
	switch args[0] {
	case "run":
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		path := fs.String("config", "/etc/possessio/telemetry.json", "local configuration")
		// Vem do compose, que muda com a versão: um telemetry.json com a entrada nova faria a versão anterior recusá-lo.
		egressLog := fs.String("egress-log", "", "egress.jsonl da guarda de saída, se o arquivo não disser inputs.egress")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		c, err := loadConfig(*path)
		if err != nil {
			return err
		}
		if c.Inputs.Egress == "" {
			c.Inputs.Egress = *egressLog
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return run(ctx, c)
	case "verify-audit":
		return verifyAudit(args[1:], out)
	case "gen-audit-key":
		fs := flag.NewFlagSet("gen-audit-key", flag.ContinueOnError)
		p := fs.String("out", "", "private key file (composite ML-DSA-65 + Ed25519 PEM, 0600)")
		if err := fs.Parse(args[1:]); err != nil || *p == "" {
			return errors.New("gen-audit-key -out FILE")
		}
		// S-0057: chave nova é sempre composta (BK-PQ02); Ed25519 só continua aceita para chaves antigas.
		k, err := pqc.GenerateKey()
		if err != nil {
			return err
		}
		if err := os.WriteFile(*p, pqc.MarshalPrivatePEM(k), 0o600); err != nil {
			return err
		}
		_, err = out.Write(pqc.MarshalPublicPEM(k.Public()))
		return err
	}
	return errors.New("unknown command " + strconv.Quote(args[0]))
}

// Config é a configuração local (não vem do painel). Segredos por referência (BK-H41, BK-T62).
type Config struct {
	Tenant          string `json:"tenant"`
	Host            string `json:"host"`
	Lab             bool   `json:"lab"`
	PseudonymKeyRef string `json:"pseudonym_key_ref"`
	Audit           struct {
		Dir           string `json:"dir"`
		ID            string `json:"id"`
		KeyID         string `json:"key_id"`
		SigningKeyRef string `json:"signing_key_ref"`
		RetentionDays int    `json:"retention_days"`
	} `json:"audit"`
	Store    string `json:"store"`
	SpoolDir string `json:"spool_dir"`
	Panel    struct {
		Listen       string   `json:"listen"`
		CertRef      string   `json:"cert_ref"`
		KeyRef       string   `json:"key_ref"`
		ClientCARef  string   `json:"client_ca_ref"`
		AllowedHosts []string `json:"allowed_hosts"`
		// DelegatingClients: CNs of client certificates (the console) that may name the operator they act for.
		DelegatingClients []string `json:"delegating_clients"`
	} `json:"panel"`
	Inputs struct {
		GateLog   string `json:"gate_log"`
		WAF       string `json:"waf"`
		Coraza    string `json:"coraza"`
		Collector string `json:"collector"`
		Tetragon  string `json:"tetragon"`
		History   string `json:"history"` // eventos do possessio-history (S-0043, BK-T80)
		Advisor   string `json:"advisor"` // eventos do possessio-advisor (S-0067, BK-LLM40)
		Egress    string `json:"egress"`  // achados da guarda de saída (S-0038, BK-T88); também -egress-log
	} `json:"inputs"`
	PollMS int `json:"poll_ms"`
}

// foldDuplicate devolve uma chave que, em algum objeto do valor, só difere de outra por caixa ou dobra Unicode
// (ToLower(ToUpper(k)) junta "s", "S" e "ſ", como o casamento de campos do encoding/json); "" se não há.
func foldDuplicate(v any) string {
	switch x := v.(type) {
	case map[string]any:
		seen := make(map[string]bool, len(x))
		for k, sub := range x {
			f := strings.ToLower(strings.ToUpper(k))
			if seen[f] {
				return k
			}
			seen[f] = true
			if d := foldDuplicate(sub); d != "" {
				return d
			}
		}
	case []any:
		for _, sub := range x {
			if d := foldDuplicate(sub); d != "" {
				return d
			}
		}
	}
	return ""
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(filepath.Clean(path)) // configuração nomeada pelo operador (flag)
	if err != nil {
		return nil, err
	}
	obj, err := jsonstrict.ParseObject(string(b)) // duplicados, lixo depois do valor, UTF-8 inválido
	if err != nil {
		return nil, errors.New("config: invalid JSON")
	}
	// encoding/json casa o nome do campo sem caixa: "tenant" e "Tenant" passariam o jsonstrict e o último venceria.
	if k := foldDuplicate(obj); k != "" {
		return nil, errors.New("config: keys differing only by case: " + strconv.Quote(k))
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var c Config
	if err := d.Decode(&c); err != nil {
		return nil, errors.New("config: " + err.Error())
	}
	for name, ref := range map[string]string{"pseudonym_key_ref": c.PseudonymKeyRef, "audit.signing_key_ref": c.Audit.SigningKeyRef,
		"panel.cert_ref": c.Panel.CertRef, "panel.key_ref": c.Panel.KeyRef, "panel.client_ca_ref": c.Panel.ClientCARef} {
		if ref != "" && secretref.Check(ref, c.Lab) != nil {
			return nil, errors.New("config: " + name + " is not a secret reference")
		}
	}
	if c.PollMS <= 0 {
		c.PollMS = 500
	}
	if c.Audit.RetentionDays <= 0 {
		c.Audit.RetentionDays = 400
	}
	if c.Inputs.Tetragon == "" {
		c.Inputs.Tetragon = "/var/run/cilium/tetragon/tetragon.log"
	}
	return &c, nil
}

// secretsDir é o diretório dos segredos do contêiner; variável só para o teste apontar para um temporário.
var secretsDir = secretref.DefaultSecretsDir

func resolver(c *Config) secretref.Resolver {
	// secret: vale sempre (BK-T82): são os segredos do contêiner, montados só para leitura pelo Compose
	m := secretref.Mux{"secret": secretref.Secrets{Dir: secretsDir}}
	if c.Lab {
		m["file"] = secretref.Files{}
	}
	// vault: e kms: entram aqui pelo deploy (telemetry-questions.md Q13)
	return m
}

func signer(c *Config, sec secretref.Resolver) (audit.Signer, error) {
	b, err := sec.Resolve(c.Audit.SigningKeyRef)
	if err != nil {
		return nil, err
	}
	if ck, err := pqc.ParsePrivatePEM(b); err == nil {
		return audit.NewCompositeSigner(c.Audit.KeyID, ck), nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("audit signing key: no PEM block")
	}
	// chave Ed25519 legada (antes da S-0057): aceita até o operador gerar a composta com gen-audit-key.
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	ek, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("audit signing key: not Ed25519 PKCS#8")
	}
	return audit.NewEd25519Signer(c.Audit.KeyID, ek), nil
}

// followed é chamado quando cada log já tem a posição de partida (fim, cursor ou começo); variável só para o teste
// saber que a linha que escrever dali em diante é nova.
var followed = func() {}

// De quanto em quanto tempo a posição dos logs é gravada, e a partir de quando a leitura espera a fila esvaziar.
const (
	cursorEvery = 5 * time.Second
	cursorMax   = 30 * time.Second
)

func run(ctx context.Context, c *Config) error {
	sec := resolver(c)
	pseudo, err := sec.Resolve(c.PseudonymKeyRef)
	if err != nil {
		return errors.New("pseudonym key: " + err.Error())
	}
	drops := &telemetry.Drops{}
	san, err := telemetry.NewSanitizer(c.Tenant, bytes.TrimSpace(pseudo), c.Host, drops)
	if err != nil {
		return err
	}
	sg, err := signer(c, sec)
	if err != nil {
		return err
	}
	var bus *telemetry.Bus
	trail, err := audit.Open(c.Audit.Dir, audit.Options{ID: c.Audit.ID, Signer: sg, OnCheckpoint: func(cp audit.Checkpoint) {
		bus.Emit(telemetry.Raw{Source: "audit", Type: "audit.checkpoint", Outcome: "info", Reason: "audit.CHECKPOINT",
			Attrs: map[string]any{"trail": cp.Trail, "at_seq": cp.AtSeq, "at_hash": cp.AtHash, "key": cp.Key,
				"sig": b64url(cp.Sig)}})
	}})
	if err != nil {
		return err
	}
	bus = telemetry.NewBus(telemetry.BusOptions{Sanitizer: san, Drops: drops, Trail: trail})
	bus.Start()
	mgr := syslog.NewManager(bus, syslog.SenderOptions{Secrets: sec, Lab: c.Lab, Drops: drops, SpoolDir: c.SpoolDir,
		ProcID: strconv.Itoa(os.Getpid())}, nil)
	store, err := panel.OpenStore(c.Store)
	if err != nil {
		return err
	}
	apply := func(ds []syslog.Destination) {
		for _, e := range mgr.Apply(ds) {
			log.Printf("destination: %s", logSafe(e.Error()))
		}
	}
	var current []syslog.Destination
	for _, e := range store.List() {
		current = append(current, e.Destination)
	}
	apply(current)

	srv, reloadTLS, err := panelServer(c, sec, store, bus, mgr, apply, drops)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", c.Panel.Listen)
	if err != nil {
		return err
	}
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("panel: %v", err)
		}
	}()

	inputs := []struct {
		name, path string
		fromEnd    bool
		p          ingest.Parser
	}{{"gate_log", c.Inputs.GateLog, false, &ingest.GateLog{}}, {"waf", c.Inputs.WAF, false, &ingest.WAF{}}, {"coraza", c.Inputs.Coraza, false, ingest.Coraza{}},
		{"collector", c.Inputs.Collector, false, &ingest.Collector{}}, {"tetragon", c.Inputs.Tetragon, true, &ingest.Tetragon{}},
		{"history", c.Inputs.History, false, &ingest.History{}}, {"advisor", c.Inputs.Advisor, false, &ingest.Advisor{}},
		{"egress", c.Inputs.Egress, false, &ingest.Egress{}}}
	type follower struct {
		name string
		t    *ingest.Tail
		p    ingest.Parser
	}
	// Posição de cada log entre reinícios (BK-T85), ao lado da configuração dos destinos. Arquivo ilegível segue cada
	// log do fim: reler do começo mandaria de novo até 14 dias de eventos ao SIEM.
	cursorFile := filepath.Join(filepath.Dir(c.Store), "cursors.json")
	cursors, cerr := ingest.LoadCursors(cursorFile)
	if cerr != nil {
		log.Printf("cursors: %v; following each log from its end", cerr)
	}
	var fs []follower
	for _, in := range inputs {
		if in.path != "" {
			fs = append(fs, follower{in.name, ingest.NewTail(in.path, in.fromEnd || cerr != nil), in.p})
		}
	}
	for _, f := range fs {
		cur, ok := cursors[f.name]
		if !ok {
			continue
		}
		f.t.Resume(cur)
		if s, ok := f.p.(ingest.Stateful); ok {
			s.Restore(cur.State)
		}
	}
	followed()
	positions := func() {
		for _, f := range fs {
			if cur, ok := f.t.Cursor(); ok {
				if s, ok := f.p.(ingest.Stateful); ok {
					cur.State = s.State()
				}
				cursors[f.name] = cur
			}
		}
	}
	saveFailed := false
	save := func() {
		err := ingest.SaveCursors(cursorFile, cursors)
		if err != nil && !saveFailed {
			log.Printf("cursors: %v", err)
		}
		saveFailed = err != nil
	}
	saved := time.Now()
	poll := time.NewTicker(time.Duration(c.PollMS) * time.Millisecond)
	minute := time.NewTicker(time.Minute)
	day := time.NewTicker(24 * time.Hour)
	defer poll.Stop()
	defer minute.Stop()
	defer day.Stop()
	for {
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = srv.Shutdown(sctx)
			cancel()
			positions()
			for _, f := range fs {
				f.t.Close()
			}
			err := trail.Close() // checkpoint final, anunciado ao SIEM
			bus.Close()
			mgr.Close() // o que estava na fila foi enviado ou está no spool
			save()
			return err
		case <-poll.C:
			// Só grava a posição quando tudo o que foi lido já saiu da memória: morto no meio, repete em vez de perder. Se
			// isso demora, para de ler um pouco; o log espera no disco.
			if since := time.Since(saved); since >= cursorEvery {
				if bus.Pending() == 0 && mgr.Pending() == 0 {
					positions()
					save()
					saved = time.Now()
				} else if since >= cursorMax {
					continue
				}
			}
			for _, f := range fs {
				bad := 0
				for _, ln := range f.t.Poll() {
					rs, err := f.p.Parse(ln)
					if err != nil {
						bad++
						continue
					}
					for _, r := range rs {
						bus.Emit(r)
					}
				}
				if bad > 0 {
					bus.Emit(telemetry.Raw{Source: "telemetry", Type: "telemetry.ingest_error", Outcome: "alert", Reason: "telemetry.INGEST_ERROR",
						Attrs: map[string]any{"input": f.name, "count": bad}})
				}
			}
		case <-minute.C:
			bus.Tick()
			mgr.Tick()
			reloadTLS()
		case <-day.C:
			if _, err := trail.Retain(time.Duration(c.Audit.RetentionDays) * 24 * time.Hour); err != nil {
				log.Printf("retention: %v", err)
			}
		}
	}
}

func panelServer(c *Config, sec secretref.Resolver, store *panel.Store, bus *telemetry.Bus, mgr *syslog.Manager,
	apply func([]syslog.Destination), drops *telemetry.Drops) (*http.Server, func(), error) {
	tc := &panelTLS{load: func() (cert, key, ca []byte, err error) {
		cert, err1 := sec.Resolve(c.Panel.CertRef)
		key, err2 := sec.Resolve(c.Panel.KeyRef)
		ca, err3 := sec.Resolve(c.Panel.ClientCARef)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, nil, nil, errors.New("panel: certificate, key and client CA are required (mTLS, BK-T64)")
		}
		return cert, key, ca, nil
	}}
	if _, err := tc.reload(); err != nil {
		return nil, nil, err
	}
	h := panel.Handler(panel.Options{Store: store, Emit: bus.Emit, Lab: c.Lab, AllowedHosts: c.Panel.AllowedHosts,
		Actor:    panel.ActorDelegatedBy(c.Panel.DelegatingClients),
		Announce: func(r telemetry.Raw) bool { return bus.EmitWait(r, 2*time.Second) },
		Apply:    apply,
		Probe:    func(d syslog.Destination) error { return syslog.Probe(d, sec, c.Lab, 5*time.Second) },
		Test:     mgr.Test})
	mux := http.NewServeMux()
	mux.Handle("/v1/siem/", h)
	mux.HandleFunc("/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if _, err := panel.ActorFromClientCert(r); err != nil {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"drops": drops.Snapshot(), "destinations": mgr.Stats()})
	})
	reload := func() {
		switch changed, err := tc.reload(); {
		case err != nil:
			log.Printf("%s; keeping the certificate in use", logSafe(err.Error()))
		case changed:
			log.Printf("panel: certificate reloaded")
		}
	}
	return &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
		TLSConfig: pqc.Strict(&tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return tc.cur.Load(), nil
		}})}, reload, nil
}

// panelTLS troca o certificado e a CA do painel sem reiniciar (BK-T87). Material ilegível ou par que não casa, como no
// meio da troca dos arquivos, mantém o que está em uso.
type panelTLS struct {
	load func() (cert, key, ca []byte, err error)
	sum  [sha256.Size]byte
	cur  atomic.Pointer[tls.Config]
}

func (p *panelTLS) reload() (bool, error) {
	cert, key, ca, err := p.load()
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(bytes.Join([][]byte{cert, key, ca}, []byte{0}))
	if p.cur.Load() != nil && sum == p.sum {
		return false, nil
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return false, errors.New("panel: certificate and key do not match")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return false, errors.New("panel: client CA holds no certificate")
	}
	p.sum = sum
	p.cur.Store(pqc.Strict(&tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
		NextProtos: []string{"h2", "http/1.1"}}))
	return true, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type keyFlags audit.Keys

func (k keyFlags) String() string { return "" }
func (k keyFlags) Set(v string) error {
	id, path, ok := strings.Cut(v, "=")
	if !ok {
		return errors.New("-key KID=PUBLIC.pem")
	}
	b, err := os.ReadFile(filepath.Clean(path)) // chave pública nomeada pelo operador (flag -key)
	if err != nil {
		return err
	}
	pk, err := pqc.ParsePublicPEM(b)
	if err != nil {
		return errors.New("not a composite or Ed25519 public key: " + filepath.Base(path))
	}
	k[id] = pk
	return nil
}

func verifyAudit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	dir := fs.String("dir", "", "trail directory")
	id := fs.String("id", "", "trail id")
	keys := keyFlags{}
	fs.Var(keys, "key", "KID=PUBLIC.pem (repeatable)")
	requireHybrid := fs.Bool("require-hybrid", false, "refuse checkpoints signed only with Ed25519 (BK-PQ04)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(*dir, *id+"-*.log"))
	if len(files) == 0 {
		return errors.New("no segments")
	}
	r := audit.VerifyFilesPQ(audit.Genesis(*id), files, audit.Keys(keys), *requireHybrid)
	if _, err := fmt.Fprintf(out, "lines %d, checkpoints %d, last checkpoint at seq %d, last hash %s, after retention %v\n",
		r.Lines, r.Checkpoints, r.LastCheckpointSeq, r.LastHash, r.StartsAfterRetention); err != nil {
		return err
	}
	if r.BrokenAt != 0 {
		if _, err := fmt.Fprintf(out, "BROKEN at line %d: %s\n", r.BrokenAt, r.Err); err != nil {
			return fmt.Errorf("trail broken at line %d (e a saída falhou: %w)", r.BrokenAt, err)
		}
		return errors.New("trail broken")
	}
	_, err := fmt.Fprintln(out, "ok")
	return err
}

// logSafe deixa o texto numa linha só: o erro de um destino cita valores que vieram do painel, e quebra de
// linha ou caractere de controle neles não pode forjar linhas no log.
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
