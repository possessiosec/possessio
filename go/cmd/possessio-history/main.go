// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-history é a história do aparelho (spec/suite/device-history.md, S-0043).
//
//	possessio-history run       -config history.json
//	possessio-history query     -config history.json (-subject P | -session P | -kind K -value V -reason R -by NOME) [-since T]
//	possessio-history freeze    -config history.json -subject P -reason R -by NOME
//	possessio-history verify    -config history.json | -package F -pub F [-trail DIR]
//	possessio-history export    -package F [-pub F]
//	possessio-history pseudonym -config history.json -kind K -value V -reason R -by NOME
//	possessio-history keygen    -keyring F -id ID
//	possessio-history signkey   -out F
//	possessio-history vault     grant|read|export|verify|purge …
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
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
	"strings"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/telemetry/ingest"
)

func main() { os.Exit(mainCode()) }

// mainCode roda a CLI e devolve o código de saída; os defers rodam antes do os.Exit.
func mainCode() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := cli(ctx, os.Args[1:], os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, "possessio-history:", err)
		return 1
	}
	return 0
}

const usage = "usage: possessio-history run|query|freeze|verify|export|pseudonym|keygen|signkey|vault"

func cli(ctx context.Context, args []string, out io.Writer, tick func()) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "", "configuration file")
	subject := fs.String("subject", "", "subject pseudonym")
	session := fs.String("session", "", "session pseudonym")
	kind := fs.String("kind", "", "device, cert, key, account or ip")
	value := fs.String("value", "", "raw value (re-identification by candidate, audited)")
	reason := fs.String("reason", "", "reason, recorded")
	by := fs.String("by", "", "operator, recorded")
	since := fs.String("since", "", "RFC 3339")
	pkg := fs.String("package", "", "evidence package")
	pub := fs.String("pub", "", "Ed25519 public key (PEM)")
	trail := fs.String("trail", "", "trail directory")
	keyring := fs.String("keyring", "", "keyring file")
	id := fs.String("id", "", "key id")
	outFile := fs.String("out", "", "output file")
	switch args[0] {
	case "vault":
		return vaultCLI(args[1:], out)
	case "run", "query", "freeze", "verify", "export", "pseudonym", "keygen", "signkey":
	default:
		return errors.New(usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "run":
		c, err := loadConfig(*config)
		if err != nil {
			return err
		}
		return run(ctx, c, tick)
	case "keygen":
		if *keyring == "" || *id == "" {
			return errors.New("keygen needs -keyring and -id")
		}
		return history.AddKey(*keyring, *id)
	case "signkey":
		return signKey(*outFile)
	case "freeze":
		c, err := loadConfig(*config)
		if err != nil {
			return err
		}
		if err := history.WriteRequest(filepath.Join(c.Dir, "requests"), *subject, *reason, *by); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, "freeze requested; the running possessio-history writes the package")
		return err
	case "export":
		return export(*pkg, *pub, out)
	case "verify":
		return verify(*config, *pkg, *pub, *trail, out)
	case "pseudonym":
		c, err := loadConfig(*config)
		if err != nil {
			return err
		}
		ps, err := reidentify(c, *kind, *value, *reason, *by)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, strings.Join(ps, "\n"))
		return err
	}
	// query
	c, err := loadConfig(*config)
	if err != nil {
		return err
	}
	var want []string
	switch {
	case *subject != "":
		want = []string{*subject}
	case *session != "":
		want = []string{*session}
	case *value != "":
		if want, err = reidentify(c, *kind, *value, *reason, *by); err != nil {
			return err
		}
	default:
		return errors.New("query needs -subject, -session or -kind/-value")
	}
	for _, w := range want {
		if !history.IsPseudonym(w) {
			return errors.New("not a pseudonym: " + w)
		}
	}
	var from time.Time
	if *since != "" {
		if from, err = time.Parse(time.RFC3339, *since); err != nil {
			return err
		}
	}
	return query(c, want, from, out)
}

// Config é o arquivo de configuração (device-history.md §6).
type Config struct {
	Dir          string `json:"dir"`
	Keyring      string `json:"keyring"`
	SigningKey   string `json:"signing_key"`
	SigningKeyID string `json:"signing_key_id"`
	Events       string `json:"events"`
	Inputs       struct {
		DecisionLog string `json:"decision_log"`
		GateFeed    string `json:"gate_feed"`
		WAF         string `json:"waf"`
		Access      string `json:"access"`
		Deceive     string `json:"deceive"`
		Collector   string `json:"collector"` // possessio-collector -out: egress_blocked do sensor (gatilho egress_block)
	} `json:"inputs"`
	RetentionHours    int   `json:"retention_hours"`
	IdleMinutes       int   `json:"idle_minutes"`
	JoinSeconds       int   `json:"join_seconds"`
	HoldDays          int   `json:"hold_days"`
	MaxMemoryEntries  int   `json:"max_memory_entries"`
	MaxPending        int   `json:"max_pending"`
	MaxDiskBytes      int64 `json:"max_disk_bytes"`
	MaxHoldBytes      int64 `json:"max_hold_bytes"`
	DedupMinutes      int   `json:"dedup_minutes"`
	MaxFreezesPerHour int   `json:"max_freezes_per_hour"`
	EgressWindowMin   int   `json:"egress_window_minutes"`
	PollMS            int   `json:"poll_ms"`
	Vault             struct {
		Dir           string `json:"dir"`
		Keyring       string `json:"keyring"`
		RetentionDays int    `json:"retention_days"`
	} `json:"vault"`
	Admin struct {
		Listen         string   `json:"listen"`
		Cert           string   `json:"cert"`
		Key            string   `json:"key"`
		ClientCA       string   `json:"client_ca"`
		AllowedClients []string `json:"allowed_clients"`
	} `json:"admin"`
}

func loadConfig(path string) (*Config, error) {
	if path == "" {
		return nil, errors.New("-config is required")
	}
	b, err := history.ReadFileAt(path) // -config, do operador
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	var c Config
	if err := d.Decode(&c); err != nil {
		return nil, errors.New("config: " + err.Error())
	}
	if !filepath.IsAbs(c.Dir) || c.Keyring == "" || c.SigningKey == "" || c.SigningKeyID == "" {
		return nil, errors.New("config: dir (absolute), keyring, signing_key and signing_key_id are required")
	}
	if c.PollMS <= 0 {
		c.PollMS = 500
	}
	if c.Admin.Listen != "" && (c.Admin.Cert == "" || c.Admin.Key == "" || c.Admin.ClientCA == "" || len(c.Admin.AllowedClients) == 0) {
		return nil, errors.New("config: admin needs cert, key, client_ca and allowed_clients")
	}
	return &c, nil
}

// loadSigningKey lê a chave composta (S-0057) ou, até a rotação, a Ed25519 PKCS#8 antiga.
func loadSigningKey(path string) (pqc.Signer, error) {
	if err := history.CheckPrivate(path); err != nil {
		return nil, err
	}
	b, err := history.ReadFileAt(path) // chave de assinatura do operador, conferida acima
	if err != nil {
		return nil, err
	}
	if ck, err := pqc.ParsePrivatePEM(b); err == nil {
		return ck, nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("signing key: no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	ek, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("signing key: not composite nor Ed25519 PKCS#8")
	}
	return pqc.ClassicSigner(ek), nil
}

// loadPub lê a chave pública composta ou, para pacotes antigos, a Ed25519; o tipo dela decide o algoritmo.
func loadPub(path string) (pqc.Key, error) {
	b, err := history.ReadFileAt(path) // -pub, do operador
	if err != nil {
		return nil, err
	}
	k, err := pqc.ParsePublicPEM(b)
	if err != nil {
		return nil, errors.New("public key: not composite nor Ed25519")
	}
	return k, nil
}

func signKey(out string) error {
	if out == "" {
		return errors.New("signkey needs -out")
	}
	// S-0057: chave nova é sempre composta ML-DSA-65 + Ed25519 (BK-PQ02).
	k, err := pqc.GenerateKey()
	if err != nil {
		return err
	}
	f, err := history.CreateExclusive(out, 0o600) // -out, do operador; nunca sobrescreve
	if err != nil {
		return err
	}
	if _, err := f.Write(pqc.MarshalPrivatePEM(k)); err != nil {
		_ = f.Close() // o erro que importa é o da escrita
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return history.WriteFileAt(out+".pub", pqc.MarshalPublicPEM(k.Public()), 0o600) // ao lado da chave
}

// lockedTrail abre uma trilha que só a CLI escreve, com trava contra duas CLIs juntas.
func lockedTrail(dir, id, kid string, key pqc.Signer) (*audit.Trail, func(), error) {
	if err := history.MkdirAllAt(dir, 0o700); err != nil {
		return nil, nil, err
	}
	lock := filepath.Join(dir, ".lock")
	if st, err := history.StatAt(lock); err == nil && time.Since(st.ModTime()) > 10*time.Minute {
		_ = history.RemoveAt(lock) // trava de uma CLI que morreu há mais de 10 minutos
	}
	lf, err := history.CreateExclusive(lock, 0o600)
	if err != nil {
		return nil, nil, errors.New("another possessio-history command is writing " + id)
	}
	_ = lf.Close() // a trava é a existência do arquivo
	t, err := audit.Open(dir, audit.Options{ID: id, Signer: audit.NewKeySigner(kid, key), CheckpointEvery: 1})
	if err != nil {
		_ = history.RemoveAt(lock)
		return nil, nil, err
	}
	return t, func() { _ = t.Close(); _ = history.RemoveAt(lock) }, nil
}

var kinds = map[string]bool{"device": true, "cert": true, "key": true, "account": true, "ip": true}

// reidentify calcula os pseudônimos de um valor cru com todas as chaves; a linha history.reidentify vai para a
// trilha da CLI antes de qualquer saída (BK-DH04).
func reidentify(c *Config, kind, value, reason, by string) ([]string, error) {
	if !kinds[kind] || value == "" || history.CleanReason(reason) == "" || by == "" || len(by) > 64 {
		return nil, errors.New("re-identification needs -kind, -value, -reason and -by")
	}
	ring, err := history.LoadKeyring(c.Keyring)
	if err != nil {
		return nil, err
	}
	key, err := loadSigningKey(c.SigningKey)
	if err != nil {
		return nil, err
	}
	t, done, err := lockedTrail(filepath.Join(c.Dir, "cli"), "history-cli", c.SigningKeyID, key)
	if err != nil {
		return nil, err
	}
	defer done()
	ps := ring.Candidates(kind, value)
	if _, err := t.Append("history.reidentify", []audit.Field{{K: "by", V: by}, {K: "kind", V: kind}, {K: "pseudonym", V: ps[0]},
		{K: "reason", V: history.CleanReason(reason)}}); err != nil {
		return nil, err
	}
	return ps, nil
}

func query(c *Config, want []string, since time.Time, out io.Writer) error {
	key, err := loadSigningKey(c.SigningKey)
	if err != nil {
		return err
	}
	lines, rep, err := history.ReadTrail(filepath.Join(c.Dir, "trail"), audit.Keys{c.SigningKeyID: key.Key()})
	if err != nil {
		return err
	}
	if rep.BrokenAt != 0 {
		return fmt.Errorf("trail does not verify at line %d: %s", rep.BrokenAt, rep.Err)
	}
	set := map[string]bool{}
	for _, w := range want {
		set[w] = true
	}
	for _, l := range lines {
		e, err := history.EntryFromLine(l)
		if err != nil || e.At.Before(since) {
			continue
		}
		for _, s := range e.Subjects() {
			if set[s] {
				if _, err := fmt.Fprintln(out, l); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

func verify(config, pkgPath, pubPath, trailDir string, out io.Writer) error {
	if pkgPath != "" {
		if pubPath == "" {
			return errors.New("verify -package needs -pub")
		}
		pub, err := loadPub(pubPath)
		if err != nil {
			return err
		}
		b, err := history.ReadFileAt(pkgPath) // -package
		if err != nil {
			return err
		}
		p, err := history.ParsePackage(b)
		if err != nil {
			return err
		}
		keys := audit.Keys{p.Key: pub}
		res := history.VerifyPackage(p, keys)
		if res == "ok" && trailDir != "" {
			res = history.VerifyAgainstTrail(p, trailDir, keys)
		}
		if _, err := fmt.Fprintln(out, res); err != nil {
			return err
		}
		if res != "ok" {
			return errors.New("package does not verify: " + res)
		}
		return nil
	}
	c, err := loadConfig(config)
	if err != nil {
		return err
	}
	key, err := loadSigningKey(c.SigningKey)
	if err != nil {
		return err
	}
	_, rep, err := history.ReadTrail(filepath.Join(c.Dir, "trail"), audit.Keys{c.SigningKeyID: key.Key()})
	if err != nil {
		return err
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, string(b)); err != nil {
		return err
	}
	if rep.BrokenAt != 0 {
		return errors.New("trail does not verify")
	}
	return nil
}

func export(pkgPath, pubPath string, out io.Writer) error {
	b, err := history.ReadFileAt(pkgPath) // -package
	if err != nil {
		return err
	}
	p, err := history.ParsePackage(b)
	if err != nil {
		return err
	}
	if pubPath != "" {
		pub, err := loadPub(pubPath)
		if err != nil {
			return err
		}
		if res := history.VerifyPackage(p, audit.Keys{p.Key: pub}); res != "ok" {
			return errors.New("package does not verify: " + res)
		}
	}
	for _, l := range p.Lines {
		if _, err := fmt.Fprintln(out, l); err != nil {
			return err
		}
	}
	return nil
}

// run segue as fontes, mantém a trilha, expurga, congela e serve o endpoint administrativo.
func run(ctx context.Context, c *Config, tick func()) error {
	ring, err := history.LoadKeyring(c.Keyring)
	if err != nil {
		return err
	}
	key, err := loadSigningKey(c.SigningKey)
	if err != nil {
		return err
	}
	var events *history.Events
	if c.Events != "" {
		if events, err = history.OpenEvents(c.Events, nil); err != nil {
			return err
		}
		defer func() { _ = events.Close() }() // eventos já gravados linha a linha
	}
	cfg := history.Config{Dir: c.Dir, Keyring: ring, SignKID: c.SigningKeyID, SignKey: key, Events: events,
		Retention: time.Duration(c.RetentionHours) * time.Hour, Idle: time.Duration(c.IdleMinutes) * time.Minute,
		Join: time.Duration(c.JoinSeconds) * time.Second, HoldDays: c.HoldDays, MaxMemory: c.MaxMemoryEntries, MaxPending: c.MaxPending,
		MaxDisk: c.MaxDiskBytes, MaxHoldBytes: c.MaxHoldBytes, Dedup: time.Duration(c.DedupMinutes) * time.Minute,
		MaxFreezesPerHour: c.MaxFreezesPerHour, EgressWindow: time.Duration(c.EgressWindowMin) * time.Minute}
	store, err := history.Open(cfg)
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Printf("possessio-history: close: %v", err)
		}
	}()
	if err := store.Purge(); err != nil { // ao subir, nada de mais de 24 horas fica
		log.Printf("possessio-history: purge: %v", err)
	}
	in := history.NewIngestor(store, "")
	type follower struct {
		t *ingest.Tail
		f func(string)
	}
	var fs []follower
	for _, x := range []struct {
		path string
		f    func(string)
	}{{c.Inputs.DecisionLog, in.Decision}, {c.Inputs.GateFeed, in.Feed}, {c.Inputs.WAF, in.WAF}, {c.Inputs.Access, in.Access},
		{c.Inputs.Deceive, in.Divert}, {c.Inputs.Collector, in.Collector}} {
		if x.path != "" {
			// do fim: linhas gravadas com o processo parado não entram (sem duplicar o que já está na trilha)
			fs = append(fs, follower{ingest.NewTail(x.path, true), x.f})
		}
	}
	defer func() {
		for _, f := range fs {
			f.t.Close()
		}
	}()
	if c.Admin.Listen != "" {
		srv, err := adminServer(c, store)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", c.Admin.Listen)
		if err != nil {
			return err
		}
		go func() {
			if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("possessio-history: admin: %v", err)
			}
		}()
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(sctx) // fechando o processo
		}()
	}
	log.Printf("possessio-history: dir %s, %d sources, retention %s", c.Dir, len(fs), cfg.Retention)
	poll := time.NewTicker(time.Duration(c.PollMS) * time.Millisecond)
	defer poll.Stop()
	for {
		for _, f := range fs {
			for _, l := range f.t.Poll() {
				f.f(l)
			}
		}
		store.Tick()
		if tick != nil {
			tick()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-poll.C:
		}
	}
}

func adminServer(c *Config, store *history.Store) (*http.Server, error) {
	if err := history.CheckPrivate(c.Admin.Key); err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(c.Admin.Cert, c.Admin.Key)
	if err != nil {
		return nil, err
	}
	caPEM, err := history.ReadFileAt(c.Admin.ClientCA) // admin.client_ca, do operador
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("admin: client_ca has no certificate")
	}
	srv := history.NewAdminServer(store, c.Admin.AllowedClients, 0)
	srv.TLSConfig = pqc.Strict(&tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert})
	return srv, nil
}
