// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-keys administra as chaves de assinatura (S-0045): o KMS virtual em software (gerar, aceitar o risco,
// aposentar) e a migração para KMS ou HSM de nuvem (plano por provedor, conferência da chave nova, CSR da CA).
// Roda no servidor, como root, pelas mãos de um administrador: a console só mostra e monta os comandos.
//
//	possessio-keys risk [--raw]
//	possessio-keys accept-risk --by <quem> --purposes gate-assertion,pki-ca,sync --backend softkms|vault-local
//	                           [--out /etc/possessio/risk/software-risk.json] [--via cli|installer|console] [--ref <ref>] --i-accept
//	possessio-keys generate --purpose <uso> --out <arquivo.softkms> --passphrase-file <arquivo>
//	possessio-keys status [--risk <aceite>] [--dir /etc/possessio/keys]
//	possessio-keys public --key <referência>
//	possessio-keys plan --provider aws|gcp|oci|azure --tier kms|hsm --purpose <uso> [--param k=v ...] [--json]
//	possessio-keys migrate check --purpose <uso> --from <referência> --to <referência> [--want-hsm]
//	possessio-keys csr --key <referência> --subject 'CN=...' --out <arquivo.csr>
//	possessio-keys retire --purpose <uso> --risk <aceite> [--file <arquivo.softkms>]
//
// Saída: 0 ok; 1 falha; 2 uso ou aceite ausente; 3 conferência da migração recusada.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/keys"
)

const (
	defaultRisk = "/etc/possessio/risk/software-risk.json"
	defaultDir  = "/etc/possessio/keys"
	defaultLog  = "/etc/possessio/risk/keys.jsonl"
)

var (
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr
	now              = time.Now
)

func main() {
	code := run(os.Args[1:])
	if outErr != nil && code == 0 {
		code = 1
	}
	os.Exit(code)
}

func run(args []string) int {
	if len(args) == 0 {
		sayln(stderr, "uso: possessio-keys risk|accept-risk|generate|status|public|plan|migrate|csr|retire ...")
		return 2
	}
	cmd, rest := args[0], args[1:]
	if cmd == "migrate" {
		if len(rest) == 0 || rest[0] != "check" {
			sayln(stderr, "uso: possessio-keys migrate check ...")
			return 2
		}
		cmd, rest = "migrate-check", rest[1:]
	}
	f, ok := commands[cmd]
	if !ok {
		sayf(stderr, "possessio-keys: comando desconhecido %q\n", cmd)
		return 2
	}
	return f(rest)
}

var commands = map[string]func([]string) int{
	"risk": cmdRisk, "accept-risk": cmdAccept, "generate": cmdGenerate, "status": cmdStatus, "public": cmdPublic,
	"plan": cmdPlan, "migrate-check": cmdCheck, "csr": cmdCSR, "retire": cmdRetire,
}

func fail(err error) int {
	sayln(stderr, "possessio-keys:", err)
	if errors.Is(err, keys.ErrRiskNotAccepted) {
		return 2
	}
	return 1
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func cmdRisk(args []string) int {
	fs := newFlags("risk")
	raw := fs.Bool("raw", false, "só o texto, exatamente como o instalador mostra")
	if fs.Parse(args) != nil {
		return 2
	}
	if *raw {
		say(stdout, keys.RiskTitle+"\n\n"+keys.RiskText)
		return 0
	}
	sayf(stdout, "%s\n\n%s\n\nversão do texto (sha256): %s\n", keys.RiskTitle, keys.RiskText, keys.RiskTextSHA256())
	return 0
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// logLine acrescenta uma linha JSON ao registro local (0600). A console importa os aceites para a trilha assinada.
func logLine(path string, m map[string]any) error {
	if path == "" || path == "-" {
		return nil
	}
	m["at"] = now().UTC().Format(time.RFC3339)
	m["component"] = "possessio-keys"
	b, _ := json.Marshal(m)
	fh, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // registro nomeado pelo operador
	if err != nil {
		return err
	}
	if _, err := fh.Write(append(b, '\n')); err != nil {
		_ = fh.Close()
		return err
	}
	return fh.Close()
}

func cmdAccept(args []string) int {
	fs := newFlags("accept-risk")
	by := fs.String("by", "", "quem aceita (usuário do sistema ou operador da console)")
	purposes := fs.String("purposes", "", "usos cobertos, separados por vírgula")
	backend := fs.String("backend", "softkms", "softkms ou vault-local")
	out := fs.String("out", defaultRisk, "arquivo do aceite")
	via := fs.String("via", "cli", "cli, installer ou console")
	ref := fs.String("ref", "", "referência (ex.: evento da trilha da console)")
	logp := fs.String("log", defaultLog, "registro local (- desliga)")
	yes := fs.Bool("i-accept", false, "declara que leu o risco e está de acordo")
	if fs.Parse(args) != nil {
		return 2
	}
	if !*yes {
		sayf(stderr, "%s\n\n%s\n\nPara registrar o aceite, repita com --i-accept.\n", keys.RiskTitle, keys.RiskText)
		return 2
	}
	a, err := keys.NewAcceptance(*by, *via, *backend, split(*purposes), *ref, now())
	if err != nil {
		return fail(err)
	}
	if err := keys.WriteAcceptance(*out, a); err != nil {
		return fail(err)
	}
	if err := logLine(*logp, map[string]any{"event": "software_risk_accepted", "accepted_by": a.AcceptedBy, "via": a.Via,
		"purposes": a.Purposes, "backend": a.Backend, "risk_sha256": a.RiskSHA256, "ref": a.Ref}); err != nil {
		return fail(fmt.Errorf("aceite gravado, registro falhou: %w", err))
	}
	sayf(stdout, "aceite registrado em %s: %s em %s (%s), usos %s\n", *out, a.AcceptedBy, a.AcceptedAt, a.Via, strings.Join(a.Purposes, ", "))
	return 0
}

func cmdGenerate(args []string) int {
	fs := newFlags("generate")
	purpose := fs.String("purpose", "", "gate-assertion, pki-ca ou sync")
	out := fs.String("out", "", "arquivo cifrado a criar (nunca sobrescreve)")
	pass := fs.String("passphrase-file", "", "arquivo com a senha (20+ caracteres)")
	if fs.Parse(args) != nil || *purpose == "" || *out == "" || *pass == "" {
		sayln(stderr, "uso: possessio-keys generate --purpose <uso> --out <arquivo> --passphrase-file <arquivo>")
		return 2
	}
	kid, err := keys.GenerateSoftKey(*out, *pass, *purpose, now())
	if err != nil {
		return fail(err)
	}
	sayf(stdout, "chave %s criada em %s (kid %s)\naviso: %s\n", *purpose, *out, kid, keys.RiskTitle)
	return 0
}

// Status é o que a console lê (só leitura): aceite e chaves em software presentes.
type Status struct {
	Software   bool               `json:"software"`
	Acceptance *keys.Acceptance   `json:"acceptance,omitempty"`
	Valid      bool               `json:"valid"`
	Problem    string             `json:"problem,omitempty"`
	Keys       []keys.SoftKeyInfo `json:"keys"`
}

func cmdStatus(args []string) int {
	fs := newFlags("status")
	risk := fs.String("risk", defaultRisk, "arquivo do aceite")
	dir := fs.String("dir", defaultDir, "diretório dos arquivos .softkms")
	if fs.Parse(args) != nil {
		return 2
	}
	st := Status{Keys: []keys.SoftKeyInfo{}}
	if a, err := keys.ReadAcceptance(*risk); err == nil {
		st.Acceptance, st.Valid, st.Software = a, true, true
		for _, p := range a.Purposes {
			if err := a.Covers(p); err != nil {
				st.Valid, st.Problem = false, err.Error()
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "no such file") {
		st.Problem = err.Error()
	}
	if ents, err := os.ReadDir(filepath.Clean(*dir)); err == nil {
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".softkms") {
				if info, err := keys.InspectSoftKey(filepath.Join(*dir, e.Name())); err == nil {
					st.Keys = append(st.Keys, info)
					st.Software = true
				}
			}
		}
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	sayln(stdout, string(b))
	return 0
}

func open(spec string) (keys.Signer, error) {
	return keys.Open(spec, keys.Options{Lab: os.Getenv("POSSESSIO_KEYS_LAB") == "1"})
}

func jwk(s keys.Signer) string {
	raw, _ := s.Public().Bytes()
	enc := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf(`{"crv":"P-256","kid":%q,"kty":"EC","x":%q,"y":%q}`, s.KeyID(), enc(raw[1:33]), enc(raw[33:]))
}

func cmdPublic(args []string) int {
	fs := newFlags("public")
	spec := fs.String("key", "", "referência da chave")
	if fs.Parse(args) != nil || *spec == "" {
		return 2
	}
	s, err := open(*spec)
	if err != nil {
		return fail(err)
	}
	sayln(stdout, jwk(s))
	return 0
}

type params map[string]string

func (p params) String() string { return "" }
func (p params) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return errors.New("use --param chave=valor")
	}
	p[k] = val
	return nil
}

func cmdPlan(args []string) int {
	fs := newFlags("plan")
	provider := fs.String("provider", "", "aws, gcp, oci ou azure")
	tier := fs.String("tier", "hsm", "kms ou hsm")
	purpose := fs.String("purpose", "", "gate-assertion, pki-ca ou sync")
	asJSON := fs.Bool("json", false, "saída JSON")
	p := params{}
	fs.Var(p, "param", "parâmetro do provedor (chave=valor), repetível")
	if fs.Parse(args) != nil {
		return 2
	}
	pl, err := keys.MigrationPlan(*provider, *tier, *purpose, keys.PlanParams(p))
	if err != nil {
		sayln(stderr, "possessio-keys:", err)
		return 2
	}
	if *asJSON {
		b, _ := json.MarshalIndent(pl, "", "  ")
		sayln(stdout, string(b))
		return 0
	}
	say(stdout, keys.PlanText(pl))
	return 0
}

func cmdCheck(args []string) int {
	fs := newFlags("migrate check")
	purpose := fs.String("purpose", "", "uso da chave")
	from := fs.String("from", "", "referência atual (softkms:... ou vault-transit:...)")
	to := fs.String("to", "", "referência nova no provedor")
	wantHSM := fs.Bool("want-hsm", false, "exige a chave em HSM")
	logp := fs.String("log", defaultLog, "registro local (- desliga)")
	if fs.Parse(args) != nil || *from == "" || *to == "" || *purpose == "" {
		sayln(stderr, "uso: possessio-keys migrate check --purpose <uso> --from <referência> --to <referência> [--want-hsm]")
		return 2
	}
	src, err := open(*from)
	if err != nil {
		return fail(fmt.Errorf("origem: %w", err))
	}
	dst, err := open(*to)
	if err != nil {
		return fail(fmt.Errorf("destino: %w", err))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := sha256.Sum256([]byte("possessio-keys migrate check " + now().UTC().Format(time.RFC3339Nano)))
	if _, err := dst.SignDigest(ctx, d[:]); err != nil {
		return fail(fmt.Errorf("destino não assinou: %w", err))
	}
	c := keys.CheckMigration(src.Public(), dst.Public(), dst, *wantHSM)
	_ = logLine(*logp, map[string]any{"event": "migration_checked", "purpose": *purpose, "ok": c.OK, "from_kid": src.KeyID(), "to_kid": c.Kid,
		"protection": c.Protection})
	b, _ := json.MarshalIndent(map[string]any{"check": c, "public_jwk": json.RawMessage(jwk(dst)), "from_kid": src.KeyID()}, "", "  ")
	sayln(stdout, string(b))
	if !c.OK {
		return 3
	}
	return 0
}

var subjectRE = regexp.MustCompile(`^CN=[A-Za-z0-9 ._-]{1,64}(,O=[A-Za-z0-9 ._-]{1,64})?$`)

func cmdCSR(args []string) int {
	fs := newFlags("csr")
	spec := fs.String("key", "", "referência da chave nova")
	subject := fs.String("subject", "", "CN=...[,O=...]")
	out := fs.String("out", "", "arquivo do CSR (PEM)")
	if fs.Parse(args) != nil || *spec == "" || *out == "" || !subjectRE.MatchString(*subject) {
		sayln(stderr, "uso: possessio-keys csr --key <referência> --subject 'CN=nome[,O=org]' --out <arquivo>")
		return 2
	}
	s, err := open(*spec)
	if err != nil {
		return fail(err)
	}
	name := pkix.Name{}
	for _, part := range strings.Split(*subject, ",") {
		k, v, _ := strings.Cut(part, "=")
		if k == "CN" {
			name.CommonName = v
		} else {
			name.Organization = []string{v}
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: name, SignatureAlgorithm: x509.ECDSAWithSHA256},
		keys.CryptoSigner(s, 10*time.Second))
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Clean(*out), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600); err != nil {
		return fail(err)
	}
	sayf(stdout, "CSR de %s em %s (kid %s)\n", *subject, *out, s.KeyID())
	return 0
}

func cmdRetire(args []string) int {
	fs := newFlags("retire")
	purpose := fs.String("purpose", "", "uso que deixa o software")
	risk := fs.String("risk", defaultRisk, "arquivo do aceite")
	file := fs.String("file", "", "arquivo .softkms a apagar (opcional)")
	logp := fs.String("log", defaultLog, "registro local (- desliga)")
	if fs.Parse(args) != nil || *purpose == "" {
		return 2
	}
	if *file != "" {
		info, err := keys.InspectSoftKey(*file)
		if err != nil {
			return fail(err)
		}
		if info.Purpose != *purpose {
			return fail(fmt.Errorf("%s é da chave de %s, não de %s", *file, info.Purpose, *purpose))
		}
		if err := wipe(*file); err != nil {
			return fail(err)
		}
	}
	a, err := keys.ReadAcceptance(*risk)
	left := []string{}
	if err == nil {
		for _, p := range a.Purposes {
			if p != *purpose {
				left = append(left, p)
			}
		}
		if len(left) == 0 {
			err = os.Remove(filepath.Clean(*risk))
		} else {
			a.Purposes = left
			err = keys.WriteAcceptance(*risk, a)
		}
		if err != nil {
			return fail(err)
		}
	}
	_ = logLine(*logp, map[string]any{"event": "software_key_retired", "purpose": *purpose, "remaining": left})
	if len(left) == 0 {
		sayf(stdout, "%s fora do software; nenhum uso restante em software: o aviso some da console\n", *purpose)
	} else {
		sayf(stdout, "%s fora do software; ainda em software: %s\n", *purpose, strings.Join(left, ", "))
	}
	return 0
}

// wipe sobrescreve o arquivo com zeros antes de remover. Em SSD e sistemas de arquivos com cópia na escrita isso
// não garante que o conteúdo sumiu do disco: por isso a chave é rotacionada, nunca reaproveitada.
func wipe(path string) error {
	fh, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY, 0) // arquivo de chave nomeado pelo operador
	if err != nil {
		return err
	}
	st, err := fh.Stat()
	if err == nil {
		_, err = fh.Write(make([]byte, st.Size()))
	}
	if err == nil {
		err = fh.Sync()
	}
	_ = fh.Close()
	if err != nil {
		return err
	}
	return os.Remove(filepath.Clean(path))
}

// outErr guarda a primeira falha de escrita na saída: o comando termina com 1 se a resposta não chegou.
var outErr error

func say(w io.Writer, a ...any) {
	if outErr == nil {
		_, outErr = fmt.Fprint(w, a...)
	}
}

func sayf(w io.Writer, f string, a ...any) {
	if outErr == nil {
		_, outErr = fmt.Fprintf(w, f, a...)
	}
}

func sayln(w io.Writer, a ...any) {
	if outErr == nil {
		_, outErr = fmt.Fprintln(w, a...)
	}
}
