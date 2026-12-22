// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/backup"
)

const backupUsage = `uso: possessio-ops backup init [-replace]            cria as chaves; a de recuperação fica em -recovery-out até ser guardada fora
     possessio-ops backup run [-scheduled]           faz um backup (-scheduled: só se algo mudou ou se o intervalo passou)
     possessio-ops backup status                     situação e lista
     possessio-ops backup key-saved                  lê a chave de recuperação da entrada padrão, confere e apaga o arquivo do servidor
     possessio-ops backup verify -key ARQ BACKUP     confere assinatura, chave e conteúdo
     possessio-ops backup restore -key ARQ [-data auto|keep|restore] [-apply] [-other-version] BACKUP
                                                     mostra o que muda; -apply carrega o banco e grava os arquivos, ou desfaz tudo
     possessio-ops backup logs -key ARQ -out PASTA [-kind audit|logs] [-from PASTA]   junta a trilha ou os logs numa pasta nova`

// backupCmd is possessio-ops backup (S-0072). Exit codes: 0 ok; 1 refused or
// failed; 2 usage; 3 the configuration was checked, but another part was not
// copied; 4 a restore failed and could not be undone: the stack must not start.
func backupCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, backupUsage)
		return 2
	}
	sub := args[0]
	fl := flag.NewFlagSet("backup "+sub, flag.ContinueOnError)
	fl.SetOutput(stderr)
	conf := fl.String("config-dir", "/etc/possessio", "configuration folder")
	data := fl.String("data-dir", "/srv/possessio", "data folder (console/ is read, backup/ is written)")
	inst := fl.String("install-dir", "/var/lib/possessio-install", "installer answers")
	out := fl.String("recovery-out", "/root/possessio-recovery.key", "where init leaves the recovery key")
	mid := fl.String("machine-id", "/etc/machine-id", "machine id file")
	version := fl.String("version", "", "version of the installed suite")
	group := fl.Int("group", 65532, "group that reads the copies (the console's); -1 leaves as is")
	scheduled := fl.Bool("scheduled", false, "run: only when something changed or the interval passed")
	before := fl.Bool("before-restore", false, "run: the copy made right before a restore")
	replace := fl.Bool("replace", false, "init: new keys over the existing ones")
	keyFile := fl.String("key", "", "verify, restore: file with the recovery key, - for standard input")
	apply := fl.Bool("apply", false, "restore: write")
	other := fl.Bool("other-version", false, "restore: accept a copy of another version of the suite")
	data1 := fl.String("data", "auto", "restore: the database and the local Vault: auto (only on another machine), keep, restore")
	needDB := fl.Bool("need-db", false, "run: fail if the database cannot be copied")
	component := fl.String("db-component", "postgres", "possessio.component label of the database container")
	kind := fl.String("kind", backup.KindAudit, "logs: audit or logs")
	out1 := fl.String("out", "", "logs: new folder to write to")
	from := fl.String("from", "", "logs: folder with the segments; empty = the copies of this server")
	noChown := fl.Bool("no-chown", false, "restore: keep the current user as owner (tests)")
	if fl.Parse(args[1:]) != nil {
		return 2
	}
	bad := func(err error) int {
		_, _ = fmt.Fprintln(stderr, "possessio-ops backup:", err)
		return 1
	}
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(stdout, f+"\n", a...) }

	o := backup.Options{
		Layout: backup.Layout{Config: *conf, Console: filepath.Join(*data, "console"), Install: *inst, Vault: filepath.Join(*data, "vault")},
		KeyDir: filepath.Join(*conf, "backup"), Dir: filepath.Join(*data, "backup"), RecoveryOut: *out,
		Machine: machineHash(*mid), Version: *version, Group: *group, NeedDB: *needDB,
		Dump: func() ([]backup.Dump, error) { return dumpDatabases(*component) },
		Trails: []backup.Trail{
			{Kind: backup.KindAudit, Name: "console-audit", Dir: filepath.Join(*data, "console", "audit")},
			{Kind: backup.KindAudit, Name: "gate-log", Dir: filepath.Join(*data, "gate-log"), Files: []string{"*.log", "*.jsonl"}},
			{Kind: backup.KindLogs, Name: "waf-log", Dir: filepath.Join(*data, "waf-log"), Files: []string{"*.log"}},
			{Kind: backup.KindLogs, Name: "collector", Dir: filepath.Join(*data, "collector"), Files: []string{"*.jsonl", "chains.json"}},
		},
	}
	env, err := readIn(filepath.Join(*conf, "backup.env"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return bad(err)
	}
	o.Settings, o.SettingsErr = backup.ParseSettings(string(env))
	if *needDB { // o que vai ser trocado é copiado mesmo com a parte desligada
		o.Settings.Database, o.Settings.Vault = true, true
	}
	if !*scheduled { // o timer desiste e volta na hora seguinte; uma pessoa espera a vez
		o.Wait = 2 * time.Minute
	}

	mode, ok := map[string]backup.Data{"auto": backup.DataAuto, "keep": backup.DataKeep, "restore": backup.DataRestore}[*data1]
	if !ok {
		_, _ = fmt.Fprintln(stderr, backupUsage)
		return 2
	}

	switch sub {
	case "logs":
		if *keyFile == "" || *out1 == "" || fl.NArg() != 0 {
			_, _ = fmt.Fprintln(stderr, backupUsage)
			return 2
		}
		r, err := readRecovery(*keyFile, stdin)
		if err != nil {
			return bad(err)
		}
		if *from == "" {
			*from = o.Dir
		}
		x, err := backup.Extract(r, *from, *kind, *out1)
		if err != nil {
			return bad(err)
		}
		say("%d pedaço(s) conferidos, %d arquivo(s) em %s", x.Segments, len(x.Files), *out1)
		for _, f := range x.Files {
			say("  %s", f)
		}
		if x.OtherKey > 0 {
			_, _ = fmt.Fprintf(stderr, "possessio-ops backup: aviso: %d pedaço(s) abrem com outra chave de recuperação\n", x.OtherKey)
		}
		for _, f := range x.Refused {
			_, _ = fmt.Fprintf(stderr, "possessio-ops backup: RECUSADO %s: alterado ou feito por outra chave\n", f)
		}
		for _, f := range x.Gaps {
			_, _ = fmt.Fprintf(stderr, "possessio-ops backup: FALTA um trecho em %s\n", f)
		}
		if len(x.Refused)+len(x.Gaps) > 0 {
			return 1
		}
		return 0
	case "verify", "restore":
		if *keyFile == "" || fl.NArg() != 1 {
			_, _ = fmt.Fprintln(stderr, backupUsage)
			return 2
		}
		r, err := readRecovery(*keyFile, stdin)
		if err != nil {
			return bad(err)
		}
		b, err := backup.ReadFile(fl.Arg(0))
		if err != nil {
			return bad(err)
		}
		plan := func(d backup.Data) (*backup.Plan, error) {
			return backup.NewPlan(r, b, o.Layout, o.Machine, o.Version, *other || sub == "verify", d)
		}
		p, err := plan(mode)
		if err != nil {
			return bad(err)
		}
		db := liveDB{*component}
		// Banco daqui vazio: avisa e diz o comando, mas só volta com pedido explícito (a regra: outra máquina ou pedido).
		lost := sub == "restore" && mode == backup.DataAuto && !p.LoadDB && p.HasRows() && db.lost(p.Databases())
		say("backup de %s, versão %s, %d arquivo(s): assinatura e conteúdo conferem", p.Header.Created.Format(time.RFC3339), p.Header.Version, p.Header.Files)
		if sub == "verify" {
			return 0
		}
		printPlan(say, p)
		if lost {
			say("  AVISO: o banco daqui está vazio e esta restauração NÃO o traz de volta. Para trazer o banco desta cópia, com as senhas dela:")
			say("    backup.sh restore %s %s --with-data   (no possessio-ops: restore -data restore)", *keyFile, fl.Arg(0))
		}
		if !*apply {
			return 0
		}
		s, err := backup.Open(o) // a trava: nenhuma cópia lê o servidor no meio da troca
		if err != nil {
			return bad(err)
		}
		defer func() { _ = s.Close() }() // a trava cai com o processo
		if p.LoadDB {
			if err := s.RoomToLoad(p); err != nil {
				return bad(err)
			}
		}
		signal.Ignore(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM) // terminal que cai não deixa a troca pela metade
		n, err := p.Apply(!*noChown, db)
		if errors.Is(err, backup.ErrHalf) {
			bad(err)
			return 4
		}
		if err != nil {
			return bad(err)
		}
		if p.LoadDB {
			say("banco %s carregado", strings.Join(p.Databases(), ", "))
		}
		say("%d arquivo(s) gravado(s)", n)
		return 0
	case "status":
		st, err := backup.ReadStatus(o.Dir)
		if errors.Is(err, fs.ErrNotExist) {
			say("nenhum backup ainda")
			return 1
		}
		if err != nil {
			return bad(err)
		}
		say("situação: %s; última conferência: %s; chave de recuperação: %s", st.Health(time.Now()), st.Checked.Format(time.RFC3339), st.KeyID)
		for _, p := range st.Parts {
			t := "em dia, " + p.OK.Format(time.RFC3339)
			switch {
			case !p.On:
				t = "desligado"
			case p.Error != "":
				t = "FALHOU: " + p.Error
			case p.Absent:
				t = "não existe neste servidor"
			}
			if p.Count > 0 {
				t += fmt.Sprintf(" (%d pedaços, %d bytes, desde %s)", p.Count, p.Bytes, p.Oldest.Format(time.RFC3339))
			}
			say("  %-6s %s", p.Name, t)
		}
		for _, i := range st.Items {
			say("  %s  %d bytes  versão %s  %s", i.Name, i.Bytes, i.Version, i.Reason)
		}
		return 0
	case "init", "run", "key-saved":
	default:
		_, _ = fmt.Fprintln(stderr, backupUsage)
		return 2
	}
	s, err := backup.Open(o)
	if err != nil {
		return bad(err)
	}
	defer func() { _ = s.Close() }() // a trava cai com o processo
	reason, partOK := "", true
	switch sub {
	case "init":
		made, err := s.Init(*replace)
		if err != nil {
			return bad(err)
		}
		if made {
			say("chaves criadas; chave de recuperação em %s: guarde-a FORA deste servidor e rode key-saved", *out)
		} else {
			say("as chaves já existem; nada mudou")
		}
		partOK = false // na instalação o banco ainda não está de pé
	case "key-saved":
		b, err := io.ReadAll(io.LimitReader(stdin, 4096))
		if err != nil {
			return bad(err)
		}
		if err := s.KeySaved(string(b)); err != nil {
			return bad(err)
		}
		say("a chave confere; %s apagado deste servidor", *out)
	case "run":
		switch {
		case *before:
			reason = backup.ReasonRestore
		case !*scheduled:
			reason = backup.ReasonManual
		}
	}
	res, err := s.Run(reason)
	if err != nil {
		return bad(err)
	}
	if res.Made != nil {
		say("backup %s (%d arquivos, %d bytes, sha256 %s)", res.Made.Name, res.Made.Files, res.Made.Bytes, res.Made.SHA256)
	} else {
		say("nada mudou desde o último backup")
	}
	for _, k := range res.St.Skipped {
		_, _ = fmt.Fprintf(stderr, "possessio-ops backup: aviso: %s ficou de fora (%s)\n", k.Path, k.Reason)
	}
	if res.St.Copy.Error != "" {
		return bad(errors.New("a segunda pasta não recebeu os backups: " + res.St.Copy.Error))
	}
	failed := 0
	for _, p := range res.St.Parts {
		if p.Error != "" && partOK {
			_, _ = fmt.Fprintf(stderr, "possessio-ops backup: %s NÃO foi copiado (%s)\n", p.Name, p.Error)
			failed++
		}
	}
	if failed > 0 {
		bad(errors.New("a configuração foi conferida, mas nem todas as partes entraram"))
		return 3
	}
	return 0
}

func printPlan(say func(string, ...any), p *backup.Plan) {
	word := map[string]string{backup.ActCreate: "cria", backup.ActChange: "troca", backup.ActKeep: "mantém", backup.ActExtra: "só aqui, fica",
		backup.ActRemove: "só aqui, sai", backup.ActLoad: "carrega"}
	why := map[string]string{"this_server": "descreve esta máquina", "database": "senha do banco em uso aqui", "vault": "ligado à chave de asserção em uso aqui",
		"live_data": "dado em uso aqui"}
	same := 0
	vault := map[string]int{}
	for _, a := range p.Actions {
		if strings.HasPrefix(a.Path, backup.PartVault+"/") { // centenas de arquivos com nomes sem sentido
			vault[a.Do]++
			continue
		}
		if a.Do == backup.ActSame {
			same++
			continue
		}
		t := word[a.Do]
		if a.Why != "" {
			t += " (" + why[a.Why] + ")"
		}
		say("  %-14s %s", t, a.Path)
	}
	for _, d := range []string{backup.ActCreate, backup.ActChange, backup.ActRemove, backup.ActKeep, backup.ActSame} {
		if vault[d] > 0 {
			t := word[d]
			if d == backup.ActSame {
				t = "igual"
			}
			say("  %-14s Vault local: %d item(ns)", t, vault[d])
		}
	}
	say("  %d item(ns) já iguais", same)
	at := p.Header.Created.Format(time.RFC3339)
	if p.Data {
		say("  O BANCO E O VAULT VOLTAM ao que eram em %s: aparelhos cadastrados e revogações feitos depois se perdem.", at)
	} else if p.LoadDB {
		say("  O banco daqui está vazio: VOLTA o que era em %s. O Vault daqui fica.", at)
	} else if slices.Contains(p.Header.Parts, backup.PartDB) || slices.Contains(p.Header.Parts, backup.PartVault) {
		say("  O banco e o Vault daqui ficam como estão. Para voltar também os da cópia: backup.sh restore ... --with-data (no possessio-ops, -data restore).")
	}
}

func readRecovery(path string, stdin io.Reader) (*backup.Recovery, error) {
	r := stdin
	if path != "-" {
		root, err := os.OpenRoot(filepath.Dir(filepath.Clean(path)))
		if err != nil {
			return nil, err
		}
		defer func() { _ = root.Close() }() // só leitura
		f, err := root.Open(filepath.Base(path))
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }() // só leitura
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return nil, err
	}
	return backup.ParseRecovery(string(b))
}

// machineHash tells this machine apart without revealing its id; empty when
// there is none, and then no copy counts as made here.
func machineHash(path string) string {
	b, err := readIn(path)
	id := strings.TrimSpace(string(b))
	if err != nil || id == "" {
		return ""
	}
	h := sha256.Sum256([]byte("possessio-backup machine " + id))
	return hex.EncodeToString(h[:])
}

// readIn reads a file the root named on the command line, opened inside its own folder (os.Root): the name cannot climb
// out of that folder through "..", and a link at the last component is not followed out of it.
func readIn(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(filepath.Clean(path)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() // só leitura
	return root.ReadFile(filepath.Base(path))
}
