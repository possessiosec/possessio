// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/guard"
)

// guardWatch relê a pasta dos contratos (BK-G94) no mesmo ritmo da configuração e no SIGHUP. Só um arquivo com
// assinatura válida e sequência maior muda alguma coisa: arquivo sem assinatura, adulterado ou apagado deixa valendo o
// último aceito por este processo e vira alarme. Na partida não há último aceito: o gate segue sem contratos, com aviso.
type guardWatch struct {
	dir   string
	ext   *guard.LocalExtension
	audit eventLog
	clock func() time.Time
	pause func() // entre as leituras de um par trocado pela metade: o guard.sh grava a assinatura e depois o conteúdo
	mu    sync.Mutex
	last  string // último problema avisado, para não repetir a cada ciclo
}

func newGuardWatch(dir string, audit eventLog, clock func() time.Time) *guardWatch {
	return &guardWatch{dir: dir, ext: guard.NewLocalExtension(), audit: audit, clock: clock, pause: func() { time.Sleep(300 * time.Millisecond) }}
}

// startGuard liga os contratos com a pasta de POSSESSIO_GUARD_DIR e faz a primeira leitura. Vazia (POSSESSIO_GUARD=off
// no start.sh), não há extensão nenhuma, e o desligamento fica no log encadeado, não só na saída do processo.
func startGuard(lookup func(string) (string, bool), audit eventLog, clock func() time.Time) *guardWatch {
	dir, _ := lookup("POSSESSIO_GUARD_DIR")
	if dir == "" {
		log.Printf("possessio-gate: contratos por aplicação desligados (POSSESSIO_GUARD_DIR vazio, POSSESSIO_GUARD=off)")
		audit.Event(gate.Event{At: clock(), Kind: "guard-off", Fields: map[string]string{"reason": "guard.off"}})
		return nil
	}
	w := newGuardWatch(dir, audit, clock)
	w.load()
	return w
}

func (w *guardWatch) load() {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, err := guard.ReadLocal(w.dir)
	for i := 0; i < 3 && errors.Is(err, guard.ErrLocalSignature); i++ { // conteúdo e assinatura são dois arquivos
		w.pause()
		f, err = guard.ReadLocal(w.dir)
	}
	cur := w.ext.Current()
	if err == nil && cur != nil {
		if f.Digest == cur.Digest {
			w.last = ""
			return
		}
		if f.Sequence <= cur.Sequence {
			err = errSequence
		}
	}
	if err != nil {
		w.refuse(cur, err)
		return
	}
	lines, loosens := guard.LocalDiff(cur, f)
	w.ext.Install(f)
	w.last = ""
	w.audit.Event(gate.Event{At: w.clock(), Kind: "guard-loaded", Fields: map[string]string{"digest": f.Digest,
		"version": strconv.FormatInt(f.Sequence, 10), "diff": strings.Join(lines, "; "), "loosening": strconv.FormatBool(loosens)}})
	// A linha inteira passa pelo logSafe: a versão é um número, mas o CodeQL a segue desde o decodificador de JSON, que
	// também lê o corpo dos pedidos (go/log-injection).
	log.Print(logSafe(fmt.Sprintf("possessio-gate: contratos em vigor: versão %d, %d aplicação(ões): %s", f.Sequence, len(f.Apps), strings.Join(lines, "; "))))
}

var errSequence = errors.New("older than the file in force")

func (w *guardWatch) refuse(cur *guard.LocalFile, err error) {
	why := guard.LocalReason(err)
	if errors.Is(err, errSequence) {
		why = "sequence"
	}
	if why == w.last {
		return
	}
	w.last = why
	if why == "absent" && cur == nil {
		log.Printf("possessio-gate: sem contratos em %s: nenhum pedido é conferido contra contrato", logSafe(w.dir))
		return
	}
	state := "o gate segue SEM contratos"
	if cur != nil {
		state = "segue valendo a versão " + strconv.FormatInt(cur.Sequence, 10)
	}
	log.Printf("possessio-gate: AVISO: arquivo de contratos recusado (%s); %s", logSafe(err.Error()), state)
	w.audit.Event(gate.Event{At: w.clock(), Kind: "guard-refused", Fields: map[string]string{"reason": "guard.file_" + why,
		"severity": "alarm", "in_force": strconv.FormatBool(cur != nil)}})
}

func (w *guardWatch) run(ctx context.Context, every time.Duration) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
		case <-t.C:
		}
		w.load()
	}
}

const guardUsage = `usage: possessio-gate guard <command> -dir FOLDER [options]
  check                                      verify the signature and list the applications
  put -app NAME -contract FILE [-keep-mode]  print the next version with this contract, in observation
  mode -app NAME -mode off|monitor|enforce   print the next version with another mode
  remove -app NAME                           print the next version without the application
  restore -from FILE                         print the content of FILE as the next version
A FILE of - is the standard input. -after N makes the sequence of the next version higher than N as well.
The next version goes to standard output, unsigned: the key never enters this program.`

// guardCommand monta e confere o arquivo de contratos. Roda num contêiner descartável, sem rede e sem a chave: quem
// assina é o openssl do host, no guard.sh. Tudo parte do arquivo em vigor com a assinatura conferida, para uma mudança
// não reassinar um conteúdo adulterado; só o restore parte de um arquivo dado, que o operador reviu.
func guardCommand(args []string, stdout, stderr io.Writer) int {
	usage := func() int { _, _ = fmt.Fprintln(stderr, guardUsage); return 2 }
	if len(args) == 0 {
		return usage()
	}
	fs := flag.NewFlagSet("guard", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "")
	app := fs.String("app", "", "")
	contract := fs.String("contract", "", "")
	mode := fs.String("mode", "", "")
	from := fs.String("from", "", "")
	keep := fs.Bool("keep-mode", false, "")
	after := fs.Int64("after", 0, "") // última sequência aplicada nesta máquina: o gate recusa voltar
	if fs.Parse(args[1:]) != nil || fs.NArg() > 0 || *dir == "" {
		return usage()
	}
	no := func(code int, format string, a ...any) int {
		_, _ = fmt.Fprintln(stderr, "guard: "+logSafe(fmt.Sprintf(format, a...)))
		return code
	}
	cur, err := guard.ReadLocal(*dir)
	if args[0] == "check" {
		if err != nil {
			return no(1, "%s: %s", guard.LocalReason(err), err)
		}
		_, _ = fmt.Fprintf(stdout, "sequence=%d digest=%s\n", cur.Sequence, cur.Digest)
		for _, a := range cur.Apps {
			_, _ = fmt.Fprintf(stdout, "%s mode=%s release=%s set=%s routes=%d\n", a.Name, a.Mode, strconv.Quote(a.Contracts.Release), setName(a.Contracts), len(a.Contracts.Routes))
		}
		return 0
	}
	if err != nil && !errors.Is(err, guard.ErrLocalAbsent) && args[0] != "restore" {
		return no(1, "the file in force is refused (%s); nothing is built on it. Review it and run guard.sh sign", err)
	}
	var next *guard.LocalFile
	switch args[0] {
	case "put":
		if *app == "" || *contract == "" {
			return usage()
		}
		raw, err := readContract(*contract)
		if err != nil {
			return no(1, "%s", err)
		}
		c, err := guard.CompileContracts(raw)
		if err != nil {
			return no(1, "contract refused: %s", err)
		}
		if c.Application != *app {
			return no(1, "the contract is of the application %q, not %q", c.Application, *app)
		}
		m := guard.Monitor
		if old := cur.App(*app); old != nil && *keep {
			m = old.Mode
		}
		next = cur.With(*app, m, c)
	case "mode":
		m, ok := map[string]guard.Mode{"off": guard.Off, "monitor": guard.Monitor, "enforce": guard.Enforce}[*mode]
		old := cur.App(*app)
		if !ok || *app == "" {
			return usage()
		}
		if old == nil {
			return no(1, "no contract for the application %q", *app)
		}
		next = cur.With(*app, m, old.Contracts)
	case "remove":
		if cur.App(*app) == nil {
			return no(1, "no contract for the application %q", *app)
		}
		next = cur.With(*app, guard.Off, nil)
	case "restore":
		raw, err := readContract(*from)
		if err != nil {
			return no(1, "%s", err)
		}
		if next, err = guard.ParseLocal(raw); err != nil {
			return no(1, "%s", err)
		}
		if cur != nil {
			next.Sequence = max(next.Sequence, cur.Sequence)
		}
		next.Sequence++
	default:
		return usage()
	}
	next.Sequence = max(next.Sequence, *after+1)
	lines, loosens := guard.LocalDiff(cur, next)
	for _, l := range lines {
		_, _ = fmt.Fprintln(stderr, "  "+logSafe(l))
	}
	if loosens {
		_, _ = fmt.Fprintln(stderr, "  ATTENTION: requests refused today would pass")
	}
	if _, err := stdout.Write(next.Bytes()); err != nil {
		return 1
	}
	return 0
}

func setName(c *guard.ContractSet) string {
	if c.Complete {
		return "complete"
	}
	return "partial"
}

func readContract(path string) ([]byte, error) {
	f := os.Stdin
	if path != "-" {
		var err error
		if f, err = os.Open(filepath.Clean(path)); err != nil { // argumento de quem opera
			return nil, err
		}
		defer func() { _ = f.Close() }() // só leitura
	}
	const limit = 4 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && len(b) > limit {
		err = errors.New("file above 4 MiB")
	}
	return b, err
}
