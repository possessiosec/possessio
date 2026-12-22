// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-ops is the operations agent of the protection host
// (S-0047).
//
//	possessio-ops capacity -conf capacity.conf -compose a.yaml[,b.yaml] -data-dir DIR [-mode install|canary] [-json]
//	possessio-ops run       -config ops.json [-status-dir DIR]
//	possessio-ops once      -config ops.json
//	possessio-ops mail-test -config ops.json
//	possessio-ops report    -config ops.json
//	possessio-ops resume    -config ops.json -version V -digest sha256:...
//	possessio-ops backup    init|run|status|key-saved|verify|restore (S-0072; deploy/container/backup.sh)
//
// Exit codes: 0 ok; 1 refused or failed; 2 usage.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"possessiosec.com/possessio/go/ops"
	"possessiosec.com/possessio/go/ops/alert"
	"possessiosec.com/possessio/go/ops/capacity"
	"possessiosec.com/possessio/go/ops/rollout"
)

func main() { os.Exit(run(os.Args[1:])) }

func usage() int {
	fmt.Fprintln(os.Stderr, "uso: possessio-ops capacity|run|once|mail-test|report|resume|backup ...")
	return 2
}

func run(args []string) int {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "capacity":
		return capacityCmd(args[1:])
	case "backup":
		return backupCmd(args[1:], os.Stdin, os.Stdout, os.Stderr)
	case "run", "once", "mail-test", "report", "resume":
		return agentCmd(args[0], args[1:])
	}
	return usage()
}

func capacityCmd(args []string) int {
	fs := flag.NewFlagSet("capacity", flag.ContinueOnError)
	conf := fs.String("conf", "", "capacity.conf")
	compose := fs.String("compose", "", "compose files, comma separated (base first)")
	dataDir := fs.String("data-dir", "/var/lib/possessio", "where the stack keeps its data")
	mode := fs.String("mode", "install", "install | canary")
	services := fs.String("services", "", "canary: services the release changes (empty: all)")
	asJSON := fs.Bool("json", false, "JSON output")
	if fs.Parse(args) != nil || *conf == "" || *compose == "" || (*mode != "install" && *mode != "canary") {
		return 2
	}
	cfg := &ops.Config{CapacityConf: *conf, Compose: strings.Split(*compose, ",")}
	p, svcs, err := cfg.Profile()
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-ops:", err)
		return 1
	}
	h, err := capacity.Probe(*dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-ops:", err)
		return 1
	}
	var r capacity.Report
	if *mode == "install" {
		r = capacity.Install(p, svcs, h)
	} else {
		var ch []string
		if *services != "" {
			ch = strings.Split(*services, ",")
		}
		r = capacity.Canary(p, svcs, ch, h, nil)
	}
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(r)
	} else {
		for _, s := range r.Shortfalls {
			fmt.Println("FALTA ", s.Message)
		}
		if r.OK {
			fmt.Printf("ok: %d núcleos, %s de memória e %s de disco bastam (%s)\n", r.Need.CPUs, capacity.Human(r.Need.Mem), capacity.Human(r.Need.Disk), r.Mode)
		}
		if d := r.Deceive; d != nil && r.OK {
			if d.Fits {
				fmt.Println("engano ativo: há folga para ele e para o canário dele; o serviço possessio-deceive ainda não vem nesta versão, nada roda agora")
			} else {
				for _, s := range d.Shortfalls {
					fmt.Println("ENGANO", s.Message)
				}
				fmt.Println("engano ativo: desligado; a pilha instala sem ele (o serviço possessio-deceive ainda não vem nesta versão)")
			}
		}
	}
	if !r.OK {
		return 1
	}
	return 0
}

func agentCmd(cmd string, args []string) int {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	path := fs.String("config", "/etc/possessio/ops.json", "ops.json")
	statusDir := fs.String("status-dir", "", "run, once: second copy of the status, for the console")
	version := fs.String("version", "", "resume: release running now")
	digest := fs.String("digest", "", "resume: its digest")
	if fs.Parse(args) != nil {
		return 2
	}
	cfg, err := ops.LoadConfig(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-ops:", err)
		return 1
	}
	if cmd == "mail-test" && cfg.SMTP == nil {
		fmt.Fprintln(os.Stderr, "possessio-ops: sem seção smtp na configuração")
		return 1
	}
	a, err := ops.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "possessio-ops:", err)
		return 1
	}
	defer func() { _ = a.Close() }()
	a.StatusDir = *statusDir
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch cmd {
	case "run":
		if err := a.Run(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "possessio-ops:", err)
			return 1
		}
	case "once":
		if _, err := a.Round(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "possessio-ops:", err)
			return 1
		}
	case "mail-test":
		if err := a.SendNow(ctx, alert.Message{Subject: "[Possessio " + cfg.HostName + "] teste de e-mail",
			Body: "Mensagem de teste do possessio-ops. Se chegou, alarmes e relatórios também chegam.\n"}); err != nil {
			fmt.Fprintln(os.Stderr, "possessio-ops:", err)
			return 1
		}
		fmt.Println("enviado")
	case "report":
		st, err := a.Round(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "possessio-ops: rodada com falhas:", err)
		}
		if err := a.SendNow(ctx, ops.Report(st)); err != nil {
			fmt.Fprintln(os.Stderr, "possessio-ops:", err)
			return 1
		}
		fmt.Println("enviado")
	case "resume":
		if err := a.Resume(rollout.Release{Version: *version, Digest: *digest}); err != nil {
			fmt.Fprintln(os.Stderr, "possessio-ops:", err)
			return 1
		}
		fmt.Println("liberado")
	}
	return 0
}
