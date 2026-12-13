// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-agents monta o diretório local de chaves dos agentes de IA que assinam os pedidos (S-0058, Web Bot
// Auth). Lê a lista de endereços aprovados pelo operador, busca o diretório público de cada um e grava o arquivo
// que o gate lê (agents.directory). Roda fora do gate, por agendamento (cron ou timer do systemd); qualquer falha
// mantém o arquivo anterior.
//
//	possessio-agents fetch --agents /etc/possessio/agents.txt --out /etc/possessio/agents.json
//
// Saída: 0 ok; 1 falha (arquivo anterior intacto); 2 uso.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"possessiosec.com/possessio/go/botauth"
	"possessiosec.com/possessio/go/botauth/fetch"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, errOut io.Writer) int {
	if len(args) == 0 || args[0] != "fetch" {
		_, _ = fmt.Fprintln(errOut, "uso: possessio-agents fetch --agents <lista> --out <diretório.json>")
		return 2
	}
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	fs.SetOutput(errOut)
	list := fs.String("agents", "", "arquivo com um endereço https de agente aprovado por linha")
	out := fs.String("out", "", "arquivo do diretório que o gate lê")
	if err := fs.Parse(args[1:]); err != nil || *list == "" || *out == "" {
		_, _ = fmt.Fprintln(errOut, "uso: possessio-agents fetch --agents <lista> --out <diretório.json>")
		return 2
	}
	agents, err := readList(*list)
	if err == nil && len(agents) > botauth.MaxAgents {
		err = fmt.Errorf("mais de %d agentes", botauth.MaxAgents)
	}
	var text string
	if err == nil {
		text, err = fetch.New().Directory(agents)
	}
	if err == nil {
		err = writeAtomic(*out, text)
	}
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "possessio-agents: %v (arquivo anterior mantido)\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(errOut, "possessio-agents: %d agentes em %s\n", len(agents), *out)
	return 0
}

func readList(path string) ([]string, error) {
	f, err := os.Open(filepath.Clean(path)) // --agents, do operador
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	var out []string
	s := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, s.Err()
}

// writeAtomic grava ao lado (0600, como o resto da configuração do gate: rode com o usuário do gate) e renomeia:
// o gate nunca lê um arquivo pela metade.
func writeAtomic(path, text string) error {
	path = filepath.Clean(path) // --out, do operador
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agents-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err = tmp.WriteString(text); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}
