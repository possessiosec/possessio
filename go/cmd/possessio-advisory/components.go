// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/advisory"
)

func fail(w io.Writer, err error) int {
	_, _ = fmt.Fprintf(w, "falha: %v\n", err)
	return advisory.ExitError
}

// runComponents does one round over everything the suite pins and writes the plan of swaps.
func runComponents(args []string, stdout, stderr io.Writer, client advisory.Client) int {
	fl := flag.NewFlagSet("components", flag.ContinueOnError)
	fl.SetOutput(stderr)
	root := fl.String("root", ".", "raiz do repositório")
	fetch := fl.Bool("fetch", false, "ler avisos, releases e registries")
	planOut := fl.String("plan", "", "escrever aqui o plano de trocas (JSON)")
	routine := fl.Bool("routine", false, "olhar também versão nova sem aviso e imagem refeita")
	nowFlag := fl.String("now", "", "instante da avaliação (RFC 3339); padrão: agora")
	if err := fl.Parse(args); err != nil {
		return advisory.ExitUsage
	}
	if !*fetch || fl.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "recusado: components precisa de -fetch")
		return advisory.ExitUsage
	}
	now := time.Now().UTC()
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "recusado: -now não é RFC 3339")
			return advisory.ExitUsage
		}
		now = t.UTC()
	}
	rootDir, err := os.OpenRoot(filepath.Clean(*root))
	if err != nil {
		return fail(stderr, err)
	}
	defer func() { _ = rootDir.Close() }()
	files := map[string]string{}
	for _, p := range []string{advisory.LockFile, advisory.TetragonFile, advisory.VersionsFile} {
		b, err := rootDir.ReadFile(p)
		if err != nil {
			return fail(stderr, err)
		}
		files[p] = string(b)
	}
	lock, err := advisory.ParseLockAll(files[advisory.LockFile])
	if err != nil {
		return fail(stderr, err)
	}
	if u := advisory.Uncovered(lock, advisory.Components); len(u) > 0 {
		return fail(stderr, fmt.Errorf("sem vigia, ou a mais na tabela de componentes: %s", strings.Join(u, ", ")))
	}
	triaged := map[string]string{}
	b, err := rootDir.ReadFile(advisory.TriageFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(stderr, err)
	}
	if err == nil {
		if triaged, err = advisory.ParseTriaged(string(b)); err != nil {
			return fail(stderr, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	plan := client.Watch(ctx, advisory.Components, advisory.Round{Now: now, Routine: *routine, Triaged: triaged, Lock: lock, Files: files})
	_, _ = fmt.Fprintf(stdout, "Componentes fixados, avaliados em %s\n", now.Format(time.RFC3339))
	for _, it := range plan.Items {
		writeItem(stdout, it)
	}
	if *planOut != "" {
		raw, err := plan.JSON()
		if err == nil {
			err = os.WriteFile(filepath.Clean(*planOut), append(raw, '\n'), 0o600)
		}
		if err != nil {
			return fail(stderr, err)
		}
	}
	return plan.Exit()
}

func writeItem(w io.Writer, it advisory.Item) {
	_, _ = fmt.Fprintf(w, "\n== %s", it.Component)
	if len(it.Report.Versions) > 0 {
		_, _ = fmt.Fprintf(w, " %s", it.Report.Versions[0])
	}
	_, _ = fmt.Fprintln(w)
	if len(it.Report.Versions) > 0 {
		writeFindings(w, it.Report)
	}
	if it.Err != nil {
		_, _ = fmt.Fprintf(w, "NÃO CONFERIDO: %v\n", it.Err)
	}
	for _, s := range it.Swaps {
		_, _ = fmt.Fprintf(w, "troca (%s): %s %s -> %s, %.19s -> %.19s\n", it.Kind, s.Name, s.OldTag, s.NewTag, s.Old, s.New)
	}
	for _, n := range it.Notes {
		_, _ = fmt.Fprintf(w, "nota: %s\n", n)
	}
}

// runApply turns a plan, or the named components of it, into a diff. It reads no network and changes no file of the
// repository.
func runApply(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("apply", flag.ContinueOnError)
	fl.SetOutput(stderr)
	root := fl.String("root", ".", "raiz do repositório")
	planIn := fl.String("plan", "", "plano escrito por components")
	only := fl.String("only", "", "só estes componentes, separados por vírgula")
	list := fl.Bool("list", false, "só listar os componentes do plano, um por linha")
	patchOut := fl.String("patch", "", "escrever aqui o diff")
	if err := fl.Parse(args); err != nil {
		return advisory.ExitUsage
	}
	if *planIn == "" || (*patchOut == "") == !*list || fl.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "recusado: apply precisa de -plan e de -patch ou -list")
		return advisory.ExitUsage
	}
	raw, err := os.ReadFile(filepath.Clean(*planIn))
	if err != nil {
		return fail(stderr, err)
	}
	plan, err := advisory.ParsePlan(string(raw), advisory.Components)
	if err != nil {
		return fail(stderr, err)
	}
	if *list {
		for _, it := range plan.Items {
			_, _ = fmt.Fprintln(stdout, it.Component)
		}
		return advisory.ExitOK
	}
	want := map[string]bool{}
	for _, n := range strings.Split(*only, ",") {
		if n = strings.TrimSpace(n); n != "" {
			want[n] = true
		}
	}
	var swaps []advisory.Swap
	for _, it := range plan.Items {
		if *only == "" || want[it.Component] {
			swaps = append(swaps, it.Swaps...)
			delete(want, it.Component)
		}
	}
	if len(want) > 0 || len(swaps) == 0 {
		return fail(stderr, errors.New("componente pedido não está no plano"))
	}
	rootDir, err := os.OpenRoot(filepath.Clean(*root))
	if err != nil {
		return fail(stderr, err)
	}
	defer func() { _ = rootDir.Close() }()
	files, err := advisory.ReadTree(rootDir.FS())
	if err != nil {
		return fail(stderr, err)
	}
	changes, err := advisory.PlanSwaps(swaps, files)
	if err != nil {
		return fail(stderr, err)
	}
	diff, err := advisory.UnifiedDiff(changes)
	if err == nil {
		err = os.WriteFile(filepath.Clean(*patchOut), []byte(diff), 0o600)
	}
	if err != nil {
		return fail(stderr, err)
	}
	_, _ = fmt.Fprintf(stdout, "patch: %s, %d arquivo(s); não foi aplicado\n", *patchOut, len(changes))
	return advisory.ExitOK
}
