// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-advisory is the Envoy advisory watch (BK-EX61..EX66, spec/suite/envoy-advisory-watch.md). It
// reads the public security advisories and release notes of the Envoy project, compares them with the Envoy pinned
// in deploy/hardening/images.lock and the files that copy it, and says what is pending, by when, and to which
// version. With -patch it writes the pin change as a diff for review; it never applies it. The image still moves
// through the signed release and the canary of S-0012.
//
//	possessio-advisory components -fetch -plan FILE [-routine] [-root DIR]
//	possessio-advisory apply -plan FILE [-only a,b] -patch FILE [-root DIR]
//	possessio-advisory envoy -fetch [-resolve] [-patch FILE] [-root DIR]
//	possessio-advisory envoy -advisories FILE -releases FILE [-now RFC3339] [-patch FILE] [-root DIR]
//
// -fetch reads api.github.com (GITHUB_TOKEN, when set, only raises the rate limit); -resolve also asks the Docker Hub
// registry for the digest of the new tags. Without -resolve the patch leaves the digest unresolved and the lockfile
// format gate refuses it until someone resolves it.
//
// components does the same for everything the suite pins (BK-EX67..EX72, spec/suite/component-watch.md) and writes a
// plan; apply turns the plan, or part of it, into a diff without reading the network again.
//
// Exit: 0 nothing pending; 10 an advisory is pending within its deadline; 11 a deadline has passed (alarm); 12 a
// signal needs triage; 13 only routine to propose; 1 a source or file could not be read; 2 usage.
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
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/advisory"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, advisory.Client{Sources: advisory.Public, Token: os.Getenv("GITHUB_TOKEN")}))
}

func run(args []string, stdout, stderr io.Writer, client advisory.Client) int {
	if len(args) > 0 && args[0] == "components" {
		return runComponents(args[1:], stdout, stderr, client)
	}
	if len(args) > 0 && args[0] == "apply" {
		return runApply(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "envoy" {
		_, _ = fmt.Fprintln(stderr, "uso: possessio-advisory components -fetch -plan ARQ [-routine] [-root DIR] [-now RFC3339]\n"+
			"     possessio-advisory apply -plan ARQ [-only a,b] -patch ARQ [-root DIR]\n"+
			"     possessio-advisory envoy (-fetch | -advisories ARQ -releases ARQ) [-resolve] [-patch ARQ] [-root DIR] [-now RFC3339]")
		return advisory.ExitUsage
	}
	fl := flag.NewFlagSet("envoy", flag.ContinueOnError)
	fl.SetOutput(stderr)
	root := fl.String("root", ".", "raiz do repositório")
	fetch := fl.Bool("fetch", false, "ler os avisos e as releases do GitHub")
	advFile := fl.String("advisories", "", "lista de avisos em JSON (fixture), no lugar de -fetch")
	relFile := fl.String("releases", "", "lista de releases em JSON (fixture), no lugar de -fetch")
	resolve := fl.Bool("resolve", false, "resolver o digest das tags novas no registry")
	patchOut := fl.String("patch", "", "escrever aqui o diff da troca de pin")
	nowFlag := fl.String("now", "", "instante da avaliação (RFC 3339); padrão: agora")
	lines := fl.Int("supported-lines", 4, "quantas linhas mais novas do Envoy contam como suportadas")
	if err := fl.Parse(args[1:]); err != nil {
		return advisory.ExitUsage
	}
	if *fetch == (*advFile != "" || *relFile != "") || (!*fetch && (*advFile == "" || *relFile == "")) {
		_, _ = fmt.Fprintln(stderr, "recusado: use -fetch ou o par -advisories e -releases")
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
		_, _ = fmt.Fprintf(stderr, "falha: raiz do repositório: %v\n", err)
		return advisory.ExitError
	}
	defer func() { _ = rootDir.Close() }()
	files := map[string]string{}
	for _, p := range append([]string{advisory.LockFile}, advisory.PinFiles...) {
		b, err := rootDir.ReadFile(p)
		if err != nil {
			if p != advisory.LockFile && errors.Is(err, fs.ErrNotExist) {
				continue // a pin file that is gone has nothing to rewrite; envoy-pin.test.sh reports it
			}
			_, _ = fmt.Fprintf(stderr, "falha: %s: %v\n", p, err)
			return advisory.ExitError
		}
		files[p] = string(b)
	}
	pins, err := advisory.ParseLock(files[advisory.LockFile])
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "falha: %v\n", err)
		return advisory.ExitError
	}
	triaged := map[string]string{}
	if b, err := rootDir.ReadFile(advisory.TriageFile); err == nil {
		if triaged, err = advisory.ParseTriaged(string(b)); err != nil {
			_, _ = fmt.Fprintf(stderr, "falha: %v\n", err)
			return advisory.ExitError
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		_, _ = fmt.Fprintf(stderr, "falha: %s: %v\n", advisory.TriageFile, err)
		return advisory.ExitError
	}
	var refs []advisory.Ref
	for _, p := range advisory.PinFiles {
		if t, ok := files[p]; ok {
			rs, err := advisory.ScanRefs(p, t)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "falha: %v\n", err)
				return advisory.ExitError
			}
			refs = append(refs, rs...)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var advs []advisory.Advisory
	var rels []advisory.Release
	if *fetch {
		if advs, err = client.FetchAdvisories(ctx); err == nil {
			rels, err = client.FetchReleases(ctx)
		}
	} else {
		var a, r []byte
		if a, err = os.ReadFile(filepath.Clean(*advFile)); err == nil {
			if advs, err = advisory.ParseAdvisories(string(a)); err == nil {
				if r, err = os.ReadFile(filepath.Clean(*relFile)); err == nil {
					rels, err = advisory.ParseReleases(string(r))
				}
			}
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "falha: %v\n", err)
		return advisory.ExitError
	}
	if len(advs) == 0 || len(rels) == 0 {
		// The Envoy project has published advisories and releases for years: an empty list is a broken source.
		_, _ = fmt.Fprintln(stderr, "falha: fonte vazia (nenhum aviso ou nenhuma release)")
		return advisory.ExitError
	}

	rep := advisory.Assess(pins, refs, advs, rels, advisory.Options{Now: now, SupportedLines: *lines, Triaged: triaged})
	writeReport(stdout, rep, pins, now, len(advs), len(rels))

	if *patchOut != "" && rep.Target != nil {
		digests := map[string]string{}
		resolved := *resolve
		if *resolve {
			for _, p := range pins {
				nt := advisory.NewTag(p.Tag, *rep.Target)
				d, err := client.ResolveDigest(ctx, nt)
				if err != nil {
					// The advisory still has to reach a human: the patch goes out unresolved, and the format gate
					// refuses it until the digest is filled in.
					_, _ = fmt.Fprintf(stderr, "aviso: digest de %s não resolvido: %v\n", nt, err)
					resolved = false
					continue
				}
				digests[nt] = d
			}
		}
		changes, err := advisory.PlanPatch(pins, *rep.Target, files, digests)
		if err == nil {
			var diff string
			if diff, err = advisory.UnifiedDiff(changes); err == nil {
				err = os.WriteFile(filepath.Clean(*patchOut), []byte(diff), 0o600)
			}
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "falha: patch: %v\n", err)
			return advisory.ExitError
		}
		state := "com digest resolvido"
		if !resolved {
			state = "sem digest (resolva antes de revisar: -resolve ou pin-digests.sh)"
		}
		_, _ = fmt.Fprintf(stdout, "patch: %s, %d arquivo(s), %s; não foi aplicado\n", *patchOut, len(changes), state)
	}
	return rep.Exit()
}

func writeReport(w io.Writer, rep advisory.Report, pins []advisory.Pin, now time.Time, nAdv, nRel int) {
	var vs []string
	for _, v := range rep.Versions {
		vs = append(vs, v.String())
	}
	var ps []string
	for _, p := range pins {
		ps = append(ps, p.Name+"="+p.Tag)
	}
	sort.Strings(ps)
	_, _ = fmt.Fprintf(w, "Envoy fixado: %s (%s); %d avisos e %d releases lidos; avaliado em %s\n",
		strings.Join(vs, ", "), strings.Join(ps, " "), nAdv, nRel, now.Format(time.RFC3339))
	if rep.Silenced > 0 {
		_, _ = fmt.Fprintf(w, "%d aviso(s) sem dado para decidir já triados em %s\n", rep.Silenced, advisory.TriageFile)
	}
	writeFindings(w, rep)
}

func writeFindings(w io.Writer, rep advisory.Report) {
	if len(rep.Findings) == 0 {
		_, _ = fmt.Fprintln(w, "nada pendente para as versões fixadas")
	}
	for _, f := range rep.Findings {
		label := map[advisory.Kind]string{
			advisory.KindAdvisory:        "AVISO",
			advisory.KindSecurityRelease: "RELEASE DE SEGURANÇA NA LINHA",
			advisory.KindUnknown:         "TRIAGEM (aviso sem dado para decidir)",
			advisory.KindOtherLines:      "TRIAGEM (correção só em outras linhas)",
			advisory.KindUnsupported:     "TRIAGEM (linha fora de suporte)",
			advisory.KindDrift:           "TRIAGEM (referência fora do lock)",
		}[f.Kind]
		_, _ = fmt.Fprintf(w, "- %s %s: %s", label, f.ID, f.Summary)
		if f.CVE != "" {
			_, _ = fmt.Fprintf(w, " [%s]", f.CVE)
		}
		_, _ = fmt.Fprintf(w, "\n  versão %s, severidade %s", f.Version, f.Severity)
		if f.FixedIn != nil {
			_, _ = fmt.Fprintf(w, ", corrigida na linha em %s", f.FixedIn)
		} else if f.Kind == advisory.KindAdvisory {
			_, _ = fmt.Fprint(w, ", sem correção na mesma linha")
		}
		if !f.Deadline.IsZero() {
			status := "no prazo"
			if f.Overdue {
				status = "PRAZO VENCIDO"
			}
			_, _ = fmt.Fprintf(w, ", prazo %s (%s)", f.Deadline.Format(time.RFC3339), status)
		}
		if len(f.Releases) > 0 {
			_, _ = fmt.Fprintf(w, ", releases: %s", strings.Join(f.Releases, " "))
		}
		if f.URL != "" {
			_, _ = fmt.Fprintf(w, "\n  %s", f.URL)
		}
		_, _ = fmt.Fprintln(w)
	}
	if rep.Target != nil {
		_, _ = fmt.Fprintf(w, "versão mínima que resolve tudo acima: %s\n", rep.Target)
	}
}
