// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var composeServiceRe = regexp.MustCompile(`^  ([a-z][a-z0-9_-]*):`)

// composeServices separa os blocos de serviço dos compose de produção: nome -> linhas.
func composeServices(t *testing.T) map[string][]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "deploy", "hardening", "compose", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("compose: %v %v", files, err)
	}
	out := map[string][]string{}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			t.Fatal(err)
		}
		in, cur := false, ""
		for _, l := range strings.Split(string(b), "\n") {
			if l != "" && l[0] != ' ' && l[0] != '#' {
				in, cur = strings.HasPrefix(l, "services:"), ""
				continue
			}
			if !in {
				continue
			}
			if m := composeServiceRe.FindStringSubmatch(l); m != nil {
				cur = filepath.Base(f) + "/" + m[1]
			}
			if cur != "" {
				out[cur] = append(out[cur], l)
			}
		}
	}
	return out
}

// ST-1201, BK-DH24: quem tem a chave que assina a trilha da história não monta a pasta de estado da console, onde fica a
// testemunha; a console monta a dela gravável e nunca recebe a chave de assinatura.
func TestHistoryWitnessOutOfSignerReach(t *testing.T) {
	signers, consoles := 0, 0
	for name, lines := range composeServices(t) {
		block := strings.Join(lines, "\n")
		if strings.Contains(block, "history-signing-key") {
			signers++
			if strings.Contains(block, "}/console") || strings.Contains(block, "possessio-console") {
				t.Errorf("%s tem a chave de assinatura da história e monta a pasta da console", name)
			}
		}
		if strings.Contains(block, "/console:/var/lib/possessio-console") {
			consoles++
			if strings.Contains(block, "/console:/var/lib/possessio-console:ro") || strings.Contains(block, "history-signing-key") {
				t.Errorf("%s: pasta de estado só leitura ou com a chave de assinatura da história", name)
			}
		}
	}
	if signers == 0 || consoles == 0 {
		t.Fatalf("compose sem o serviço da história (%d) ou da console (%d)", signers, consoles)
	}
}
