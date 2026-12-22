// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/internal/pqc"
)

// O docker falso do teste de instalação roda este mesmo binário como se fosse a imagem.
func TestMain(m *testing.M) {
	if os.Getenv("POSSESSIO_HISTORY_AS_CLI") == "1" {
		os.Exit(mainCode())
	}
	os.Exit(m.Run())
}

// BK-DH21, BK-DH22, ST-1151: o que o service-setup.sh gera sobe o processo de verdade; um pedido visto pelo gate, pelo
// feed e pela linha da borda do envoy-production.yaml vira uma entrada só, e a trilha confere com a chave pública que a
// console recebe. Só o docker é falso: roda o keygen e o signkey deste binário.
func TestInstallerConfigRuns(t *testing.T) {
	for _, b := range []string{"sh", "openssl"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Fatal("sem " + b)
		}
	}
	root, err := os.OpenRoot("../../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	abs, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tmp, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tmp.Close() })
	for _, d := range []string{"etc", "sec", "data", "bin", "logs"} {
		if err := tmp.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// docker run ... -v DIR:/out --entrypoint /possessio-history IMG cmd args: troca /out pela pasta e roda.
	stub := `#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -v) out=${2%%:*}; shift ;; *@sha256:*) shift; break ;; esac; shift; done
n=$#; i=0
while [ $i -lt $n ]; do a=$1; shift; case "$a" in /out/*) a="$out/${a#/out/}" ;; esac; set -- "$@" "$a"; i=$((i + 1)); done
POSSESSIO_HISTORY_AS_CLI=1 exec '` + self + `' "$@"
`
	if err := tmp.WriteFile("bin/docker", []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Chmod("bin/docker", 0o700); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("sh", "-c", `exec sh "$ROOT/deploy/container/service-setup.sh" ensure history`)
	c.Env = append(os.Environ(), "ROOT="+abs, "PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"), "POSSESSIO_HOST_ROOT=1",
		"POSSESSIO_CONFIG_DIR="+dir+"/etc", "POSSESSIO_SECRETS_DIR="+dir+"/sec", "POSSESSIO_DATA_DIR="+dir+"/data",
		"POSSESSIO_TELEMETRY_OWNER="+strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()),
		"POSSESSIO_TELEMETRY_IMAGE=registry.example.com/possessio/telemetry@sha256:"+strings.Repeat("a", 64))
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	cfg, err := loadConfig(filepath.Join(dir, "etc/history/history.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Os caminhos do contêiner nas pastas do teste.
	cfg.Dir = dir + "/data/history"
	cfg.Keyring, cfg.SigningKey = dir+"/sec/history-keyring", dir+"/sec/history-signing.key"
	cfg.Events, cfg.PollMS, cfg.JoinSeconds = dir+"/data/history-events/events.jsonl", 10, 1
	for _, p := range []*string{&cfg.Inputs.DecisionLog, &cfg.Inputs.GateFeed, &cfg.Inputs.WAF, &cfg.Inputs.Access, &cfg.Inputs.Collector} {
		*p = filepath.Join(dir, "logs", filepath.Base(*p))
		if err := os.WriteFile(*p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A linha da borda sai dos campos que o Envoy de produção declara.
	yaml, err := root.ReadFile("deploy/hardening/mtls/envoy-production.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const rid = "3f2b8c1e-0000-4000-8000-000000000001"
	line := edgeLine(t, string(yaml), map[string]string{"%REQ(X-REQUEST-ID)%": `"` + rid + `"`, "%RESPONSE_CODE%": "200", "%RESPONSE_FLAGS%": `"-"`,
		"%UPSTREAM_HOST%": `"192.0.2.10:80"`, "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%": `"198.51.100.7"`, "%DURATION%": "12", "%BYTES_RECEIVED%": "0",
		"%BYTES_SENT%": "2048", "%DOWNSTREAM_PEER_FINGERPRINT_256%": "null"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ticks := 0
	wrote := make(chan struct{})
	go func() {
		done <- run(ctx, cfg, func() {
			if ticks++; ticks == 2 { // as fontes são seguidas do fim: escreve depois de a leitura começar
				f, err := os.OpenFile(cfg.Inputs.DecisionLog, os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					t.Error(err)
				}
				l := gate.NewJSONDecisionLog(f, 16, "cfg")
				l.Record(gate.DecisionRecord{At: time.Now(), RID: rid, Method: "GET", Route: "app1", Mode: "monitor", Decision: "monitor-allow", Status: 200})
				l.Close()
				feed, err := os.OpenFile(cfg.Inputs.GateFeed, os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					t.Error(err)
				}
				hf := gate.NewHistoryFeed(feed, 16)
				hf.Offer(rid, "/conta/12345", []string{"id"})
				hf.Close()
				if err := os.WriteFile(cfg.Inputs.Access, []byte(line+"\n"), 0o600); err != nil {
					t.Error(err)
				}
				close(wrote)
			}
		})
	}()
	<-wrote
	trail := filepath.Join(cfg.Dir, "trail")
	pem, err := tmp.ReadFile("etc/history/signing.pub.pem")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pqc.ParsePublicPEM(pem)
	if err != nil {
		t.Fatal(err)
	}
	var got []history.Entry
	for i := 0; i < 300 && len(got) == 0; i++ {
		time.Sleep(20 * time.Millisecond)
		lines, _, _ := history.ReadTrail(trail, nil)
		for _, l := range lines {
			if e, err := history.EntryFromLine(l); err == nil {
				got = append(got, e)
			}
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("entradas: %d", len(got))
	}
	e := got[0]
	if e.Path != "/conta/# ?id" || e.LatencyMS != 12 || e.RespSize != "<10K" || !strings.HasPrefix(e.IP, "h1.k") || e.Status != 200 || e.Decision != "monitor-allow" {
		t.Fatalf("entrada: %+v", e)
	}
	if _, rep, err := history.ReadTrail(trail, audit.Keys{cfg.SigningKeyID: pub}); err != nil || rep.BrokenAt != 0 || rep.Checkpoints == 0 {
		t.Fatalf("trilha com a pública da console: %+v %v", rep, err)
	}
}

// edgeLine monta a linha JSON por pedido como o envoy-production.yaml a declara.
func edgeLine(t *testing.T, yaml string, values map[string]string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)json_format:\n(.*?)\n                route_config:`).FindStringSubmatch(yaml)
	if m == nil {
		t.Fatal("envoy-production.yaml sem a linha JSON por pedido")
	}
	var parts []string
	for _, f := range regexp.MustCompile(`(?m)^ +([a-z_]+): "(%[^"]+%)"$`).FindAllStringSubmatch(m[1], -1) {
		v, ok := values[f[2]]
		if !ok {
			t.Fatalf("campo sem valor no teste: %s", f[2])
		}
		parts = append(parts, `"`+f[1]+`":`+v)
	}
	return "{" + strings.Join(parts, ",") + "}"
}
