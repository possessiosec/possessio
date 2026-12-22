// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/telemetry/panel"
)

// BK-T83: o que o telemetry-setup.sh gera sobe o processo de verdade, e o certificado da console abre a API de gestão
// em nome do operador. Só o docker é falso: devolve a chave que o próprio gen-audit-key criou.
func TestInstallerConfigRuns(t *testing.T) {
	for _, b := range []string{"sh", "bash", "openssl"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Fatal("sem " + b)
		}
	}
	dir := t.TempDir()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(p string) string {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o700); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(dir, p)
	}
	etc, sec, data, bin, mounted := mk("etc"), mk("sec"), mk("data"), mk("bin"), mk("run-secrets")
	var pub bytes.Buffer
	if err := cli([]string{"gen-audit-key", "-out", filepath.Join(dir, "k.pem")}, &pub); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "k.pub", pub.Bytes())
	stub := "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -v ] && out=${2%%:*}; shift; done\ncp '" + dir + "/k.pem' \"$out/audit.key\" && cat '" + dir + "/k.pub'\n"
	in := func(d string) *os.Root {
		r, err := os.OpenRoot(d)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}
	if err := in(bin).WriteFile("docker", []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := in(bin).Chmod("docker", 0o700); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "POSSESSIO_HOST_ROOT=1",
		"POSSESSIO_CONFIG_DIR="+etc, "POSSESSIO_SECRETS_DIR="+sec, "POSSESSIO_DATA_DIR="+data, "POSSESSIO_PKI_DIR="+etc+"/pki",
		"POSSESSIO_TELEMETRY_OWNER="+strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()),
		"POSSESSIO_TELEMETRY_IMAGE=registry.example.com/possessio/telemetry@sha256:"+strings.Repeat("a", 64))
	// Caminhos pelo ambiente: o comando é fixo.
	env = append(env, "ROOT="+root, "ETC="+etc)
	for _, c := range []*exec.Cmd{exec.Command("bash", "-c", `exec bash "$ROOT/deploy/hardening/mtls/lab-ca.sh" "$ETC/ca" gate`),
		exec.Command("sh", "-c", `exec sh "$ROOT/deploy/container/telemetry-setup.sh" ensure`)} {
		c.Env = env
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", c.Args, err, b)
		}
	}

	// Monta em /run/secrets o que o compose monta: nome do segredo -> arquivo.
	compose, err := in(root).ReadFile("deploy/hardening/compose/compose.production.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^  ((?:telemetry|siem)-[a-z-]+): \{ file: "\$\{[^}]*\}/([^"]+)" \}`).FindAllStringSubmatch(string(compose), -1) {
		b, err := in(sec).ReadFile(filepath.Base(m[2]))
		if err != nil {
			t.Fatal(err)
		}
		if err := in(mounted).WriteFile(m[1], b, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	old := secretsDir
	secretsDir = mounted
	t.Cleanup(func() { secretsDir = old })

	c, err := loadConfig(filepath.Join(etc, "telemetry.json"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Lab || len(c.Panel.AllowedHosts) != 0 || c.Audit.KeyID == "audit-1" {
		t.Fatalf("telemetry.json: %+v", c)
	}
	for _, p := range []*string{&c.Audit.Dir, &c.Store, &c.SpoolDir} {
		*p = strings.Replace(*p, "/var/lib/possessio-telemetry", data+"/telemetry", 1)
	}
	c.Panel.Listen, c.PollMS = freePort(t), 20
	c.Inputs.GateLog, c.Inputs.WAF, c.Inputs.Collector, c.Inputs.Tetragon = "", "", "", ""
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, c) }()

	ca, err1 := in(etc).ReadFile("pki/console/ca.crt")
	pair, err2 := tls.LoadX509KeyPair(filepath.Join(etc, "pki/console/console.crt"), filepath.Join(sec, "console-telemetry.key"))
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13,
		RootCAs: pool, Certificates: []tls.Certificate{pair}, ServerName: "telemetry"}}}
	post := func(body string) (int, string) {
		var last error
		for i := 0; i < 100; i++ {
			req, _ := http.NewRequest(http.MethodPost, "https://"+c.Panel.Listen+"/v1/siem/destinations", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(panel.DelegatedActorHeader, "operator-1")
			resp, err := hc.Do(req)
			if err != nil {
				last = err
				time.Sleep(20 * time.Millisecond)
				continue
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode, string(b)
		}
		t.Fatal(last)
		return 0, ""
	}
	// ST-1140: a console não alcança as chaves da própria telemetria por um destino.
	if code, b := post(`{"id":"x","enabled":true,"transport":"tls","host":"siem.example.com","port":6514,"format":"json","client_key_ref":"secret:telemetry-audit-key"}`); code < 400 || !strings.Contains(b, "siem.SECRET_REF") {
		t.Fatalf("destino com a chave da trilha: %d %s", code, b)
	}
	if code, b := post(`{"id":"siem1","enabled":false,"transport":"tls","host":"siem.example.com","port":6514,"format":"json","ca_ref":"secret:siem-ca"}`); code != http.StatusCreated {
		t.Fatalf("criar destino: %d %s", code, b)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cli([]string{"verify-audit", "-dir", c.Audit.Dir, "-id", c.Audit.ID, "-require-hybrid", "-key", c.Audit.KeyID + "=" + etc + "/telemetry/audit.pub.pem"}, &out); err != nil {
		t.Fatalf("verify-audit: %v\n%s", err, out.String())
	}
	trail, _ := filepath.Glob(filepath.Join(c.Audit.Dir, "*.log"))
	all := ""
	for _, p := range trail {
		b, _ := os.ReadFile(filepath.Clean(p))
		all += string(b)
	}
	if !strings.Contains(all, "operator-1") || !strings.Contains(all, "console") {
		t.Fatalf("trilha sem o operador:\n%s", all)
	}
}
