// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build rsyslog

// Teste de integração opcional contra um rsyslog real em Docker (TT-11 e TT-12 contra receptor de terceiro).
// Roda só com a tag e a imagem fixada por digest:
//
//	POSSESSIO_RSYSLOG_IMAGE=rsyslog/syslog_appliance_alpine@sha256:... go test -timeout 5m -tags rsyslog -run Rsyslog ./telemetry/e2e/
package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/secretref"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

func issue(t *testing.T, cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, usage x509.ExtKeyUsage, dns ...string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	parent, signer := tpl, k
	if ca == nil {
		tpl.IsCA, tpl.BasicConstraintsValid = true, true
	} else {
		parent, signer = ca, caKey
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func freeTCP(t *testing.T) int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// rsyslogTLSConf só entra quando a imagem tem o driver lmnsd_gtls.
const rsyslogTLSConf = `global(DefaultNetstreamDriverCAFile="/conf/ca.pem" DefaultNetstreamDriverCertFile="/conf/server.pem" DefaultNetstreamDriverKeyFile="/conf/server.key")
module(load="imtcp")
input(type="imtcp" port="6514" ruleset="tls" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="x509/name" PermittedPeer=["telemetry-1"])
ruleset(name="tls") { action(type="omfile" file="/out/tls-raw.log" template="raw") action(type="omfile" file="/out/tls-parsed.log" template="parsed") }
`

const rsyslogPlainConf = `global(parser.escapeControlCharacterTab="off")
module(load="imudp")
template(name="raw" type="string" string="%rawmsg%\n")
template(name="parsed" type="string" string="pri=%pri% sev=%syslogseverity-text% app=%app-name% msgid=%msgid% sd=%structured-data% msg=%msg%\n")
input(type="imudp" port="514" ruleset="udp")
ruleset(name="udp") { action(type="omfile" file="/out/udp-raw.log" template="raw") }
ruleset(name="tcp") { action(type="omfile" file="/out/tcp-raw.log" template="raw") action(type="omfile" file="/out/tcp-parsed.log" template="parsed") }
`

// rsyslogTCPInput: na imagem sem TLS o imtcp é carregado sem driver.
const rsyslogTCPModule = `module(load="imtcp")
`
const rsyslogTCPInput = `input(type="imtcp" port="1514" ruleset="tcp" StreamDriver.Name="ptcp")
`

func TestRsyslogTLSmTLSTCPUDPAllFormats(t *testing.T) {
	image := os.Getenv("POSSESSIO_RSYSLOG_IMAGE")
	if image == "" {
		t.Skip("POSSESSIO_RSYSLOG_IMAGE não definido (imagem por digest, ou a local de testdata/rsyslog-tls.Dockerfile)")
	}
	dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Minute) // nenhum docker fica pendurado
	defer dcancel()
	dir := t.TempDir()
	conf, out := filepath.Join(dir, "conf"), filepath.Join(dir, "out")
	os.MkdirAll(conf, 0o755)
	os.MkdirAll(out, 0o777)
	os.Chmod(out, 0o777)
	hasTLS := exec.CommandContext(dctx, "docker", "run", "--rm", "--entrypoint", "test", image, "-f", "/usr/lib/rsyslog/lmnsd_gtls.so").Run() == nil
	cfgText := rsyslogPlainConf + rsyslogTCPModule + rsyslogTCPInput
	if hasTLS {
		cfgText = rsyslogPlainConf + rsyslogTLSConf + rsyslogTCPInput
	}
	ca, caKey, caPEM, _ := issue(t, "test-ca", nil, nil, 0)
	_, _, sc, sk := issue(t, "siem.example.com", ca, caKey, x509.ExtKeyUsageServerAuth, "siem.example.com")
	_, _, cc, ck := issue(t, "telemetry-1", ca, caKey, x509.ExtKeyUsageClientAuth)
	_, _, rc, rk := issue(t, "rogue", ca, caKey, x509.ExtKeyUsageClientAuth)
	for n, b := range map[string][]byte{"ca.pem": caPEM, "server.pem": sc, "server.key": sk, "client.pem": cc, "client.key": ck,
		"rogue.pem": rc, "rogue.key": rk, "rsyslog.conf": []byte(cfgText)} {
		os.WriteFile(filepath.Join(conf, n), b, 0o644)
	}
	tlsPort, tcpPort := freeTCP(t), freeTCP(t)
	udp, _ := net.ListenPacket("udp", "127.0.0.1:0")
	udpPort := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	name := fmt.Sprintf("possessio-rsyslog-%d", time.Now().UnixNano())
	args := []string{"run", "-d", "--rm", "--name", name, "-v", conf + ":/conf:ro", "-v", out + ":/out",
		"-p", fmt.Sprintf("127.0.0.1:%d:6514", tlsPort), "-p", fmt.Sprintf("127.0.0.1:%d:1514", tcpPort), "-p", fmt.Sprintf("127.0.0.1:%d:514/udp", udpPort),
		"--entrypoint", "rsyslogd", image, "-n", "-f", "/conf/rsyslog.conf"}
	if b, err := exec.CommandContext(dctx, "docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v\n%s", err, b)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), time.Minute) // o dctx já foi cancelado aqui
		defer ccancel()
		if t.Failed() {
			b, _ := exec.CommandContext(cctx, "docker", "logs", name).CombinedOutput()
			t.Logf("rsyslog:\n%s", b)
		}
		exec.CommandContext(cctx, "docker", "rm", "-f", name).Run()
	})
	time.Sleep(3 * time.Second)

	sec := secretref.Mux{"file": secretref.Files{}}
	ref := func(n string) string { return "file:" + filepath.Join(conf, n) }
	tlsDest := func(id, format, cert, key string) syslog.Destination {
		return syslog.Destination{ID: id, Enabled: true, Transport: "tls", Host: "127.0.0.1", Port: tlsPort, ServerName: "siem.example.com",
			CARef: ref("ca.pem"), ClientCertRef: ref(cert), ClientKeyRef: ref(key), Format: format}
	}
	if !hasTLS {
		t.Log("TLS NÃO testado: a imagem não tem o driver lmnsd_gtls")
	}
	// mTLS recusa o par errado; nome errado do servidor é recusado pelo nosso lado
	if hasTLS {
		if err := syslog.Probe(tlsDest("ok", "json", "client.pem", "client.key"), sec, true, 5*time.Second); err != nil {
			t.Fatalf("handshake com o rsyslog: %v", err)
		}
		bad := tlsDest("bad", "json", "client.pem", "client.key")
		bad.ServerName = "evil.example.com"
		if err := syslog.Probe(bad, sec, true, 5*time.Second); err == nil {
			t.Fatal("nome errado aceito")
		}
	}

	drops := &telemetry.Drops{}
	san, _ := telemetry.NewSanitizer("tenant-a", bytes.Repeat([]byte{5}, 32), "telemetry-1.example.com", drops)
	bus := telemetry.NewBus(telemetry.BusOptions{Sanitizer: san, Drops: drops})
	bus.Start()
	m := syslog.NewManager(bus, syslog.SenderOptions{Secrets: sec, Lab: true, SpoolDir: filepath.Join(dir, "spool"), ProcID: "-"}, nil)
	plain := func(id, f string) syslog.Destination {
		return syslog.Destination{ID: id, Enabled: true, Transport: "tcp", AllowPlaintext: true, Host: "127.0.0.1", Port: tcpPort, Format: f}
	}
	ds := []syslog.Destination{plain("tcp-json", "json"), plain("tcp-cef", "cef"), plain("tcp-leef", "leef"),
		{ID: "udp-cef", Enabled: true, Transport: "udp", AllowPlaintext: true, Host: "127.0.0.1", Port: udpPort, Format: "cef"}}
	if hasTLS {
		ds = append(ds, tlsDest("tls-json", "json", "client.pem", "client.key"), tlsDest("tls-cef", "cef", "client.pem", "client.key"),
			tlsDest("tls-leef", "leef", "client.pem", "client.key"), tlsDest("tls-rogue", "json", "rogue.pem", "rogue.key"))
	}
	if errs := m.Apply(ds); len(errs) > 0 {
		t.Fatal(errs)
	}
	// valores com caracteres que precisam de escape em cada formato, e canários
	bus.Emit(telemetry.Raw{Source: "gate", Type: "gate.decision", Outcome: "deny", Reason: "proof.MISSING",
		Attrs: map[string]any{"route": `pix"]\=|x`, "status": 401, "rid": "r-1", "sub": "CANARY-SUB-123", "authorization": "Bearer CANARY-TOKEN-xyz"}})
	bus.Emit(telemetry.Raw{Source: "gate", Type: "gate.decision", Outcome: "deny", Reason: "proof.MISSING",
		Attrs: map[string]any{"route": "-----BEGIN PRIVATE KEY----- CANARY-PEM"}})
	time.Sleep(3 * time.Second)
	bus.Close()
	m.Close()
	time.Sleep(time.Second)

	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(out, n)); return string(b) }
	tlsRaw, tlsParsed, tcpRaw, tcpParsed, udpRaw := read("tls-raw.log"), read("tls-parsed.log"), read("tcp-raw.log"), read("tcp-parsed.log"), read("udp-raw.log")
	all := tlsRaw + tlsParsed + tcpRaw + tcpParsed + udpRaw
	for _, c := range []string{"CANARY-SUB-123", "CANARY-TOKEN", "CANARY-PEM", "BEGIN PRIVATE KEY"} {
		if strings.Contains(all, c) {
			t.Fatalf("canário %q gravado pelo rsyslog", c)
		}
	}
	check := func(name, raw, parsed string) int {
		lines := strings.Split(strings.TrimSpace(raw), "\n")
		if raw == "" || len(lines) != 6 { // 2 eventos × 3 formatos, um registro cada (contagem de octetos)
			t.Fatalf("%s: %d registros, esperava 6:\n%s", name, len(lines), raw)
		}
		for _, l := range lines {
			if !strings.HasPrefix(l, "<165>1 ") {
				t.Fatalf("%s PRI/versão: %q", name, l)
			}
		}
		for _, want := range []string{`route":"pix\"]\\=|x"`, `possessioRoute=pix"]\\\=|x`, "LEEF:2.0|Possessio|", "\troute=pix\"]\\=|x"} {
			if !strings.Contains(raw, want) {
				t.Fatalf("%s escape no corpo, faltou %q:\n%s", name, want, raw)
			}
		}
		if !strings.Contains(parsed, "pri=165 sev=notice app=possessio-gate msgid=gate.decision sd=[possessio@32473 v=\"1\"") {
			t.Fatalf("%s: o rsyslog não leu os campos do RFC 5424:\n%s", name, parsed)
		}
		if !strings.Contains(parsed, `reason="proof.MISSING"]`) {
			t.Fatalf("%s: structured data incompleto:\n%s", name, parsed)
		}
		return len(lines)
	}
	nTCP := check("TCP", tcpRaw, tcpParsed)
	nTLS := 0
	if hasTLS {
		nTLS = check("TLS", tlsRaw, tlsParsed) // o par rogue foi recusado pelo rsyslog
	}
	nUDP := strings.Count(udpRaw, "CEF:0|Possessio|")
	if nUDP != 2 {
		t.Fatalf("UDP CEF: %d registros:\n%s", nUDP, udpRaw)
	}
	t.Logf("rsyslog: TCP %d registros, TLS %d (driver TLS: %v), UDP %d; descartes %v", nTCP, nTLS, hasTLS, nUDP, drops.Snapshot())
}
