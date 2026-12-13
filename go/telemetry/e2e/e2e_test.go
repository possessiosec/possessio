// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package e2e junta as peças: fontes reais, barramento, trilha, Manager e um receptor syslog TLS local.
// Docker com rsyslog não foi usado: a imagem não está na máquina e baixar exige aprovação (telemetry-questions.md).
package e2e

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/server"
	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/ingest"
	"possessiosec.com/possessio/go/telemetry/secretref"
	"possessiosec.com/possessio/go/telemetry/source"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

func cert(t *testing.T, cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"siem.example.com"},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	parent, signer := tpl, k
	if ca == nil {
		tpl.IsCA, tpl.BasicConstraintsValid = true, true
	} else {
		parent, signer = ca, caKey
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kd, _ := x509.MarshalECPrivateKey(k)
	return c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

type sink struct {
	mu   sync.Mutex
	msgs []string
}

func (s *sink) all() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.msgs, "\n")
}

func receiver(t *testing.T, srv tls.Certificate) (int, *sink) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srv}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Error(err)
		}
	})
	s := &sink{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() {
					if err := c.Close(); err != nil {
						t.Error(err)
					}
				}()
				r := bufio.NewReader(c)
				for {
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					l, _ := strconv.Atoi(strings.TrimSpace(n))
					b := make([]byte, l)
					if _, err := io.ReadFull(r, b); err != nil {
						return
					}
					s.mu.Lock()
					s.msgs = append(s.msgs, string(b))
					s.mu.Unlock()
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, s
}

var canaries = []string{
	"eyJhbGciOiJFUzI1NiJ9", "QQ-CANARY-1", "CK-CANARY-2", "SUBHASH-CANARY-3", "PW-CANARY-4", "198.51.100.77", "KEY-CANARY-5",
	"CWD-CANARY-6", "203.0.113.88", "10.66.66.66", "GT-CANARY-7", "BEGIN PRIVATE KEY", "JKT-CANARY-8",
}

// TT-05: segredos canário por todas as fontes e todos os formatos não chegam ao SIEM; os eventos chegam;
// o checkpoint da trilha chega como âncora e confere com a trilha local.
func TestCanariesNeverReachTheSIEM(t *testing.T) {
	ca, caKey, caPEM, _ := cert(t, "ca", nil, nil)
	_, _, sc, sk := cert(t, "siem", ca, caKey)
	srv, _ := tls.X509KeyPair(sc, sk)
	port, rx := receiver(t, srv)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	drops := &telemetry.Drops{}
	san, _ := telemetry.NewSanitizer("tenant-a", bytes.Repeat([]byte{9}, 32), "telemetry-1.example.com", drops)
	seed := bytes.Repeat([]byte{3}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	var bus *telemetry.Bus
	trail, err := audit.Open(filepath.Join(dir, "audit"), audit.Options{ID: "tel", Signer: audit.NewEd25519Signer("k1", priv),
		CheckpointEvery: 1000, OnCheckpoint: func(c audit.Checkpoint) {
			bus.Emit(telemetry.Raw{Source: "audit", Type: "audit.checkpoint", Outcome: "info", Reason: "audit.CHECKPOINT",
				Attrs: map[string]any{"trail": c.Trail, "at_seq": c.AtSeq, "at_hash": c.AtHash, "key": c.Key,
					"sig": base64.RawURLEncoding.EncodeToString(c.Sig)}})
		}})
	if err != nil {
		t.Fatal(err)
	}
	bus = telemetry.NewBus(telemetry.BusOptions{Queue: 4096, Sanitizer: san, Drops: drops, Trail: trail})
	bus.Start()
	m := syslog.NewManager(bus, syslog.SenderOptions{Secrets: secretref.Mux{"file": secretref.Files{}}, Lab: true, SpoolDir: dir,
		MinBackoff: 10 * time.Millisecond, ProcID: "-"}, nil)
	var ds []syslog.Destination
	for _, f := range []string{"json", "cef", "leef"} {
		ds = append(ds, syslog.Destination{ID: "siem-" + f, Enabled: true, Transport: "tls", Host: "127.0.0.1", Port: port,
			ServerName: "siem.example.com", CARef: "file:" + caFile, Format: f})
	}
	if errs := m.Apply(ds); len(errs) > 0 {
		t.Fatal(errs)
	}

	// gate real, no processo
	now := time.Unix(1_800_000_000, 0)
	cfg, _ := gate.ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},"token":{"issuer":"https://idp.example.com",
"audience":"api","jwks":{"keys":[]}},"defaultOrigin":"https://api.example.com","routes":[]}`, now, nil)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return now }
	g := gate.NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "g", Priv: k},
		gate.Options{Audit: source.Gate{Emit: bus.Emit}})
	g.Check(&gate.CheckRequest{RequestID: "r1", Method: "GET", RawPath: "/v1/x?canary_q=QQ-CANARY-1", Authority: "api.example.com",
		Headers: map[string][]string{"authorization": {"Bearer eyJhbGciOiJFUzI1NiJ9.eyJjIjoiMSJ9.c2ln"}, "dpop": {"eyJhbGciOiJFUzI1NiJ9.e30.c2ln"},
			"cookie": {"session=CK-CANARY-2"}}})
	source.Guard{Emit: bus.Emit}.Event(guard.Event{Kind: "contract_refused", Application: "app", Path: "/v1/a?tok=GT-CANARY-7"})
	bus.Emit(telemetry.Raw{Source: "gate", Type: "gate.decision", Reason: "proof.MISSING", Attrs: map[string]any{"route": "-----BEGIN PRIVATE KEY-----"}})

	lines := map[ingest.Parser]string{
		&ingest.GateLog{}:   `{"v":1,"seq":1,"ts":"2027-01-15T08:00:00Z","rid":"r2","route":"pix","mode":"enforce","decision":"deny","status":403,"reason":"device.NO_SUBJECT","jkt":"JKT-CANARY-8","sub_hash":"SUBHASH-CANARY-3","prev":"g","hash":"x"}`,
		&ingest.Coraza{}:    `{"transaction":{"id":"tx","client_ip":"198.51.100.77","request":{"method":"POST","uri":"/login?password=PW-CANARY-4","body":"password=PW-CANARY-4"},"response":{"status":403},"producer":{"rule_engine":"On"},"is_interrupted":true},"messages":[{"message":"Matched PW-CANARY-4","data":{"id":942100,"data":"PW-CANARY-4","msg":"PW-CANARY-4","severity":2,"tags":["attack-sqli"]}}]}`,
		&ingest.Tetragon{}:  `{"process_kprobe":{"process":{"binary":"/usr/bin/gate","arguments":"--key=KEY-CANARY-5","cwd":"/CWD-CANARY-6","pod":{"namespace":"possessio","name":"gate-1","pod_labels":{"possessio.component":"gate"}}},"function_name":"tcp_connect","args":[{"sock_arg":{"daddr":"203.0.113.88","dport":4444}}],"policy_name":"possessio-egress"},"node_name":"n1","time":"2027-01-15T08:00:00Z"}`,
		&ingest.Collector{}: `{"result":"accepted","sensor":"web-01","kind":"event","event":"bypass_detected","bypass":[{"remote":"10.66.66.66","port":8080,"source":"connection","count":1}]}`,
	}
	for p, l := range lines {
		rs, err := p.Parse(l)
		if err != nil {
			t.Fatalf("%T: %v", p, err)
		}
		for _, r := range rs {
			bus.Emit(r)
		}
	}
	bus.Emit(telemetry.Raw{Source: "panel", Type: "panel.siem_destination_changed", Outcome: "change", Reason: "panel.CREATE",
		Attrs: map[string]any{"actor": "CN=op1", "destination": "siem-json", "op": "create"}})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && strings.Count(rx.all(), `possessio-panel`) < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	if err := trail.Close(); err != nil {
		t.Fatal(err)
	} // checkpoint → barramento → SIEM
	cp := trail.LastCheckpoint()
	for time.Now().Before(deadline) && strings.Count(rx.all(), "audit.checkpoint") < 9 {
		time.Sleep(10 * time.Millisecond)
	}
	bus.Close()
	m.Close()

	got := rx.all()
	for _, c := range canaries {
		if strings.Contains(got, c) {
			t.Fatalf("canário %q chegou ao SIEM:\n%s", c, got)
		}
	}
	for _, typ := range []string{"gate.decision", "guard.event", "waf.match", "tetragon.process_kprobe", "sensor.bypass_detected",
		"audit.chain_broken", "panel.siem_destination_changed", "audit.checkpoint"} {
		if n := strings.Count(got, " "+typ+" [possessio@"); n < 3 {
			t.Fatalf("%s chegou %d vezes (esperava 3 formatos):\n%s", typ, n, got)
		}
	}
	if !strings.Contains(got, cp.AtHash) {
		t.Fatal("o hash do checkpoint não chegou ao SIEM como âncora")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "audit", "tel-*.log"))
	r := audit.VerifyFiles(audit.Genesis("tel"), files, map[string]ed25519.PublicKey{"k1": priv.Public().(ed25519.PublicKey)})
	if r.BrokenAt != 0 || r.Checkpoints != 1 {
		t.Fatalf("trilha local: %+v", r)
	}
	trailText := ""
	for _, f := range files {
		b, _ := os.ReadFile(filepath.Clean(f))
		trailText += string(b)
	}
	for _, typ := range []string{"tetragon.process_kprobe", "sensor.bypass_detected", "panel.siem_destination_changed", "audit.chain_broken"} {
		if !strings.Contains(trailText, `"type":"`+typ+`"`) {
			t.Fatalf("%s não foi para a trilha", typ)
		}
	}
	for _, c := range canaries {
		if strings.Contains(trailText, c) {
			t.Fatalf("canário %q na trilha local", c)
		}
	}
	if drops.Snapshot()["gate/secret"] == 0 {
		t.Fatalf("o PEM no campo route deveria contar como secret: %v", drops.Snapshot())
	}
}
