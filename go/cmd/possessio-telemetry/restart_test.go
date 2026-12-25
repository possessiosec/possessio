// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// BK-T85, ST-1144: com o processo inteiro, cada decisão do gate chega uma vez ao SIEM, também depois de um reinício e
// de uma rotação do log com a telemetria parada.
func TestRestartSendsEachEventOnce(t *testing.T) {
	dir := t.TempDir()
	ca, caKey, caPEM, _ := pemCert(t, "ca", nil, nil, false)
	_, _, srvCert, srvKey := pemCert(t, "telemetry", ca, caKey, true)
	if err := cli([]string{"gen-audit-key", "-out", filepath.Join(dir, "audit.key")}, io.Discard); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var mu sync.Mutex
	var got bytes.Buffer
	var readers sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			readers.Add(1)
			go func() {
				defer readers.Done()
				b := make([]byte, 4096)
				for {
					n, err := c.Read(b)
					mu.Lock()
					got.Write(b[:n])
					mu.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	write(t, dir, "siem.json", []byte(`{"destinations":[{"id":"siem1","enabled":true,"transport":"tcp","allow_plaintext":true,"host":"127.0.0.1","port":`+
		strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)+`,"format":"json","version":1}]}`))
	gate := filepath.Join(dir, "decisions.log")
	line := func(n int) string {
		return `{"v":1,"seq":` + strconv.Itoa(n) + `,"ts":"2027-01-15T08:00:00Z","decision":"deny","status":401,"reason":"proof.MISSING","rid":"rid-` + strconv.Itoa(n) + `","prev":"p","hash":"p"}` + "\n"
	}
	// O gate só acrescenta ao log. Reescrever o arquivo inteiro com a telemetria rodando passa por um instante em que
	// ele está vazio: o seguidor vê truncamento, volta ao começo e manda de novo, certo para um log de fato truncado.
	appendLine := func(n int) {
		t.Helper()
		f, err := os.OpenFile(filepath.Clean(gate), os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(line(n)); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	ready := make(chan struct{}, 8)
	followed = func() { ready <- struct{}{} }
	defer func() { followed = func() {} }()
	cfg := `{"tenant":"tenant-a","host":"h","lab":true,"pseudonym_key_ref":"file:` + write(t, dir, "p.key", bytes.Repeat([]byte("k"), 32)) + `",
"audit":{"dir":"` + dir + `/audit","id":"tel","key_id":"k1","signing_key_ref":"file:` + dir + `/audit.key"},
"store":"` + dir + `/siem.json","spool_dir":"` + dir + `/spool",
"panel":{"listen":"127.0.0.1:0","cert_ref":"file:` + write(t, dir, "s.pem", srvCert) + `","key_ref":"file:` + write(t, dir, "s.key", srvKey) + `","client_ca_ref":"file:` + write(t, dir, "ca.pem", caPEM) + `"},
"inputs":{"gate_log":"` + gate + `"},"poll_ms":10}`
	c, err := loadConfig(write(t, dir, "telemetry.json", []byte(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	session := func(last string) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- run(ctx, c) }()
		<-ready
		for i := 0; ; i++ {
			mu.Lock()
			ok := strings.Contains(got.String(), `"`+last+`"`)
			mu.Unlock()
			if ok {
				break
			}
			if i > 500 {
				t.Fatalf("%s não chegou", last)
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	write(t, dir, "decisions.log", []byte(line(1)+line(2)))
	session("rid-2")
	appendLine(3)
	session("rid-3")
	appendLine(4)
	if err := os.Rename(gate, gate+".1"); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "decisions.log", []byte(line(5)+line(6)))
	session("rid-6")
	// Arquivo de posições ilegível (queda de energia): segue do fim, nada vai de novo.
	write(t, dir, "cursors.json", []byte("{"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, c) }()
	<-ready // o fim de onde segue já foi marcado: o que vier agora é novo
	appendLine(7)
	for i := 0; ; i++ {
		mu.Lock()
		ok := strings.Contains(got.String(), `"rid-7"`)
		mu.Unlock()
		if ok {
			break
		}
		if i > 500 {
			t.Fatal("rid-7 não chegou")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// run fecha as conexões ao sair: depois que cada leitor viu o fim, tudo o que foi enviado está em got.
	_ = ln.Close()
	closed := make(chan struct{})
	go func() { readers.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("conexão com o SIEM continuou aberta depois de run sair")
	}
	mu.Lock()
	defer mu.Unlock()
	for n := 1; n <= 7; n++ {
		if k := strings.Count(got.String(), `"rid-`+strconv.Itoa(n)+`"`); k != 1 {
			t.Errorf("rid-%d chegou %d vez(es), quero 1", n, k)
		}
	}
}

// BK-T87: o certificado novo vale sem reiniciar; par que não casa, no meio da troca, mantém o que está em uso.
func TestPanelReloadsCertificate(t *testing.T) {
	ca, caKey, caPEM, _ := pemCert(t, "ca", nil, nil, false)
	_, _, c1, k1 := pemCert(t, "telemetry", ca, caKey, true)
	_, _, c2, k2 := pemCert(t, "telemetry", ca, caKey, true)
	cert, key := c1, k1
	p := &panelTLS{load: func() ([]byte, []byte, []byte, error) { return cert, key, caPEM, nil }}
	if ok, err := p.reload(); !ok || err != nil {
		t.Fatal(ok, err)
	}
	first := p.cur.Load()
	if ok, err := p.reload(); ok || err != nil || p.cur.Load() != first {
		t.Fatal("sem mudança não troca", ok, err)
	}
	key = k2
	if ok, err := p.reload(); ok || err == nil || p.cur.Load() != first {
		t.Fatal("par que não casa trocou o certificado em uso", ok, err)
	}
	cert = c2
	if ok, err := p.reload(); !ok || err != nil || p.cur.Load() == first {
		t.Fatal("certificado novo não valeu", ok, err)
	}
}
