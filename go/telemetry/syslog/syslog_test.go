// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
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
	"unicode"
	"unicode/utf8"

	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/secretref"
)

var update = flag.Bool("update", false, "regrava os golden files")

var at = time.Date(2027, 1, 15, 8, 0, 0, 123456789, time.UTC)

func sample() telemetry.Event {
	return telemetry.Event{ID: "AAAAAAAAAAAAAAAAAAAAAA", Tenant: "tenant-a", Source: "gate", Type: "gate.decision", TS: at,
		Severity: telemetry.Notice, Outcome: "deny", Reason: "proof.MISSING", Component: "gate", Host: "gate-1.example.com",
		Attrs: map[string]any{"route": `pix"]\=|x`, "status": int64(401), "mode": "enforce", "sub": "p1:Xq3tS1pJZbqZ4yOq1xQb3A"}}
}

func dest(format string) Destination {
	d := Destination{ID: "d1", Transport: "tls", Host: "siem.example.com", Port: 6514, Format: format}
	d.Defaults()
	return d
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatalf("%v (rode com -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s:\n got %s\nwant %s", name, got, want)
	}
}

// TT-09, TT-10
func TestGoldenFormats(t *testing.T) {
	for _, f := range []string{"json", "cef", "leef", "ocsf"} {
		msg, err := Format(sample(), dest(f), "-")
		if err != nil {
			t.Fatal(err)
		}
		golden(t, "gate-decision."+f+".txt", msg)
	}
	d := dest("json")
	d.BOM = true
	d.Facility = 10
	d.PEN = 99999
	e := sample()
	e.Host = ""
	e.Severity = telemetry.Alert
	msg, _ := Format(e, d, "4242")
	if !bytes.HasPrefix(msg, []byte("<81>1 2027-01-15T08:00:00.123456Z - possessio-gate 4242 gate.decision [possessio@99999 ")) {
		t.Fatalf("cabeçalho: %s", msg)
	}
	if !bytes.Contains(msg, []byte("] \xef\xbb\xbf{")) {
		t.Fatalf("BOM antes do corpo: %q", msg)
	}
}

func TestHeaderFieldsAreSanitizedAndBounded(t *testing.T) {
	e := sample()
	e.Host = strings.Repeat("h", 300)
	msg, _ := Format(e, dest("json"), "p r\no")
	parts := strings.SplitN(string(msg), " ", 7)
	if len(parts[2]) != 255 || parts[4] != "pro" {
		t.Fatalf("hostname %d, procid %q", len(parts[2]), parts[4])
	}
}

// Desfaz o escape de PARAM-VALUE (RFC 5424 §6.3.3).
func unescapeSD(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && strings.IndexByte(`"\]`, s[i+1]) >= 0 {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseSD lê o primeiro SD-ELEMENT e devolve os parâmetros e o resto da mensagem.
func parseSD(t *testing.T, msg string) (map[string]string, string) {
	t.Helper()
	parts := strings.SplitN(msg, " ", 7)
	if len(parts) < 7 || !strings.HasPrefix(parts[6], "[") {
		t.Fatalf("sem SD: %q", msg)
	}
	s := parts[6][1:]
	sp := strings.IndexByte(s, ' ')
	s = s[sp+1:]
	out := map[string]string{}
	for {
		eq := strings.IndexByte(s, '=')
		k := s[:eq]
		s = s[eq+2:]
		var v strings.Builder
		i := 0
		for ; s[i] != '"'; i++ {
			if s[i] == '\\' {
				v.WriteByte(s[i])
				i++
			}
			v.WriteByte(s[i])
		}
		out[k] = unescapeSD(v.String())
		s = s[i+1:]
		if s[0] == ']' {
			return out, s[1:]
		}
		s = s[1:]
	}
}

// parseCEFExt desfaz o escape da extensão CEF.
func parseCEFExt(ext string) map[string]string {
	out := map[string]string{}
	var key, val strings.Builder
	inKey := true
	flush := func() {
		if key.Len() > 0 {
			out[key.String()] = val.String()
		}
		key.Reset()
		val.Reset()
	}
	for i := 0; i < len(ext); i++ {
		c := ext[i]
		switch {
		case inKey && c == '=':
			inKey = false
		case inKey:
			key.WriteByte(c)
		case c == '\\' && i+1 < len(ext):
			i++
			switch ext[i] {
			case 'n':
				val.WriteByte('\n')
			case 'r':
				val.WriteByte('\r')
			default:
				val.WriteByte(ext[i])
			}
		case c == ' ':
			// um espaço seguido de chave= começa outro par
			rest := ext[i+1:]
			if eq := strings.IndexByte(rest, '='); eq > 0 && !strings.ContainsAny(rest[:eq], " \\") {
				flush()
				inKey = true
				continue
			}
			val.WriteByte(c)
		default:
			val.WriteByte(c)
		}
	}
	flush()
	return out
}

func FuzzFormatsKeepOneRecord(f *testing.F) {
	f.Add(`pix"]\=|x`, "proof.MISSING", "gate-1")
	f.Add("a\nb\rc\td", "x.Y", "h")
	f.Add("=\\=", "a.b", "")
	f.Fuzz(func(t *testing.T, val, reason, host string) {
		e := sample()
		e.Attrs = map[string]any{"route": val, "mode": val + " x=y"}
		e.Reason = reason
		e.Host = host
		for _, fm := range []string{"json", "cef", "leef", "ocsf"} {
			msg, err := Format(e, dest(fm), "-")
			if err != nil {
				t.Fatal(err)
			}
			if bytes.ContainsAny(msg, "\n\r") {
				t.Fatalf("%s com quebra de linha: %q", fm, msg)
			}
			sd, body := parseSD(t, string(msg))
			if sd["reason"] != reason && isPrintableASCII(reason) {
				t.Fatalf("SD não volta ao original: %q != %q", sd["reason"], reason)
			}
			body = strings.TrimPrefix(body, " ")
			switch fm {
			case "cef":
				fields := splitUnescaped(body, '|', 7)
				if len(fields) != 8 {
					t.Fatalf("CEF com %d campos de cabeçalho: %q", len(fields), body)
				}
				ext := parseCEFExt(fields[7])
				if !hasControl(val) && ext["possessioRoute"] != val {
					t.Fatalf("CEF não volta: %q != %q (%q)", ext["possessioRoute"], val, fields[7])
				}
			case "ocsf":
				var m map[string]any
				if err := json.Unmarshal([]byte(body), &m); err != nil {
					t.Fatalf("OCSF não é JSON: %v %q", err, body)
				}
				if u, _ := m["unmapped"].(map[string]any); !hasControl(val) && u["route"] != val {
					t.Fatalf("OCSF não volta: %v != %q", u["route"], val)
				}
			case "leef":
				fields := splitUnescaped(body, '|', 6)
				if len(fields) != 7 || fields[5] != "x09" {
					t.Fatalf("LEEF cabeçalho: %q", body)
				}
				for _, kv := range strings.Split(fields[6], "\t") {
					if !strings.Contains(kv, "=") {
						t.Fatalf("LEEF par sem '=': %q em %q", kv, body)
					}
				}
			}
		}
	})
}

// hasControl: controles são trocados por espaço de propósito (o sanitizador já os recusa antes).
func hasControl(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func splitUnescaped(s string, sep byte, n int) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && len(out) < n {
			cur.WriteByte(s[i])
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == sep && len(out) < n {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	return append(out, cur.String())
}

// TT-12, BK-T52, BK-T62
func TestValidateRefusesPlaintextWithoutOptInAndInlineSecrets(t *testing.T) {
	for _, c := range []struct {
		mut  func(*Destination)
		code string
	}{
		{func(d *Destination) { d.Transport = "udp" }, "siem.PLAINTEXT_NOT_ALLOWED"},
		{func(d *Destination) { d.Transport = "tcp" }, "siem.PLAINTEXT_NOT_ALLOWED"},
		{func(d *Destination) { d.Transport = "quic" }, "siem.TRANSPORT"},
		{func(d *Destination) { d.Format = "xml" }, "siem.FORMAT"},
		{func(d *Destination) { d.Host = "" }, "siem.HOST"},
		{func(d *Destination) { d.Host = "a b" }, "siem.HOST"},
		{func(d *Destination) { d.Port = 0 }, "siem.PORT"},
		{func(d *Destination) { d.Facility = 24 }, "siem.FACILITY"},
		{func(d *Destination) { d.CARef = "-----BEGIN CERTIFICATE-----" }, "siem.INLINE_SECRET"},
		{func(d *Destination) { d.ClientKeyRef = "vault:siem#key" }, "siem.CLIENT_CERT"},
		// ST-1140: um destino não alcança os segredos da própria telemetria
		{func(d *Destination) { d.CARef = "secret:telemetry-audit-key" }, "siem.SECRET_REF"},
		{func(d *Destination) { d.CARef = "secret:siem-../telemetry-audit-key" }, "siem.SECRET_REF"},
		{func(d *Destination) { d.MinSeverity = "loud" }, "siem.MIN_SEVERITY"},
		{func(d *Destination) { d.Sources = []string{"gate", "nobody"} }, "siem.SOURCES"},
		{func(d *Destination) { d.ID = "../x" }, "siem.ID"},
	} {
		d := dest("json")
		c.mut(&d)
		ps := d.Validate(true)
		found := false
		for _, p := range ps {
			found = found || p.Code == c.code
		}
		if !found {
			t.Fatalf("esperava %s, veio %v", c.code, ps)
		}
	}
	d := dest("json")
	d.Transport, d.AllowPlaintext, d.MaxMessage = "udp", true, 2048
	if ps := d.Validate(true); len(ps) != 0 {
		t.Fatalf("UDP com opt-in: %v", ps)
	}
	if a := d.Alerts(); len(a) != 1 || a[0] != "plaintext_transport" {
		t.Fatalf("alerta: %v", a)
	}
	ok := dest("json")
	if ps := ok.Validate(true); len(ps) != 0 || len(ok.Alerts()) != 0 {
		t.Fatalf("TLS padrão: %v %v", ps, ok.Alerts())
	}
}

// TT-14, BK-T54, BK-T71
func TestFilters(t *testing.T) {
	d := dest("json")
	e := sample()
	if !d.Accepts(e) {
		t.Fatal("sem filtro aceita tudo")
	}
	dec := sample()
	dec.Source, dec.Type = "deceive", "deceive.mode_change"
	if d.Accepts(dec) {
		t.Fatal("deceive sem ser nomeado")
	}
	d.Sources = []string{"deceive"}
	if !d.Accepts(dec) || d.Accepts(e) {
		t.Fatal("fonte nomeada")
	}
	d = dest("json")
	d.MinSeverity = "warning"
	if d.Accepts(e) {
		t.Fatal("notice abaixo de warning")
	}
	hb := sample()
	hb.Source, hb.Type, hb.Severity = "telemetry", "telemetry.heartbeat", telemetry.Info
	d.Sources = []string{"waf"}
	if !d.Accepts(hb) {
		t.Fatal("heartbeat vai a todo destino (BK-T33)")
	}
	d = dest("json")
	d.Types = []string{"waf.", "tetragon."}
	w := sample()
	w.Source, w.Type = "waf", "waf.match"
	if !d.Accepts(w) || d.Accepts(e) {
		t.Fatal("prefixo de tipo")
	}
}

// --- receptor local (Docker com rsyslog não disponível sem baixar imagem: ver telemetry-questions.md) ---

type pki struct {
	caPEM, srvCert, srvKey, cliCert, cliKey []byte
	pool                                    *x509.CertPool
}

func newCert(t *testing.T, cn string, dns []string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, isCA bool, client bool) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: cn}, DNSNames: dns, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	if isCA {
		tpl.IsCA, tpl.BasicConstraintsValid = true, true
	} else if client {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	parent, signer := tpl, k
	if ca != nil {
		parent, signer = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kd, _ := x509.MarshalECPrivateKey(k)
	return c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

func newPKI(t *testing.T) pki {
	ca, caKey, caPEM, _ := newCert(t, "test-ca", nil, nil, nil, true, false)
	_, _, sc, sk := newCert(t, "siem", []string{"siem.example.com", "localhost"}, ca, caKey, false, false)
	_, _, cc, ck := newCert(t, "telemetry-1", nil, ca, caKey, false, true)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pki{caPEM, sc, sk, cc, ck, pool}
}

type receiver struct {
	ln    net.Listener
	mu    sync.Mutex
	msgs  []string
	peers []string
	errs  int
	// connErrs guarda o erro de leitura ou de Close de cada conexão (o fim normal, io.EOF, não entra):
	// a goroutine da conexão pode passar do fim do teste, então ela não chama t.Error.
	connErrs []error
	closed   bool
}

func (r *receiver) connErr(err error) {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return
	}
	r.mu.Lock()
	r.connErrs = append(r.connErrs, err)
	r.mu.Unlock()
}

// readFrames lê "LEN SP MSG" (RFC 6587 §3.4.1).
func readFrames(r *bufio.Reader, got func(string)) error {
	for {
		n, err := r.ReadString(' ')
		if err != nil {
			return err
		}
		l, err := strconv.Atoi(strings.TrimSuffix(n, " "))
		if err != nil || l <= 0 || l > 1<<20 {
			return fmt.Errorf("frame inválido %q", n)
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(r, b); err != nil {
			return err
		}
		got(string(b))
	}
}

func startReceiver(t *testing.T, addr string, cfg *tls.Config) *receiver {
	t.Helper()
	var ln net.Listener
	var err error
	if cfg != nil {
		ln, err = tls.Listen("tcp", addr, cfg)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	rc := &receiver{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { rc.connErr(c.Close()) }()
				if tc, ok := c.(*tls.Conn); ok {
					if err := tc.Handshake(); err != nil {
						rc.mu.Lock()
						rc.errs++
						rc.mu.Unlock()
						return
					}
					for _, p := range tc.ConnectionState().PeerCertificates {
						rc.mu.Lock()
						rc.peers = append(rc.peers, p.Subject.CommonName)
						rc.mu.Unlock()
					}
				}
				rc.connErr(readFrames(bufio.NewReader(c), func(m string) {
					rc.mu.Lock()
					rc.msgs = append(rc.msgs, m)
					rc.mu.Unlock()
				}))
			}(c)
		}
	}()
	t.Cleanup(func() {
		if err := rc.close(); err != nil {
			t.Error(err)
		}
	})
	return rc
}

func (r *receiver) close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	return r.ln.Close()
}

func (r *receiver) port() int { return r.ln.Addr().(*net.TCPAddr).Port }

func (r *receiver) wait(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		if len(r.msgs) >= n {
			out := append([]string(nil), r.msgs...)
			r.mu.Unlock()
			return out
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Fatalf("esperava %d mensagens, chegaram %d", n, len(r.msgs))
	return nil
}

func writeFile(t *testing.T, dir, name string, b []byte) string {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return "file:" + p
}

func senderFor(t *testing.T, d Destination, drops *telemetry.Drops) *Sender {
	t.Helper()
	s, err := NewSender(d, SenderOptions{Secrets: secretref.Mux{"file": secretref.Files{}}, Lab: true, Drops: drops,
		SpoolDir: t.TempDir(), MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond, ProcID: "-"})
	if err != nil {
		t.Fatal(err)
	}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// TT-11: TLS com CA fixada, nome verificado e certificado de cliente.
func TestTLSPinnedCAAndClientCertificate(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	srv, _ := tls.X509KeyPair(p.srvCert, p.srvKey)
	rc := startReceiver(t, "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srv}, ClientCAs: p.pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12})
	d := Destination{ID: "tls1", Transport: "tls", Host: "127.0.0.1", Port: rc.port(), ServerName: "siem.example.com", Format: "json",
		CARef: writeFile(t, dir, "ca.pem", p.caPEM), ClientCertRef: writeFile(t, dir, "c.pem", p.cliCert), ClientKeyRef: writeFile(t, dir, "k.pem", p.cliKey)}
	d.Defaults()
	s := senderFor(t, d, &telemetry.Drops{})
	s.Offer(sample())
	got := rc.wait(t, 1)
	if !strings.HasPrefix(got[0], "<165>1 2027-01-15T08:00:00.123456Z gate-1.example.com possessio-gate - gate.decision [possessio@32473 ") {
		t.Fatalf("mensagem: %s", got[0])
	}
	rc.mu.Lock()
	peers := strings.Join(rc.peers, ",")
	rc.mu.Unlock()
	if peers != "telemetry-1" {
		t.Fatalf("certificado do cliente: %q", peers)
	}
	if err := Probe(d, secretref.Mux{"file": secretref.Files{}}, true, time.Second); err != nil {
		t.Fatalf("probe: %v", err)
	}
}

func TestTLSRefusesWrongCAAndWrongName(t *testing.T) {
	p := newPKI(t)
	other := newPKI(t)
	dir := t.TempDir()
	srv, _ := tls.X509KeyPair(p.srvCert, p.srvKey)
	rc := startReceiver(t, "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srv}, MinVersion: tls.VersionTLS12})
	sec := secretref.Mux{"file": secretref.Files{}}
	wrongCA := Destination{ID: "x", Transport: "tls", Host: "127.0.0.1", Port: rc.port(), ServerName: "siem.example.com", Format: "json",
		CARef: writeFile(t, dir, "other.pem", other.caPEM)}
	wrongCA.Defaults()
	if err := Probe(wrongCA, sec, true, time.Second); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("CA errada aceita: %v", err)
	}
	wrongName := wrongCA
	wrongName.CARef = writeFile(t, dir, "ca.pem", p.caPEM)
	wrongName.ServerName = "evil.example.com"
	if err := Probe(wrongName, sec, true, time.Second); err == nil {
		t.Fatal("nome errado aceito")
	}
	noPin := wrongName
	noPin.CARef, noPin.ServerName = "", "siem.example.com"
	if err := Probe(noPin, sec, true, time.Second); err == nil {
		t.Fatal("sem CA fixada, a CA de teste não está nas raízes do sistema")
	}
	s := senderFor(t, wrongCA, &telemetry.Drops{})
	s.Offer(sample())
	time.Sleep(200 * time.Millisecond)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.msgs) != 0 {
		t.Fatal("mensagem entregue a servidor não verificado")
	}
}

// TT-13: receptor fora; spool; reconexão; spool primeiro e em ordem.
func TestSpoolWhileDownThenDeliverInOrder(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	} // ninguém escutando
	port := ln.Addr().(*net.TCPAddr).Port
	d := Destination{ID: "tcp1", Transport: "tcp", AllowPlaintext: true, Host: "127.0.0.1", Port: port, Format: "json"}
	d.Defaults()
	drops := &telemetry.Drops{}
	s := senderFor(t, d, drops)
	for i := 0; i < 5; i++ {
		e := sample()
		e.Attrs = map[string]any{"rid": "r" + strconv.Itoa(i)}
		s.Offer(e)
	}
	for end := time.Now().Add(3 * time.Second); s.Stats().Spooled < 5 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if st := s.Stats(); st.Spooled < 5 {
		t.Fatalf("esperava 5 no spool: %+v", st)
	}
	rc := startReceiver(t, addr, nil)
	e := sample()
	e.Attrs = map[string]any{"rid": "r5"}
	s.Offer(e)
	got := rc.wait(t, 6)
	for i, m := range got[:6] {
		if !strings.Contains(m, `"rid":"r`+strconv.Itoa(i)+`"`) {
			t.Fatalf("fora de ordem na %d: %s", i, m)
		}
	}
}

func TestSpoolFullCountsLoss(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	d := Destination{ID: "tcp2", Transport: "tcp", AllowPlaintext: true, Host: "127.0.0.1", Port: port, Format: "json", SpoolBytes: 4096}
	d.Defaults()
	drops := &telemetry.Drops{}
	s := senderFor(t, d, drops)
	for i := 0; i < 200; i++ {
		s.Offer(sample())
	}
	time.Sleep(300 * time.Millisecond)
	if drops.Snapshot()["tcp2/spool_full"] == 0 {
		t.Fatalf("perda no spool não contada: %v", drops.Snapshot())
	}
}

// TT-12: UDP corta no limite e conta.
func TestUDPTruncatesAndCounts(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer func() {
		if err := pc.Close(); err != nil {
			t.Error(err)
		}
	}()
	d := Destination{ID: "udp1", Transport: "udp", AllowPlaintext: true, Host: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port,
		Format: "json", MaxMessage: 480}
	d.Defaults()
	drops := &telemetry.Drops{}
	s := senderFor(t, d, drops)
	e := sample()
	e.Attrs = map[string]any{"route": strings.Repeat("r", 250), "mode": strings.Repeat("m", 250)}
	s.Offer(e)
	if err := pc.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != 480 || !strings.HasPrefix(string(buf[:n]), "<165>1 ") {
		t.Fatalf("datagrama de %d bytes: %q", n, buf[:n])
	}
	time.Sleep(20 * time.Millisecond)
	if drops.Snapshot()["udp1/truncated"] != 1 {
		t.Fatalf("corte não contado: %v", drops.Snapshot())
	}
}

func TestOfferNeverBlocksWhenQueueFull(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	d := Destination{ID: "q", Transport: "tcp", AllowPlaintext: true, Host: "127.0.0.1", Port: port, Format: "json", QueueSize: 4, SpoolBytes: 1}
	d.Defaults()
	drops := &telemetry.Drops{}
	s := senderFor(t, d, drops)
	t0 := time.Now()
	for i := 0; i < 5000; i++ {
		s.Offer(sample())
	}
	if time.Since(t0) > 300*time.Millisecond {
		t.Fatalf("Offer bloqueou: %v", time.Since(t0))
	}
}

// BK-T82: o destino usa os segredos siem-* do contêiner também fora do laboratório.
func TestValidateAcceptsContainerSecretsForDestinations(t *testing.T) {
	d := dest("json")
	d.Transport, d.AllowPlaintext = "tls", false
	d.CARef, d.ClientCertRef, d.ClientKeyRef = "secret:siem-ca", "secret:siem-client-cert", "secret:siem-client-key"
	if ps := d.Validate(false); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
}
