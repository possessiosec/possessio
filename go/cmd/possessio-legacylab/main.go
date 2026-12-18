// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-legacylab é o cliente do laboratório de aplicações legadas (deploy/lab/legacy). Ele faz o
// papel do aplicativo: pega tokens no IdP, matricula aparelhos no possessio-enroll e chama duas aplicações
// legadas, sem alteração de código, pela borda (Envoy + possessio-gate). Depois faz o papel do atacante com o que
// ele conseguiria roubar (token, cookie de sessão, prova capturada) e mede quanto tempo a revogação leva para
// valer. Só para laboratório: senhas fixas, CA local.
//
//	possessio-legacylab pki    -dir DIR   gera a CA de aparelhos, a CA de TLS e o certificado do servidor
//	possessio-legacylab config -dir DIR   escreve o possessio-gate.json com dono e prazo de hoje
//	possessio-legacylab idp               cria o escopo de matrícula no IdP
//	possessio-legacylab run    -dir DIR -out results.json
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/server"
)

var b64u = base64.RawURLEncoding

func die(msg string, err error) {
	fmt.Fprintf(os.Stderr, "possessio-legacylab: %s: %v\n", msg, err)
	os.Exit(2)
}

func must[T any](v T, err error) T {
	if err != nil {
		die("falha", err)
	}
	return v
}

func p256() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) }

func coord(n *big.Int) string { b := make([]byte, 32); n.FillBytes(b); return b64u.EncodeToString(b) }

func jwkOf(k *ecdsa.PrivateKey) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "x": coord(k.X), "y": coord(k.Y)}
}

func jws(k *ecdsa.PrivateKey, header, payload map[string]any) string {
	h, p := must(json.Marshal(header)), must(json.Marshal(payload))
	in := b64u.EncodeToString(h) + "." + b64u.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		die("assinatura", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64u.EncodeToString(sig)
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand não falha nas plataformas suportadas
	return b64u.EncodeToString(b)
}

// proof monta uma prova DPoP (RFC 9449) para o método e a URL, ligada ao token quando há um.
func proof(k *ecdsa.PrivateKey, method, htu, token string) string {
	c := map[string]any{"jti": randomID(), "htm": method, "htu": htu, "iat": time.Now().Unix()}
	if token != "" {
		c["ath"] = server.Ath(token)
	}
	return jws(k, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwkOf(k)}, c)
}

// ---- pki ----

// Endereços fixos do laboratório, os mesmos de deploy/lab/legacy/compose.yaml. O cliente só fala com eles.
const (
	labIDP      = "http://localhost:8180"
	labRealm    = "lab"
	labClient   = "mobile-app"
	labEdge     = "https://localhost:8443"
	labDirect   = "https://localhost:8444"
	labEnroll   = "https://localhost:9443"
	labOperator = "http://127.0.0.1:9444"
)

// stateDir abre o diretório de estado do laboratório (-dir) como raiz: os nomes lidos e escritos são fixos e nenhum
// acesso sai dele (os.Root recusa .. e links simbólicos para fora). Cria o último nível se faltar.
func stateDir(dir string) *os.Root {
	p := must(filepath.Abs(dir))
	parent := must(os.OpenRoot(filepath.Dir(p)))
	defer func() { _ = parent.Close() }() // a raiz do diretório de estado continua aberta
	if err := parent.Mkdir(filepath.Base(p), 0o750); err != nil && !errors.Is(err, os.ErrExist) {
		die("criar "+dir, err)
	}
	return must(parent.OpenRoot(filepath.Base(p)))
}

func writePEM(r *os.Root, name, typ string, der []byte) {
	// 0644: os contêineres do laboratório rodam com outro usuário e leem os arquivos pelo volume; nada disto sai
	// do laboratório, e run.sh apaga o diretório ao terminar
	if err := r.WriteFile(name, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o644); err != nil {
		die("gravar "+name, err)
	}
}

func serial() *big.Int {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand não falha nas plataformas suportadas
	b[0] = b[0]&0x7f | 0x40
	return new(big.Int).SetBytes(b)
}

func newCA(cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	k := p256()
	ski := sha256.Sum256(elliptic.MarshalCompressed(elliptic.P256(), k.X, k.Y))
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(30 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, SubjectKeyId: ski[:20]}
	der := must(x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k))
	return must(x509.ParseCertificate(der)), k
}

func cmdPKI(dir string) {
	st := stateDir(dir)
	if err := st.Mkdir("pki", 0o750); err != nil && !errors.Is(err, os.ErrExist) {
		die("criar pki", err)
	}
	r := must(st.OpenRoot("pki"))
	dev, devKey := newCA("Possessio LAB device CA (not for production)")
	writePEM(r, "device-ca.pem", "CERTIFICATE", dev.Raw)
	writePEM(r, "device-ca.key", "EC PRIVATE KEY", must(x509.MarshalECPrivateKey(devKey)))
	ca, caKey := newCA("Possessio LAB TLS CA (not for production)")
	writePEM(r, "tls-ca.pem", "CERTIFICATE", ca.Raw)
	k := p256()
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, AuthorityKeyId: ca.SubjectKeyId}
	der := must(x509.CreateCertificate(rand.Reader, t, ca, &k.PublicKey, caKey))
	writePEM(r, "tls.crt", "CERTIFICATE", der)
	writePEM(r, "tls.key", "EC PRIVATE KEY", must(x509.MarshalECPrivateKey(k)))
	fmt.Println("ok: PKI de laboratório em", dir)
}

// ---- config ----

// appSessions diz se a execução liga o dono da sessão da aplicação (S-0070). POSSESSIO_LAB_APP_SESSIONS=off roda sem
// ele, para medir a diferença: o resultado esperado de L1 e K2 muda junto.
func appSessions() bool { return os.Getenv("POSSESSIO_LAB_APP_SESSIONS") != "off" }

func cmdConfig(dir, idpIssuer, jwksURI, origin string) {
	now := time.Now().UTC().Truncate(time.Second)
	at, exp := now.Format(time.RFC3339), now.Add(7*24*time.Hour).Format(time.RFC3339)
	relaxed := func(id, match, mode string) map[string]any {
		return map[string]any{"id": id, "match": match, "backend": id, "require": "dpop", "mode": mode, "owner": "lab@example.com", "setAt": at, "expiresAt": exp}
	}
	modeRoute := func(app, require, mode string) map[string]any {
		r := map[string]any{"id": app + "-" + mode, "match": "/" + mode + "/" + app + "/**", "backend": app, "require": require, "mode": mode}
		if mode != "enforce" {
			r["owner"], r["setAt"], r["expiresAt"] = "lab@example.com", at, exp
		}
		return r
	}
	plain := func(backend string) map[string]any {
		// O gate exige estas três declarações para entregar cabeçalhos simples. No laboratório o salto entre a
		// borda e a aplicação é uma rede privada do Docker, sem mTLS: em produção elas precisam ser verdade.
		return map[string]any{"backend": backend, "trust": "hop-mtls", "probeShowsNoVerify": true, "operatorConfirmed": true,
			"owner": "lab@example.com", "setAt": at, "expiresAt": exp}
	}
	cfg := map[string]any{
		"gate":    map[string]any{"issuer": "https://gate.lab.example.com", "assertionLifetimeSeconds": 30},
		"token":   map[string]any{"issuer": idpIssuer, "audience": "possessio-lab", "jwksUri": jwksURI},
		"dpop":    map[string]any{"maxAgeSeconds": 300, "skewSeconds": 60},
		"callers": []any{map[string]any{"id": "edge-envoy", "edge": true}},
		// o Envoy de referência escreve o XFCC (SANITIZE_SET): fonte xfcc, o adaptador opcional (S-0062)
		"edge":          map[string]any{"certificateSource": "xfcc"},
		"defaultOrigin": origin,
		"routes": []any{
			// aplicação 1: toda rota exige a prova, o aparelho cadastrado e o certificado dele
			map[string]any{"id": "dvwa", "match": "/dvwa/**", "backend": "dvwa", "require": "dpop+device+mtls", "mode": "enforce"},
			// aplicação 2: em migração. monitor com dono e prazo: quem ainda não tem aparelho passa só com o token
			relaxed("gitea", "/gitea/**", "monitor"),
			// matriz de migração: as mesmas duas aplicações em cada modo, cada uma com a exigência que tem acima
			modeRoute("dvwa", "dpop+device+mtls", "off"), modeRoute("dvwa", "dpop+device+mtls", "monitor"), modeRoute("dvwa", "dpop+device+mtls", "enforce"),
			modeRoute("gitea", "dpop", "off"), modeRoute("gitea", "dpop", "monitor"), modeRoute("gitea", "dpop", "enforce"),
		},
		"plainHeaders": []any{plain("gitea")},
	}
	if appSessions() {
		// sessão de cada aplicação presa ao usuário que a provou primeiro (S-0070)
		cfg["appSessions"] = map[string]any{"cookies": []any{"PHPSESSID", "i_like_gitea"}}
	}
	raw := must(json.MarshalIndent(cfg, "", "  "))
	if err := stateDir(dir).WriteFile("possessio-gate.json", append(raw, '\n'), 0o644); err != nil { // configuração de laboratório, sem segredo
		die("gravar a configuração do gate", err)
	}
	fmt.Println("ok: configuração do gate em", dir, "com prazo até", exp)
}

// ---- cliente HTTP ----

type lab struct {
	idp, clientID, edge, enroll string
	state                       *os.Root // diretório de estado; run.sh mantém nele o log de decisão do gate (gate.log)
	registryTTL                 time.Duration
	roots                       *x509.CertPool
	lastDecision                string // campo decision da linha lida pelo último checked: allow, monitor-allow, deny...
}

type response struct {
	status  int
	header  http.Header
	body    []byte
	latency time.Duration
}

func (r response) reason() string {
	var m map[string]any
	if json.Unmarshal(r.body, &m) == nil {
		if s, ok := m["reason"].(string); ok {
			return s
		}
		if s, ok := m["error"].(string); ok {
			return s
		}
	}
	return ""
}

func (l *lab) client(cert *tls.Certificate, jar http.CookieJar) *http.Client {
	tc := &tls.Config{RootCAs: l.roots, MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 15 * time.Second, Jar: jar, Transport: &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func do(c *http.Client, req *http.Request) (response, error) {
	start := time.Now()
	res, err := c.Do(req)
	if err != nil {
		return response{}, err
	}
	defer func() { _ = res.Body.Close() }() // corpo de resposta: nada a perder no fechamento
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	return response{res.StatusCode, res.Header, body, time.Since(start)}, err
}

// token pede um access token no IdP pela concessão de senha. Com key, manda a prova DPoP e o token sai vinculado
// à chave (cnf.jkt); sem key, sai um token ao portador comum, como o de um cliente legado.
func (l *lab) token(user, password string, key *ecdsa.PrivateKey, scope string) (string, error) {
	endpoint := l.idp + "/protocol/openid-connect/token"
	form := url.Values{"grant_type": {"password"}, "client_id": {l.clientID}, "username": {user}, "password": {password}, "scope": {scope}}
	req, _ := http.NewRequest("POST", endpoint, strings.NewReader(form.Encode()))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	if key != nil {
		req.Header.Set("dpop", proof(key, "POST", endpoint, ""))
	}
	r, err := do(&http.Client{Timeout: 15 * time.Second}, req)
	if err != nil {
		return "", err
	}
	var m map[string]any
	_ = json.Unmarshal(r.body, &m)
	tok, _ := m["access_token"].(string)
	if r.status != 200 || tok == "" {
		return "", fmt.Errorf("IdP respondeu %d: %s", r.status, strings.TrimSpace(string(r.body)))
	}
	return tok, nil
}

func claimsOf(token string) map[string]any {
	p := strings.Split(token, ".")
	var m map[string]any
	if len(p) == 3 {
		raw, _ := b64u.DecodeString(p[1])
		_ = json.Unmarshal(raw, &m)
	}
	return m
}

// call é uma chamada pela borda ou ao serviço de matrícula.
type call struct {
	method, url string
	token       string            // vazio: sem Authorization
	scheme      string            // DPoP ou Bearer
	key         *ecdsa.PrivateKey // nil: sem prova
	rawProof    string            // prova pronta (repetição); tem precedência sobre key
	cert        *tls.Certificate
	jar         http.CookieJar
	form        url.Values
	json        any
	raw         []byte // corpo pronto, com ctype
	ctype       string
	header      map[string]string
	chunked     bool // corpo sem content-length: passa do teto da borda e chega ao gate em parte
}

func htuOf(u string) string {
	p := must(url.Parse(u))
	p.RawQuery, p.Fragment = "", ""
	return p.String()
}

func (l *lab) send(c call) (response, string) {
	var body io.Reader
	ctype := ""
	switch {
	case c.form != nil:
		body, ctype = strings.NewReader(c.form.Encode()), "application/x-www-form-urlencoded"
	case c.json != nil:
		body, ctype = bytes.NewReader(must(json.Marshal(c.json))), "application/json"
	case c.raw != nil:
		body, ctype = bytes.NewReader(c.raw), c.ctype
	}
	if c.chunked && body != nil {
		body = struct{ io.Reader }{body}
	}
	req := must(http.NewRequest(c.method, c.url, body))
	if ctype != "" {
		req.Header.Set("content-type", ctype)
	}
	if c.token != "" {
		req.Header.Set("authorization", c.scheme+" "+c.token)
	}
	used := c.rawProof
	if used == "" && c.key != nil {
		used = proof(c.key, c.method, htuOf(c.url), c.token)
	}
	if used != "" {
		req.Header.Set("dpop", used)
	}
	for k, v := range c.header {
		req.Header.Set(k, v)
	}
	r, err := do(l.client(c.cert, c.jar), req)
	if err != nil {
		return response{status: -1, body: []byte(err.Error())}, used
	}
	return r, used
}

// device é um aparelho matriculado: a chave DPoP, o certificado de cliente e o id no cadastro.
type device struct {
	id   string
	dpop *ecdsa.PrivateKey
	cert *tls.Certificate
}

func (l *lab) enrollDevice(token string, dpop *ecdsa.PrivateKey) (*device, response) {
	r, _ := l.send(call{method: "POST", url: l.enroll + "/v1/enroll/challenge", token: token, scheme: "DPoP", key: dpop})
	if r.status != 200 {
		return nil, r
	}
	var ch map[string]any
	_ = json.Unmarshal(r.body, &ch)
	mtls := p256()
	csr := must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{}}, mtls))
	r, _ = l.send(call{method: "POST", url: l.enroll + "/v1/enroll", token: token, scheme: "DPoP", key: dpop,
		json: map[string]any{"challenge": ch["challenge"], "csr": base64.StdEncoding.EncodeToString(csr)}})
	if r.status != 201 {
		return nil, r
	}
	var out map[string]any
	_ = json.Unmarshal(r.body, &out)
	der, _ := base64.StdEncoding.DecodeString(fmt.Sprint(out["certificate"]))
	return &device{id: fmt.Sprint(out["device_id"]), dpop: dpop, cert: &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: mtls}}, r
}

// revoke pede a revogação ao listener do operador. O listener só escuta no loopback do contêiner do serviço; o
// compose do laboratório põe na frente dele um sidecar no mesmo namespace de rede, publicado só em 127.0.0.1.
func (l *lab) revoke(deviceID string) response {
	req, _ := http.NewRequest("POST", labOperator+"/v1/operator/devices/"+url.PathEscape(deviceID)+"/revoke",
		strings.NewReader(`{"actor":"lab-operator","request_id":"`+randomID()+`"}`))
	req.Header.Set("content-type", "application/json")
	return must(do(&http.Client{Timeout: 10 * time.Second}, req))
}

// ---- idp ----

func cmdIDP(admin, password string) {
	const base, realm, clientID = labIDP, labRealm, labClient
	c := &http.Client{Timeout: 15 * time.Second}
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {admin}, "password": {password}}
	req, _ := http.NewRequest("POST", base+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	r := must(do(c, req))
	var m map[string]any
	_ = json.Unmarshal(r.body, &m)
	tok, _ := m["access_token"].(string)
	if tok == "" {
		die("token do administrador do IdP", fmt.Errorf("%d %s", r.status, r.body))
	}
	api := func(method, path string, body any) response {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(must(json.Marshal(body)))
		}
		req, _ := http.NewRequest(method, base+"/admin/realms/"+realm+path, rd)
		req.Header.Set("authorization", "Bearer "+tok)
		req.Header.Set("content-type", "application/json")
		return must(do(c, req))
	}
	find := func(path, field, want string) string {
		var list []map[string]any
		_ = json.Unmarshal(api("GET", path, nil).body, &list)
		for _, x := range list {
			if x[field] == want {
				return fmt.Sprint(x["id"])
			}
		}
		return ""
	}
	const scope = "possessio:enroll"
	if find("/client-scopes", "name", scope) == "" {
		if r := api("POST", "/client-scopes", map[string]any{"name": scope, "protocol": "openid-connect",
			"attributes": map[string]string{"include.in.token.scope": "true", "display.on.consent.screen": "false"}}); r.status != 201 {
			die("criar o escopo", fmt.Errorf("%d %s", r.status, r.body))
		}
	}
	sid, cid := find("/client-scopes", "name", scope), find("/clients?clientId="+url.QueryEscape(clientID), "clientId", clientID)
	if sid == "" || cid == "" {
		die("localizar escopo e cliente", errors.New("não encontrados"))
	}
	if r := api("PUT", "/clients/"+cid+"/optional-client-scopes/"+sid, nil); r.status != 204 {
		die("ligar o escopo ao cliente", fmt.Errorf("%d %s", r.status, r.body))
	}
	fmt.Println("ok: escopo", scope, "disponível para", clientID)
}

// ---- run ----

type check struct {
	ID     string `json:"id"`
	App    string `json:"app"`
	What   string `json:"what"`
	Expect string `json:"expect"`
	Status int    `json:"status"`
	Reason string `json:"reason,omitempty"`
	// GateReason é o motivo que o próprio gate gravou no log de decisão para este pedido (achado pelo x-request-id);
	// WantReason é o motivo que a verificação exige. Sem isso, uma recusa por outro motivo passaria por acerto.
	GateReason string `json:"gate_reason,omitempty"`
	WantReason string `json:"want_gate_reason,omitempty"`
	Pass       bool   `json:"pass"`
	Latency    int64  `json:"latency_ms"`
}

type report struct {
	Matrix   []cell         `json:"matrix,omitempty"`
	At       string         `json:"at"`
	Env      map[string]any `json:"environment,omitempty"`
	lab      *lab
	Checks   []check            `json:"checks"`
	Measures map[string]float64 `json:"measures_ms"`
	Passed   int                `json:"passed"`
	Failed   int                `json:"failed"`
}

func (rep *report) add(id, app, what, expect string, r response, pass bool) bool {
	return rep.addReason(id, app, what, expect, "", "", r, pass)
}

// addReason exige, além de pass, que o gate tenha decidido pelo motivo want. want vazio só registra o motivo.
func (rep *report) addReason(id, app, what, expect, want, got string, r response, pass bool) bool {
	reason := r.reason()
	if r.status == -1 {
		reason = string(r.body)
	}
	if got != want {
		pass = false
	}
	rep.Checks = append(rep.Checks, check{id, app, what, expect, r.status, reason, got, want, pass, r.latency.Milliseconds()})
	if got != "" {
		reason = strings.TrimSpace(reason + " [gate: " + got + "]")
	}
	mark := "ok  "
	if pass {
		rep.Passed++
	} else {
		rep.Failed++
		mark = "FALHOU"
	}
	fmt.Printf("%-6s %-5s %-6s %-74s %d %s\n", mark, id, app, what, r.status, reason)
	return pass
}

func refused(r response) bool { return r.status == 401 || r.status == 403 }

var reasonField = regexp.MustCompile(`"reason":"([^"]*)"`)
var decisionField = regexp.MustCompile(`"decision":"([^"]*)"`)

// decisions devolve as linhas de decisão do log do gate, na ordem. run.sh segue o log do contêiner do gate e o
// grava em gate.log, no diretório de estado.
func (l *lab) decisions() [][]byte {
	out, _ := l.state.ReadFile("gate.log") // ainda sem arquivo: nenhuma decisão
	var ds [][]byte
	for _, line := range bytes.Split(out, []byte("\n")) {
		if bytes.Contains(line, []byte(`"decision":"`)) {
			ds = append(ds, line)
		}
	}
	return ds
}

// checked manda um pedido só pela borda e devolve, com a resposta, o motivo que o gate gravou para ele: a linha
// de decisão que apareceu no log por causa deste pedido ("-" para a decisão sem motivo, que é a de quem passou).
// O cliente do laboratório é o único cliente da borda e manda um pedido por vez.
func (l *lab) checked(one func() response) (response, string) {
	before := len(l.decisions())
	l.lastDecision = ""
	r := one()
	for i := 0; i < 30; i++ {
		if ds := l.decisions(); len(ds) > before {
			if m := decisionField.FindSubmatch(ds[before]); m != nil {
				l.lastDecision = string(m[1])
			}
			if m := reasonField.FindSubmatch(ds[before]); m != nil && len(m[1]) > 0 {
				return r, string(m[1])
			}
			return r, "-"
		}
		time.Sleep(100 * time.Millisecond)
	}
	return r, "?"
}

var userToken = regexp.MustCompile(`name='user_token' value='([0-9a-f]+)'`)

func cmdRun(l *lab, out string, users [2][2]string, env map[string]any) {
	rep := &report{At: time.Now().UTC().Format(time.RFC3339), Env: env, lab: l, Measures: map[string]float64{}}
	const scope = "openid possessio:enroll"
	alice, bob := users[0], users[1]

	// --- matrícula ---
	aliceKey := p256()
	aliceTok := must(l.token(alice[0], alice[1], aliceKey, scope))
	aliceSub := fmt.Sprint(claimsOf(aliceTok)["sub"])
	if cnf, _ := claimsOf(aliceTok)["cnf"].(map[string]any); cnf == nil || cnf["jkt"] == nil {
		die("o IdP não vinculou o token à chave (cnf.jkt ausente)", errors.New("DPoP desligado no IdP?"))
	}
	r, _ := l.send(call{method: "POST", url: l.enroll + "/v1/enroll/challenge", token: must(l.token(alice[0], alice[1], nil, scope)), scheme: "Bearer"})
	rep.add("E1", "enroll", "token ao portador sem prova DPoP não consegue nem o desafio", "401", r, r.status == 401)
	aliceDev, r := l.enrollDevice(aliceTok, aliceKey)
	if !rep.add("E2", "enroll", "matrícula do aparelho da alice (token vinculado, prova, CSR)", "201", r, aliceDev != nil) {
		finish(rep, out)
	}
	stolenKey := p256()
	_, r = l.enrollDevice(must(l.token(alice[0], alice[1], stolenKey, scope)), stolenKey)
	rep.add("E3", "enroll", "segundo aparelho para a alice sem o passo a mais", "403 STEP_UP_REQUIRED", r, r.status == 403 && r.reason() == "STEP_UP_REQUIRED")

	fresh := func() string { return must(l.token(alice[0], alice[1], aliceKey, scope)) }

	// --- aplicação 1: DVWA, sessão própria por cookie, rota enforce com aparelho e certificado ---
	jar := must(cookiejar.New(nil))
	dvwa := func(method, path string, form url.Values) response {
		r, _ := l.send(call{method: method, url: l.edge + "/dvwa/" + path, token: aliceTok, scheme: "DPoP", key: aliceKey, cert: aliceDev.cert, jar: jar, form: form})
		return r
	}
	tokenIn := func(r response) string {
		if m := userToken.FindSubmatch(r.body); m != nil {
			return string(m[1])
		}
		return ""
	}
	r = dvwa("GET", "setup.php", nil)
	rep.add("D1", "dvwa", "página de instalação pela borda, com prova e certificado", "200", r, r.status == 200 && tokenIn(r) != "")
	r = dvwa("POST", "setup.php", url.Values{"create_db": {"Create / Reset Database"}, "user_token": {tokenIn(r)}})
	rep.add("D2", "dvwa", "formulário POST com o token anti-CSRF da própria aplicação", "200 ou 302", r, r.status == 200 || r.status == 302)
	r = dvwa("GET", "login.php", nil)
	r = dvwa("POST", "login.php", url.Values{"username": {"admin"}, "password": {"password"}, "Login": {"Login"}, "user_token": {tokenIn(r)}})
	rep.add("D3", "dvwa", "login da aplicação (usuário e senha dela, cookie de sessão dela)", "302 para index.php", r,
		r.status == 302 && strings.Contains(r.header.Get("location"), "index.php"))
	r = dvwa("GET", "index.php", nil)
	rep.add("D4", "dvwa", "página autenticada com a sessão da aplicação", "200 com a página inicial", r,
		r.status == 200 && bytes.Contains(r.body, []byte("Welcome to Damn Vulnerable Web Application")))

	// o atacante tem o cookie de sessão da aplicação e o access token, mas nenhuma chave
	target := l.edge + "/dvwa/index.php"
	// Cada ataque tem tudo o que o aplicativo legítimo tem, menos um fator, e a verificação exige o motivo que o
	// próprio gate gravou: uma recusa por outro motivo conta como falha.
	attack := func(id, what, want string, c call) response {
		c.method, c.url, c.jar = "GET", target, jar
		r, got := l.checked(func() response { r, _ := l.send(c); return r })
		rep.addReason(id, "dvwa", what, "401 ou 403, motivo "+want, want, got, r, refused(r))
		return r
	}
	attack("A1", "só o cookie de sessão roubado: sem token, sem prova, sem certificado", wantA1, call{})
	attack("A2", "falta só a prova: token apresentado como Bearer, com o certificado", wantA2, call{token: aliceTok, scheme: "Bearer", cert: aliceDev.cert})
	attack("A3", "falta só a chave certa: prova feita por uma chave do atacante, com o certificado", wantA3, call{token: aliceTok, scheme: "DPoP", key: p256(), cert: aliceDev.cert})
	captured, capturedProof := l.send(call{method: "GET", url: target, token: aliceTok, scheme: "DPoP", key: aliceKey, cert: aliceDev.cert, jar: jar})
	rep.add("A4a", "dvwa", "o pedido legítimo cuja prova será capturada passa", "200", captured, captured.status == 200)
	attack("A4", "falta só o ineditismo: a mesma prova reapresentada, com o certificado", wantA4, call{token: aliceTok, scheme: "DPoP", rawProof: capturedProof, cert: aliceDev.cert})
	attack("A5", "falta só o certificado: token e chave DPoP certos", wantA5, call{token: aliceTok, scheme: "DPoP", key: aliceKey})

	// --- aplicação 2: Gitea, identidade recebida da borda por cabeçalho, rota em monitor (migração) ---
	bobBearer := must(l.token(bob[0], bob[1], nil, scope))
	bobSub := fmt.Sprint(claimsOf(bobBearer)["sub"])
	gitea := func(c call, method, path string, body any) response {
		c.method, c.url, c.json = method, l.edge+"/gitea/api/v1/"+path, body
		r, _ := l.send(c)
		return r
	}
	login := func(r response) string {
		var m map[string]any
		_ = json.Unmarshal(r.body, &m)
		s, _ := m["login"].(string)
		return s
	}
	legit := call{token: aliceTok, scheme: "DPoP", key: aliceKey, cert: aliceDev.cert}
	r = gitea(legit, "GET", "user", nil)
	rep.add("G1", "gitea", "a aplicação reconhece a alice pelo cabeçalho que a borda escreve", "200, login = sub da alice", r,
		r.status == 200 && strings.EqualFold(login(r), aliceSub))
	r = gitea(legit, "POST", "user/repos", map[string]any{"name": "posse-" + strings.ToLower(randomID()[:8])})
	rep.add("G2", "gitea", "escrita pela API da aplicação (cria um repositório)", "201", r, r.status == 201)
	forged := legit
	forged.header = map[string]string{"x-possessio-user": "root", "x-possessio-checks": "passed"}
	r = gitea(forged, "GET", "user", nil)
	rep.add("G3", "gitea", "cabeçalho de identidade forjado pelo cliente não chega à aplicação", "200, login continua o da alice", r,
		r.status == 200 && strings.EqualFold(login(r), aliceSub))
	r = gitea(call{header: map[string]string{"x-possessio-user": aliceSub, "x-possessio-checks": "passed"}}, "GET", "user", nil)
	rep.add("G4", "gitea", "só o cabeçalho de identidade forjado, sem token: a identidade não chega à aplicação", "401 da aplicação, sem usuário", r,
		r.status == 401 && login(r) == "")
	r = gitea(call{token: bobBearer, scheme: "Bearer"}, "GET", "user", nil)
	rep.add("G5", "gitea", "bob ainda sem aparelho, cliente legado só com token: passa durante a migração", "200, login = sub do bob", r,
		r.status == 200 && strings.EqualFold(login(r), bobSub))
	aliceBearer := must(l.token(alice[0], alice[1], nil, scope))
	r, got := l.checked(func() response { return gitea(call{token: aliceBearer, scheme: "Bearer"}, "GET", "user", nil) })
	rep.addReason("G6", "gitea", "alice já tem aparelho: token ao portador dela é recusado mesmo em monitor", "401 ou 403, motivo "+wantG6, wantG6, got, r, refused(r))

	// --- matriz: cada função de cada aplicação, em cada modo, com cada tipo de cliente. O bob ainda não tem aparelho.
	mx := &matrix{l: l}
	legacyID := identity{name: "legacy", sub: bobSub, scheme: "Bearer", token: func() string { return must(l.token(bob[0], bob[1], nil, scope)) }}
	conformingID := identity{name: "conforming", sub: aliceSub, scheme: "DPoP", key: aliceKey, cert: aliceDev.cert, token: fresh}
	stolen := func() string { return must(l.token(alice[0], alice[1], nil, scope)) }
	looseKey := p256()
	mx.run([]identity{legacyID, conformingID, {name: "enrolled-bearer", sub: aliceSub, scheme: "Bearer", token: stolen}},
		[]identity{
			{name: "no-token", token: func() string { return "" }},
			{name: "unenrolled-bound", sub: bobSub, scheme: "DPoP", key: looseKey, token: func() string { return must(l.token(bob[0], bob[1], looseKey, scope)) }},
		})
	rep.Matrix = mx.cells
	mx.expect(rep)
	mx.extra(rep, conformingID, legacyID, stolen)
	// a matriz dura mais que a validade de um access token: os tokens usados daqui em diante são novos
	aliceTok, bobBearer, aliceBearer = fresh(), must(l.token(bob[0], bob[1], nil, scope)), must(l.token(alice[0], alice[1], nil, scope))

	// quanto tempo depois da matrícula o token ao portador do bob deixa de valer. O limite é a validade do cache do
	// cadastro no gate mais uma folga: passar disso é regressão, e a verificação falha.
	bound := l.registryTTL + 5*time.Second
	bobKey := p256()
	// pior caso: o gate acabou de guardar "sem aparelho" para o bob, e a matrícula vem logo depois
	primed := gitea(call{token: bobBearer, scheme: "Bearer"}, "GET", "user", nil)
	rep.add("M0", "gitea", "antes da matrícula o token ao portador do bob passa (e o gate guarda a resposta do cadastro)", "200", primed, primed.status == 200)
	bobDev, r := l.enrollDevice(must(l.token(bob[0], bob[1], bobKey, scope)), bobKey)
	if rep.add("E4", "enroll", "matrícula do aparelho do bob", "201", r, bobDev != nil) {
		start := time.Now()
		window := poll(bound+30*time.Second, func() bool { return refused(gitea(call{token: bobBearer, scheme: "Bearer"}, "GET", "user", nil)) })
		rep.Measures["bearer_refused_after_enrollment"] = float64(window.Milliseconds())
		// o motivo vem de um pedido igual, repetido depois da janela
		last, got := l.checked(func() response { return gitea(call{token: bobBearer, scheme: "Bearer"}, "GET", "user", nil) })
		last.latency = time.Since(start)
		rep.addReason("M1", "gitea", "token ao portador do bob recusado depois da matrícula, dentro da validade do cache do cadastro", "recusa em até "+bound.String()+", motivo "+wantG6,
			wantG6, got, last, window >= 0 && window <= bound && refused(last))
		r, got = l.checked(func() response {
			r, _ := l.send(call{method: "GET", url: target, token: aliceTok, scheme: "DPoP", key: aliceKey, cert: bobDev.cert, jar: jar})
			return r
		})
		rep.addReason("A6", "dvwa", "falta só o certificado certo: token e chave da alice com o certificado do aparelho do bob", "401 ou 403, motivo "+wantA6, wantA6, got, r, refused(r))
		// Um usuário conforme (bob, com aparelho) que apresenta o cookie de sessão da alice: sem appSessions a borda não
		// enxerga a sessão da aplicação, e ela atende bob como alice; com ele, a sessão é da alice e bob é recusado.
		bobTok := must(l.token(bob[0], bob[1], bobKey, scope))
		r, got = l.checked(func() response {
			r, _ := l.send(call{method: "GET", url: target, token: bobTok, scheme: "DPoP", key: bobKey, cert: bobDev.cert, jar: jar})
			return r
		})
		if appSessions() {
			const wantL1 = "session.OTHER_SUBJECT"
			rep.addReason("L1", "dvwa", "bob, conforme, com o cookie de sessão da alice: recusado, a sessão é da alice", "403, motivo "+wantL1, wantL1, got, r, refused(r))
		} else {
			rep.add("L1", "limite", "bob, conforme, com o cookie de sessão da alice, sem appSessions: a aplicação atende bob como alice", "200", r,
				r.status == 200 && bytes.Contains(r.body, []byte("Welcome to Damn Vulnerable Web Application")))
		}
	}

	// --- revogação: quanto tempo até a borda recusar o aparelho revogado ---
	aliceTok = fresh()
	r = dvwa("GET", "index.php", nil)
	rep.add("R1", "dvwa", "antes da revogação o aparelho da alice passa", "200", r, r.status == 200)
	r = l.revoke(aliceDev.id)
	if rep.add("R2", "enroll", "operador revoga o aparelho da alice", "200", r, r.status == 200) {
		start := time.Now()
		window := poll(bound+30*time.Second, func() bool { return refused(dvwa("GET", "index.php", nil)) })
		rep.Measures["revocation_effective"] = float64(window.Milliseconds())
		last, got := l.checked(func() response { return dvwa("GET", "index.php", nil) })
		last.latency = time.Since(start)
		rep.addReason("M2", "dvwa", "aparelho revogado recusado pela borda, dentro da validade do cache do cadastro", "recusa em até "+bound.String()+", motivo "+wantM2, wantM2, got, last,
			window >= 0 && window <= bound && refused(last))
		r, got = l.checked(func() response { return gitea(call{token: aliceBearer, scheme: "Bearer"}, "GET", "user", nil) })
		rep.addReason("R3", "gitea", "depois da revogação o token ao portador da alice continua recusado", "401 ou 403, motivo "+wantG6, wantG6, got, r, refused(r))
	}
	finish(rep, out)
}

// Motivos que o gate tem de gravar em cada recusa. Vêm do código do gate (go/gate/gate.go, go/server).
const (
	wantA1 = "proof.MISSING" // sem credencial nenhuma, a primeira coisa que falta é a prova
	wantA2 = "proof.MISSING"
	wantA3 = "binding.JKT_MISMATCH"
	wantA4 = "proof.JTI"
	wantA5 = "cert.MISSING"
	wantA6 = "device.CERTIFICATE_MISMATCH"
	wantG6 = "proof.MISSING" // token ao portador de quem tem aparelho: falta a prova, e o modo relaxado não a dispensa
	wantM2 = "device.REVOKED"
)

// poll repete done a cada 250 ms e devolve quanto tempo levou para ficar verdadeiro; -1 se o prazo acabou.
func poll(limit time.Duration, done func() bool) time.Duration {
	start := time.Now()
	for time.Since(start) < limit {
		if done() {
			return time.Since(start)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return -1
}

func finish(rep *report, out string) {
	raw := must(json.MarshalIndent(rep, "", "  "))
	if out != "" {
		p := must(filepath.Abs(out))
		dir := must(os.OpenRoot(filepath.Dir(p)))
		if err := dir.WriteFile(filepath.Base(p), append(raw, '\n'), 0o644); err != nil { // resultado do laboratório, sem segredo
			die("gravar o resultado", err)
		}
	}
	fmt.Printf("\n%d verificações: %d passaram, %d falharam", rep.Passed+rep.Failed, rep.Passed, rep.Failed)
	for k, v := range rep.Measures {
		fmt.Printf("; %s = %.0f ms", k, v)
	}
	fmt.Println()
	if rep.Failed > 0 {
		os.Exit(1)
	}
	os.Exit(0)
}

func main() {
	if len(os.Args) < 2 {
		die("uso", errors.New("pki | config | idp | run | table"))
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "state", "diretório de estado do laboratório")
	out := fs.String("out", "", "arquivo JSON do resultado")
	in := fs.String("in", "", "resultado gravado (table)")
	registryTTL := fs.Duration("registry-ttl", 30*time.Second, "validade do cache do cadastro no gate; limite das janelas medidas")
	jwks := fs.String("jwks", "http://keycloak:8080/realms/lab/protocol/openid-connect/certs", "JWKS do IdP visto pelo gate")
	_ = fs.Parse(os.Args[2:]) // ExitOnError: Parse não devolve erro
	// Valores fixos do laboratório, os mesmos de deploy/lab/legacy/realm-lab.json e compose.yaml.
	const labAdmin, labAdminPassword = "admin", "lab-admin"
	users := [2][2]string{{"alice", "lab-alice"}, {"bob", "lab-bob"}}
	switch os.Args[1] {
	case "pki":
		cmdPKI(*dir)
	case "config":
		cmdConfig(*dir, labIDP+"/realms/"+labRealm, *jwks, labEdge)
	case "idp":
		cmdIDP(labAdmin, labAdminPassword)
	case "table":
		cmdTable(*in)
	case "run":
		st := stateDir(*dir)
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(must(st.ReadFile("pki/tls-ca.pem"))) {
			die("CA de TLS do laboratório", errors.New("PEM ilegível"))
		}
		// environment.json: commit, versões e imagens, escrito por run.sh; copiado para o resultado
		var env map[string]any
		if raw, err := st.ReadFile("environment.json"); err == nil {
			if err := json.Unmarshal(raw, &env); err != nil {
				die("descrição do ambiente", err)
			}
		}
		cmdRun(&lab{idp: labIDP + "/realms/" + labRealm, clientID: labClient, edge: labEdge, enroll: labEnroll, state: st, registryTTL: *registryTTL, roots: roots},
			*out, users, env)
	default:
		die("uso", errors.New("pki | config | idp | run | table"))
	}
}
