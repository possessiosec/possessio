// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

// Runner dos casos neutros de spec/contract/reonboard-cases.json (OT-01..OT-46). Faz o papel do navegador,
// do autenticador, da aplicação legada, do diretório e do relay.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

type contractFile struct {
	Config struct {
		AppName, OfficialAddress, RPID, LoginPath, LogoutPath, SessionCookie string
		Origins, PublicPaths                                                 []string
		LoginField                                                           struct {
			Name       string
			Fold, Trim bool
		}
		MinDelayMs int
	}
	Fixture struct {
		Now      int64
		Source   string
		Accounts []struct {
			Login, Password, Email, PreviousEmail string
			HighValue                             bool
			ChangedAt                             int64
		}
		Browsers       map[string]*string
		Authenticators map[string]struct{ D string }
	}
	Cases []struct {
		ID, Description string
		Rules           []string
		Steps           []map[string]any
	}
}

// ---- dublês ----

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time                           { return c.t }
func (c *fakeClock) Sleep(_ context.Context, d time.Duration) { c.t = c.t.Add(d) }

type account struct {
	login, password string
	entry           DirEntry
}

type legacyApp struct {
	accounts map[string]*account
	sessions map[string]string // cookie → login
	ended    int
	cookie   string
	n        int
	calls    int
}

func (a *legacyApp) Do(_ context.Context, r Request) (Response, error) {
	a.calls++
	h := http.Header{}
	switch {
	case r.Path == "/login" && r.Method == http.MethodPost:
		v, _ := url.ParseQuery(string(r.Body))
		acc := a.accounts[strings.ToLower(strings.TrimSpace(v.Get("username")))]
		if acc == nil || v.Get("password") != acc.password || len(v["username"]) != 1 {
			return Response{Status: 200, Header: h, Body: []byte("login failed")}, nil
		}
		a.n++
		c := fmt.Sprintf("app-%04d-%x", a.n, sha256.Sum256([]byte(acc.login)))[:24]
		a.sessions[c] = acc.login
		h.Add("Set-Cookie", a.cookie+"="+c+"; Path=/; HttpOnly")
		h.Set("Location", "/home")
		return Response{Status: 302, Header: h}, nil
	case r.Path == "/logout":
		if c, ok := cookie(r.Header, a.cookie); ok {
			if _, live := a.sessions[c]; live {
				delete(a.sessions, c)
				a.ended++
			}
		}
		h.Add("Set-Cookie", a.cookie+"=; Path=/; Max-Age=0")
		return Response{Status: 302, Header: h}, nil
	}
	return Response{Status: 200, Header: h, Body: []byte("ok " + r.Path)}, nil
}

type fakeDirectory struct {
	app  *legacyApp
	down bool
}

func (d *fakeDirectory) Lookup(_ context.Context, login string) (DirEntry, bool, error) {
	if d.down {
		return DirEntry{}, false, errors.New("down")
	}
	acc := d.app.accounts[login]
	if acc == nil {
		return DirEntry{}, false, nil
	}
	return acc.entry, true, nil
}

type fakeRelay struct {
	out  []Message
	down bool
}

func (r *fakeRelay) Send(_ context.Context, m Message) error {
	if r.down {
		return errors.New("down")
	}
	r.out = append(r.out, m)
	return nil
}

type fakeSink struct {
	events []Event
	audit  []string
	alarms []string
}

func (s *fakeSink) Signal(e Event) { s.events = append(s.events, e) }
func (s *fakeSink) Audit(kind string, f map[string]string) {
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	line := kind
	for _, k := range keys {
		line += " " + k + "=" + f[k]
	}
	s.audit = append(s.audit, line)
}
func (s *fakeSink) Alarm(n string) { s.alarms = append(s.alarms, n) }

// ---- navegador e autenticador ----

type browser struct {
	jar      map[string]string
	dbsc     string
	lastCode string
}

type softAuth struct {
	key   *ecdsa.PrivateKey
	id    []byte
	count uint32
}

var codeRe = regexp.MustCompile(`\b[0-9]{8}\b`)

type world struct {
	t       *testing.T
	cf      *contractFile
	eng     *Engine
	app     *legacyApp
	dir     *fakeDirectory
	relay   *fakeRelay
	sink    *fakeSink
	store   *MemoryStore
	clock   *fakeClock
	br      map[string]*browser
	auths   map[string]*softAuth
	saved   map[string]string
	saveB   map[string][]byte
	lastRes Response
	key     []byte
}

func newWorld(t *testing.T, cf *contractFile) *world {
	w := &world{t: t, cf: cf, br: map[string]*browser{}, auths: map[string]*softAuth{}, saved: map[string]string{}, saveB: map[string][]byte{}}
	w.clock = &fakeClock{t: time.Unix(cf.Fixture.Now, 0).UTC()}
	w.app = &legacyApp{accounts: map[string]*account{}, sessions: map[string]string{}, cookie: cf.Config.SessionCookie}
	for _, a := range cf.Fixture.Accounts {
		e := DirEntry{Email: a.Email, PreviousEmail: a.PreviousEmail, HighValue: a.HighValue}
		if a.ChangedAt != 0 {
			e.ChangedAt = time.Unix(a.ChangedAt, 0).UTC()
		}
		w.app.accounts[a.Login] = &account{login: a.Login, password: a.Password, entry: e}
	}
	w.dir, w.relay, w.sink, w.store = &fakeDirectory{app: w.app}, &fakeRelay{}, &fakeSink{}, NewMemoryStore()
	for name, d := range cf.Fixture.Browsers {
		b := &browser{jar: map[string]string{}}
		if d != nil {
			b.dbsc = *d
		}
		w.br[name] = b
	}
	for name, k := range cf.Fixture.Authenticators {
		d, err := base64.RawURLEncoding.DecodeString(k.D)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
		if err != nil {
			t.Fatal(err)
		}
		id := sha256.Sum256([]byte(name))
		w.auths[name] = &softAuth{key: pk, id: id[:]}
	}
	w.key = bytes.Repeat([]byte{0x5a}, 32)
	c := cf.Config
	eng, err := New(Config{AppName: c.AppName, OfficialAddress: c.OfficialAddress, RPID: c.RPID, Origins: c.Origins, LoginPath: c.LoginPath,
		LogoutPath: c.LogoutPath, SessionCookie: c.SessionCookie, LoginField: LoginField{Name: c.LoginField.Name, Fold: c.LoginField.Fold, Trim: c.LoginField.Trim},
		PublicPaths: c.PublicPaths, PseudonymKey: w.key, CodeKey: bytes.Repeat([]byte{0x6b}, 32), MinDelay: time.Duration(c.MinDelayMs) * time.Millisecond},
		Deps{Upstream: w.app, Directory: w.dir, Relay: w.relay, Store: w.store, Clock: w.clock, Sink: w.sink})
	if err != nil {
		t.Fatal(err)
	}
	w.eng = eng
	return w
}

func (w *world) browser(name string) *browser {
	b := w.br[name]
	if b == nil {
		w.t.Fatalf("navegador %q", name)
	}
	return b
}

func (w *world) account(login string) *account {
	a := w.app.accounts[login]
	if a == nil {
		w.t.Fatalf("conta %q", login)
	}
	return a
}

func (w *world) do(bname string, method, path string, body []byte, ctype string, opts map[string]any) Response {
	b := w.browser(bname)
	h := http.Header{}
	var parts []string
	for k, v := range b.jar {
		parts = append(parts, k+"="+v)
	}
	if extra, ok := opts["cookies"].(map[string]any); ok {
		for k, v := range extra {
			parts = append(parts, k+"="+v.(string))
		}
	}
	sort.Strings(parts)
	if len(parts) > 0 {
		h.Set("Cookie", strings.Join(parts, "; "))
	}
	if ctype != "" {
		h.Set("Content-Type", ctype)
	}
	if opts["accept"] == "json" {
		h.Set("Accept", "application/json")
	} else {
		h.Set("Accept", "text/html")
	}
	if hs, ok := opts["headers"].(map[string]any); ok {
		for k, v := range hs {
			h.Set(k, v.(string))
		}
	}
	q, _ := opts["query"].(string)
	mode, _ := opts["mode"].(string)
	device, _ := opts["device"].(bool)
	r := Request{Method: method, Path: path, RawQuery: q, Header: h, Body: body, DBSC: b.dbsc, Device: device, Source: w.cf.Fixture.Source, Mode: Mode(mode)}
	resp := w.eng.Handle(context.Background(), r)
	if resp.Header == nil {
		resp.Header = http.Header{}
	}
	for _, sc := range resp.Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(sc)
		if err != nil {
			continue
		}
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.jar, c.Name)
		} else {
			b.jar[c.Name] = c.Value
		}
	}
	w.lastRes = resp
	return resp
}

func form(kv ...string) []byte {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return []byte(v.Encode())
}

const ctForm = "application/x-www-form-urlencoded"

func (w *world) lastCodeTo(addr string) string {
	for i := len(w.relay.out) - 1; i >= 0; i-- {
		m := w.relay.out[i]
		if m.Kind == "code" && m.To == addr {
			return codeRe.FindString(m.Text)
		}
	}
	return ""
}

func jsonOf(t *testing.T, b []byte) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("JSON %q: %v", b, err)
	}
	return m
}

// ---- cerimônias do autenticador ----

// len16 é um comprimento de 16 bits big-endian.
func len16(n int) []byte {
	if n < 0 || n > 0xffff {
		panic("len16: fora de 16 bits")
	}
	return binary.BigEndian.AppendUint64(nil, uint64(n))[6:]
}

// cborHdr escreve o cabeçalho na forma mais curta (até 16 bits), sem conversão que trunca.
func cborHdr(major byte, n int) []byte {
	if n < 0 || n > 0xffff {
		panic("cborHdr: fora de 16 bits")
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(n))
	switch {
	case n < 24:
		return []byte{major<<5 | b[7]}
	case n < 256:
		return []byte{major<<5 | 24, b[7]}
	default:
		return []byte{major<<5 | 25, b[6], b[7]}
	}
}

func (w *world) cdj(typ string, challenge string) []byte {
	return []byte(`{"type":"` + typ + `","challenge":"` + challenge + `","origin":"` + w.cf.Config.Origins[0] + `","crossOrigin":false}`)
}

func (w *world) register(a *softAuth, challenge string) []byte {
	rp := sha256.Sum256([]byte(w.cf.Config.RPID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, 0x45) // UP | UV | AT
	ad = binary.BigEndian.AppendUint32(ad, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = append(ad, len16(len(a.id))...) // credentialIdLength
	ad = append(ad, a.id...)
	pub, err := a.key.PublicKey.Bytes()
	if err != nil {
		w.t.Fatal(err)
	}
	x, y := pub[1:33], pub[33:]
	cose := append([]byte{0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}, cborHdr(2, 32)...)
	cose = append(cose, x...)
	cose = append(cose, 0x22)
	cose = append(append(cose, cborHdr(2, 32)...), y...)
	ad = append(ad, cose...)
	att := []byte{0xA3}
	att = append(append(att, 0x63), "fmt"...)
	att = append(append(att, 0x64), "none"...)
	att = append(append(att, 0x67), "attStmt"...)
	att = append(att, 0xA0)
	att = append(append(att, 0x68), "authData"...)
	att = append(append(att, cborHdr(2, len(ad))...), ad...)
	b64 := base64.RawURLEncoding.EncodeToString
	return []byte(`{"id":"` + b64(a.id) + `","rawId":"` + b64(a.id) + `","type":"public-key","response":{"clientDataJSON":"` +
		b64(w.cdj("webauthn.create", challenge)) + `","attestationObject":"` + b64(att) + `"}}`)
}

func (w *world) assert(a *softAuth, challenge string) []byte {
	a.count++
	rp := sha256.Sum256([]byte(w.cf.Config.RPID))
	ad := append(append([]byte{}, rp[:]...), 0x05)
	ad = binary.BigEndian.AppendUint32(ad, a.count)
	cdj := w.cdj("webauthn.get", challenge)
	ch := sha256.Sum256(cdj)
	d := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, d[:])
	if err != nil {
		w.t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return []byte(`{"id":"` + b64(a.id) + `","rawId":"` + b64(a.id) + `","type":"public-key","response":{"clientDataJSON":"` +
		b64(cdj) + `","authenticatorData":"` + b64(ad) + `","signature":"` + b64(sig) + `","userHandle":null}}`)
}

// ---- passos ----

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func (w *world) onboardLogin(bname, login, password string, extra map[string]any) Response {
	w.do(bname, "GET", OnboardPrefix, nil, "", nil)
	w.do(bname, "GET", OnboardPrefix+"/start", nil, "", nil)
	kv := []string{"username", login, "password", password}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		kv = append(kv, k, extra[k].(string))
	}
	before := len(w.relay.out)
	resp := w.do(bname, "POST", OnboardPrefix+"/login", form(kv...), ctForm, nil)
	b := w.browser(bname)
	b.lastCode = ""
	for _, m := range w.relay.out[before:] {
		if m.Kind == "code" {
			b.lastCode = codeRe.FindString(m.Text)
		}
	}
	return resp
}

func (w *world) passwordFor(s map[string]any, login string) string {
	if p := str(s, "password"); p != "" {
		return p
	}
	if a := w.app.accounts[login]; a != nil {
		return a.password
	}
	return "x"
}

func (w *world) step(s map[string]any) (got map[string]any, resp *Response) {
	exp, _ := s["expect"].(map[string]any)
	_ = exp
	got = map[string]any{}
	switch op := str(s, "op"); op {
	case "bundle", "posture":
		if op == "bundle" {
			ch := PostureChange{Posture: Posture(str(s, "posture")), Owner: str(s, "owner")}
			if d, ok := s["reviewInDays"].(float64); ok {
				ch.ReviewBy = w.clock.Now().Add(time.Duration(d) * 24 * time.Hour)
			}
			for _, x := range s["signers"].([]any) {
				m := x.(map[string]any)
				ch.Signers = append(ch.Signers, Signer{Role: str(m, "role"), Kid: str(m, "kid")})
			}
			got["ok"] = w.eng.SetPosture(ch) == nil
		}
		got["posture"] = string(w.eng.Posture().posture())
		alarms := []any{}
		for _, a := range w.eng.Alarms() {
			alarms = append(alarms, a)
		}
		got["alarms"] = alarms
	case "policy":
		p := Policy{Kind: Cardinality(str(s, "kind")), Mode: ModeEnforce, DeviceLock: DeviceLock(str(s, "deviceLock")),
			DBSC: DBSCMode(str(s, "dbsc"))}
		if v, ok := s["maxAccounts"].(float64); ok {
			p.MaxAccountsPerPasskey = int(v)
		}
		if v, ok := s["maxPasskeys"].(float64); ok {
			p.MaxPasskeysPerAccount = int(v)
		}
		p.Binding = Binding(str(s, "binding"))
		if v, ok := s["presumeDays"].(float64); ok {
			p.PresumeDays = int(v)
		}
		// liberação humana: sujeito pela passkey (nome do autenticador) e/ou pelo aparelho (nome do navegador)
		for _, x := range listOf(s, "grants") {
			m := x.(map[string]any)
			g := Grant{ID: str(m, "id"), Role: str(m, "role"), Created: w.clock.Now()}
			if v, ok := m["accounts"].(float64); ok {
				g.Accounts = int(v)
			}
			g.Until = g.Created.Add(time.Duration(m["days"].(float64)) * 24 * time.Hour)
			if a := str(m, "authenticator"); a != "" {
				id := sha256.Sum256([]byte(a))
				g.Passkey = HashID("cred", id[:])
			}
			if b := str(m, "browser"); b != "" {
				g.Device = DeviceID("dbsc:" + w.browser(b).dbsc)
			}
			p.Grants = append(p.Grants, g)
		}
		if g, ok := s["group"].([]any); ok {
			p.Groups = map[string]string{}
			for _, l := range g {
				p.Groups[Pseudonym(w.key, l.(string))] = "g"
			}
		}
		var signers []Signer
		for _, x := range s["signers"].([]any) {
			m := x.(map[string]any)
			signers = append(signers, Signer{Role: str(m, "role"), Kid: str(m, "kid")})
		}
		got["ok"] = w.eng.SetPolicy(p, signers) == nil
	case "advance":
		w.clock.t = w.clock.t.Add(time.Duration(s["seconds"].(float64)) * time.Second)
	case "onboardLogin":
		login := str(s, "login")
		start := w.clock.Now()
		extra, _ := s["extraForm"].(map[string]any)
		r := w.onboardLogin(str(s, "browser"), login, w.passwordFor(s, login), extra)
		got["minDelayMs"] = float64(w.clock.Now().Sub(start).Milliseconds())
		resp = &r
	case "onboard":
		bname, login := str(s, "browser"), str(s, "login")
		w.onboardLogin(bname, login, w.passwordFor(s, login), nil)
		b := w.browser(bname)
		if b.lastCode == "" {
			got["result"] = "no_code"
			break
		}
		r := w.do(bname, "POST", OnboardPrefix+"/code", form("code", b.lastCode), ctForm, nil)
		if r.Status != 200 {
			got["result"] = "code_refused"
			break
		}
		opts := jsonOf(w.t, r.Body)["publicKey"].(map[string]any)
		a := w.auths[str(s, "authenticator")]
		r = w.do(bname, "POST", OnboardPrefix+"/register", w.register(a, str(opts, "challenge")), "application/json", nil)
		got["result"] = str(jsonOf(w.t, r.Body), "status")
		if got["result"] == "" {
			got["result"] = str(jsonOf(w.t, r.Body), "error")
		}
	case "code":
		b := w.browser(str(s, "browser"))
		code := b.lastCode
		if c := str(s, "code"); c != "" {
			code = c
		}
		r := w.do(str(s, "browser"), "POST", OnboardPrefix+"/code", form("code", code), ctForm, nil)
		resp = &r
	case "passkey":
		bname := str(s, "browser")
		w.do(bname, "GET", PasskeyPrefix, nil, "", nil)
		r := w.do(bname, "POST", PasskeyPrefix+"/options", nil, "", map[string]any{"accept": "json"})
		if r.Status != 200 {
			resp = &r
			break
		}
		ch := str(jsonOf(w.t, r.Body)["publicKey"].(map[string]any), "challenge")
		delete(w.browser(bname).jar, CookiePK)
		r = w.do(bname, "POST", PasskeyPrefix+"/verify", w.assert(w.auths[str(s, "authenticator")], ch), "application/json", map[string]any{"accept": "json"})
		resp = &r
		_, got["session"] = w.browser(bname).jar[CookiePK]
	case "reverify":
		bname, login := str(s, "browser"), str(s, "login")
		w.do(bname, "POST", PasskeyPrefix+"/reverify", form("username", login), ctForm, map[string]any{"accept": "json"})
		code := w.lastCodeTo(w.account(login).entry.Email)
		r := w.do(bname, "POST", PasskeyPrefix+"/code", form("code", code), ctForm, map[string]any{"accept": "json"})
		resp = &r
		_, got["session"] = w.browser(bname).jar[CookiePK]
	case "link":
		bname, login := str(s, "browser"), str(s, "login")
		r := w.do(bname, "POST", PasskeyPrefix+"/link", form("code", w.lastCodeTo(w.account(login).entry.Email)), ctForm, map[string]any{"accept": "json"})
		resp = &r
	case "login":
		login := str(s, "login")
		r := w.do(str(s, "browser"), "POST", "/login", form("username", login, "password", w.passwordFor(s, login)), ctForm, s)
		resp = &r
	case "request":
		var body []byte
		ct := ""
		if raw := str(s, "raw"); raw != "" {
			body, ct = []byte(raw), ctForm
		}
		r := w.do(str(s, "browser"), str(s, "method"), str(s, "path"), body, ct, s)
		resp = &r
	case "cloneBrowser":
		from := w.browser(str(s, "from"))
		nb := &browser{jar: map[string]string{}, dbsc: str(s, "dbsc"), lastCode: from.lastCode}
		for k, v := range from.jar {
			nb.jar[k] = v
		}
		w.br[str(s, "to")] = nb
	case "copyCookie":
		w.browser(str(s, "to")).jar[str(s, "name")] = w.browser(str(s, "from")).jar[str(s, "name")]
	case "dropCookie":
		delete(w.browser(str(s, "browser")).jar, str(s, "name"))
	case "saveCookie":
		w.saved[str(s, "as")] = w.browser(str(s, "browser")).jar[str(s, "name")]
	case "restoreCookie":
		w.browser(str(s, "browser")).jar[str(s, "name")] = w.saved[str(s, "from")]
	case "setDirectory":
		w.dir.down = s["down"].(bool)
	case "setRelay":
		w.relay.down = s["down"].(bool)
	case "app":
		got["activeSessions"] = float64(len(w.app.sessions))
		got["endedSessions"] = float64(w.app.ended)
	case "signals":
		var l []string
		for _, e := range w.sink.events {
			l = append(l, string(e.Signal))
		}
		got["signals"] = l
	case "alarms":
		got["alarms"] = w.sink.alarms
	case "mail":
		var msgs []Message
		for _, m := range w.relay.out {
			if k := str(s, "kind"); k == "" || m.Kind == k {
				msgs = append(msgs, m)
			}
		}
		if s["last"] == true && len(msgs) > 0 {
			msgs = msgs[len(msgs)-1:]
		}
		got["mail"] = msgs
	case "inspect":
		var b strings.Builder
		b.WriteString(w.store.Dump())
		b.WriteString(w.eng.Dump())
		for _, e := range w.sink.events {
			fmt.Fprintf(&b, "%+v\n", e)
		}
		b.WriteString(strings.Join(w.sink.audit, "\n"))
		b.WriteString(strings.Join(w.sink.alarms, "\n"))
		got["dump"] = b.String()
	default:
		w.t.Fatalf("op desconhecida %q", op)
	}
	return got, resp
}

func listOf(s map[string]any, k string) []any {
	l, _ := s[k].([]any)
	return l
}

func (w *world) check(id string, i int, s map[string]any, got map[string]any, resp *Response) {
	exp, _ := s["expect"].(map[string]any)
	fail := func(format string, a ...any) {
		w.t.Errorf("%s passo %d (%s): %s", id, i+1, str(s, "op"), fmt.Sprintf(format, a...))
	}
	for k, v := range exp {
		switch k {
		case "ok", "posture", "result", "session":
			if got[k] != v {
				fail("%s = %v, esperado %v", k, got[k], v)
			}
		case "alarms":
			if fmt.Sprint(got[k]) != fmt.Sprint(v) {
				fail("alarmes %v, esperado %v", got[k], v)
			}
		case "minDelayMs":
			if got[k].(float64) < v.(float64) {
				fail("atraso %v ms, mínimo %v", got[k], v)
			}
		case "activeSessions", "endedSessions":
			if got[k] != v {
				fail("%s = %v, esperado %v", k, got[k], v)
			}
		case "includes":
			src := got["signals"]
			if src == nil {
				src = got["alarms"]
			}
			have := fmt.Sprint(src)
			for _, x := range v.([]any) {
				if !strings.Contains(have, x.(string)) {
					fail("falta %v em %v", x, have)
				}
			}
		case "count":
			if n := len(got["mail"].([]Message)); float64(n) != v.(float64) {
				fail("%d mensagens, esperado %v", n, v)
			}
		case "to":
			want := map[string]bool{}
			for _, x := range v.([]any) {
				want[x.(string)] = true
			}
			have := map[string]bool{}
			for _, m := range got["mail"].([]Message) {
				have[m.To] = true
			}
			if fmt.Sprint(want) != fmt.Sprint(have) {
				fail("destinos %v, esperado %v", have, want)
			}
		case "noUrl":
			for _, m := range got["mail"].([]Message) {
				if strings.Contains(m.Text, "://") || strings.Contains(m.Subject, "://") || strings.Contains(strings.ToLower(m.Text), "www.") {
					fail("mensagem com URL: %q", m.Text)
				}
			}
		case "absent":
			for _, x := range v.([]any) {
				if strings.Contains(got["dump"].(string), x.(string)) {
					fail("%q em claro no estado guardado", x)
				}
			}
		default:
			if resp == nil {
				fail("esperado %s sem resposta HTTP", k)
				continue
			}
			w.checkResp(k, v, resp, fail)
		}
	}
}

func (w *world) checkResp(k string, v any, r *Response, fail func(string, ...any)) {
	switch k {
	case "status":
		if float64(r.Status) != v.(float64) {
			fail("status %d, esperado %v (corpo %q)", r.Status, v, r.Body)
		}
	case "forwarded":
		if r.Forwarded != v.(bool) {
			fail("encaminhado %v, esperado %v", r.Forwarded, v)
		}
	case "location":
		if r.Header.Get("Location") != v.(string) {
			fail("Location %q, esperado %q", r.Header.Get("Location"), v)
		}
	case "error":
		m := map[string]any{}
		_ = json.Unmarshal(r.Body, &m)
		if m["error"] != v {
			fail("erro %v, esperado %v (corpo %q)", m["error"], v, r.Body)
		}
	case "next":
		m := map[string]any{}
		_ = json.Unmarshal(r.Body, &m)
		if m["next"] != v {
			fail("next %v, esperado %v (corpo %q)", m["next"], v, r.Body)
		}
	case "divert":
		if r.Divert != v.(bool) {
			fail("desvio %v, esperado %v (corpo %q)", r.Divert, v, r.Body)
		}
		if r.Divert && (r.DivertID == "" || r.Forwarded || r.Deferred) {
			fail("desvio sem id ou encaminhado")
		}
	case "registerDBSC":
		if r.RegisterDBSC != v.(bool) {
			fail("registerDBSC %v", r.RegisterDBSC)
		}
	case "endDBSC":
		if r.EndDBSC != v.(bool) {
			fail("endDBSC %v", r.EndDBSC)
		}
	case "appCookie":
		set := false
		for _, sc := range r.Header.Values("Set-Cookie") {
			if c, err := http.ParseSetCookie(sc); err == nil && c.Name == w.cf.Config.SessionCookie && c.Value != "" {
				set = true
			}
		}
		if set != v.(bool) {
			fail("cookie da aplicação %v, esperado %v", set, v)
		}
	case "noSetCookie":
		for _, sc := range r.Header.Values("Set-Cookie") {
			for _, n := range v.([]any) {
				if strings.HasPrefix(sc, n.(string)+"=") {
					fail("Set-Cookie %q chegou ao navegador", sc)
				}
			}
		}
	case "bodyHas":
		for _, n := range v.([]any) {
			if !bytes.Contains(r.Body, []byte(n.(string))) {
				fail("corpo sem %q", n)
			}
		}
	case "bodyLacks":
		for _, n := range v.([]any) {
			if bytes.Contains(r.Body, []byte(n.(string))) {
				fail("corpo tem %q", n)
			}
		}
	case "saveBody":
		w.saveB[v.(string)] = r.Body
	case "bodyIs":
		if !bytes.Equal(w.saveB[v.(string)], r.Body) {
			fail("corpo diferente de %s", v)
		}
	}
}

func TestReonboardContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "contract", "reonboard-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cf contractFile
	if err := json.Unmarshal(raw, &cf); err != nil {
		t.Fatal(err)
	}
	if len(cf.Cases) < 33 {
		t.Fatalf("%d casos", len(cf.Cases))
	}
	for _, c := range cf.Cases {
		t.Run(c.ID, func(t *testing.T) {
			w := newWorld(t, &cf)
			for i, s := range c.Steps {
				got, resp := w.step(s)
				w.check(c.ID, i, s, got, resp)
			}
		})
	}
}
