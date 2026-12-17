// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func owning(t *testing.T, mode string) *r4fix {
	t.Helper()
	f := r4(t, mode, false)
	cfg := f.g.cfg.Load()
	cfg.AppSessions = AppSessions{Cookies: []string{"PHPSESSID", "JSESSIONID"}, TTL: time.Hour,
		names: map[string]bool{"phpsessid": true, "jsessionid": true}}
	return f
}

func withCookie(r *CheckRequest, lines ...string) *CheckRequest {
	r.Headers["cookie"] = lines
	return r
}

var appSessionPaths int

func freshPath() string { appSessionPaths++; return "/v1/files/" + strconv.Itoa(appSessionPaths) }

// ST-1090, ST-1091: sem a regra, o cliente conforme com o cookie de outra pessoa passa; com ela, o cookie é de
// quem o usou primeiro com prova.
func TestAppSessionBelongsToItsFirstProvenUser(t *testing.T) {
	const sid = "PHPSESSID=k3v9alice0session0value"
	for _, mode := range allModes {
		f := r4(t, mode, false)
		if d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), sid)); !d.Forward {
			t.Fatalf("%s: dona sem a regra: %+v", mode, d)
		}
		if d := f.g.Check(withCookie(f.own("GET", freshPath()), sid)); !d.Forward {
			t.Fatalf("%s: sem a regra o gate não vê o cookie: %+v", mode, d)
		}
		f = owning(t, mode)
		for range 2 {
			if d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), sid)); !d.Forward {
				t.Fatalf("%s: dona: %+v", mode, d)
			}
		}
		if d := f.g.Check(withCookie(f.own("GET", freshPath()), sid)); d.Forward || d.Reason != "session.OTHER_SUBJECT" || d.Status != 403 {
			t.Errorf("%s: outro usuário com prova: %+v", mode, d)
		}
		d := f.g.Check(withCookie(bare("GET", freshPath()), sid))
		if d.Forward || mode != "enforce" && d.Reason != "session.PROOF_REQUIRED" {
			t.Errorf("%s: cookie sozinho: %+v", mode, d)
		}
		if d := f.g.Check(withCookie(f.own("GET", freshPath()), "PHPSESSID=outra0sessao0do0atacante")); !d.Forward {
			t.Errorf("%s: a sessão do próprio usuário: %+v", mode, d)
		}
	}
}

func TestUnownedAppSessionKeepsTheRelaxedModes(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := owning(t, mode)
		for range 2 { // quem não prova não vira dono
			if d := f.g.Check(withCookie(bare("GET", freshPath()), "PHPSESSID=legado1")); !d.Forward {
				t.Errorf("%s: %+v", mode, d)
			}
		}
		if d := f.g.Check(withCookie(loose(f), "PHPSESSID=legado1")); !d.Forward {
			t.Errorf("%s: pedido relaxado com outra prova: %+v", mode, d)
		}
		if d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), "PHPSESSID=legado1")); !d.Forward {
			t.Errorf("%s: sem dono, o primeiro que prova entra: %+v", mode, d)
		}
	}
}

// ST-1092: grafias que algum backend lê como o mesmo cookie não podem escapar do dono.
func TestAppSessionSpellingsShareOneOwner(t *testing.T) {
	f := owning(t, "enforce")
	if d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), `PHPSESSID=s%3AAb9/x+y=; JSESSIONID=A1B2C3.node1; theme=x`)); !d.Forward {
		t.Fatalf("%+v", d)
	}
	for _, c := range []string{
		`PHPSESSID=s:Ab9/x+y=`, `PHPSESSID=s%253AAb9%2Fx%2By%3D`, `PHPSESSID="s:Ab9/x+y="`, `phpsessid=s:Ab9/x+y=`,
		`PHPSESSID = s:Ab9/x y=`, `PHPSESSI%44=s:Ab9/x+y=`, `a=b, PHPSESSID=s:Ab9/x+y=`, `PHPSESSID=S:aB9_x-y`,
		`PHPSESSID=s:Ab9/x+y=%00z`, `JSESSIONID=A1B2C3.node2`, `JSESSIONID=a1b2c3`,
	} {
		if d := f.g.Check(withCookie(f.own("GET", freshPath()), c)); d.Forward || d.Reason != "session.OTHER_SUBJECT" {
			t.Errorf("%s: %+v", c, d)
		}
	}
	for _, lines := range [][]string{{"PHPSESSID=mine1; PHPSESSID=s:Ab9/x+y="}, {"PHPSESSID=mine1", "phpsessid=other"}} {
		if d := f.g.Check(withCookie(f.own("GET", freshPath()), lines...)); d.Reason != "session.AMBIGUOUS" {
			t.Errorf("%v: %+v", lines, d)
		}
	}
	for _, p := range []string{"?PHPSESSID=x", ";jsessionid=x", "?a=1&phpsessi%64=x"} {
		path := freshPath()
		r := f.own("GET", path)
		r.RawPath = path + p
		if d := f.g.Check(r); d.Forward {
			t.Errorf("sessão no endereço %s: %+v", p, d)
		}
	}
	if d := f.g.Check(withCookie(f.own("GET", freshPath()), "PHPSESSID=; theme=PHPSESSID")); !d.Forward {
		t.Errorf("cookie vazio não é sessão: %+v", d)
	}
}

func TestAppSessionOwnerExpiresOnlyWithoutUse(t *testing.T) {
	f := owning(t, "monitor")
	const sid = "PHPSESSID=dura"
	for range 3 { // renovado a cada uso
		if d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), sid)); !d.Forward {
			t.Fatalf("%+v", d)
		}
		f.now = f.now.Add(50 * time.Minute)
	}
	if d := f.g.Check(withCookie(bare("GET", freshPath()), sid)); d.Forward {
		t.Errorf("dentro do prazo: %+v", d)
	}
	f.now = f.now.Add(time.Hour)
	if d := f.g.Check(withCookie(bare("GET", freshPath()), sid)); !d.Forward {
		t.Errorf("depois do prazo sem uso: %+v", d)
	}
}

type brokenOwners struct{}

func (brokenOwners) Owner(string, time.Duration) (string, error) { return "", ErrUnavailable }
func (brokenOwners) Claim(string, string, time.Duration) (string, error) {
	return "", ErrUnavailable
}

// ST-1093: guarda fora do ar nunca vale como "sem dono".
func TestAppSessionStoreDownNeverForwards(t *testing.T) {
	for _, mode := range allModes {
		f := owning(t, mode)
		f.g.owners = brokenOwners{}
		if d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), "PHPSESSID=x1")); d.Reason != "unavailable.SESSION_OWNERS" || d.Status != 503 {
			t.Errorf("%s: %+v", mode, d)
		}
		if d := f.g.Check(userReq(f, "GET", freshPath())); !d.Forward {
			t.Errorf("%s: sem o cookie não há o que consultar: %+v", mode, d)
		}
	}
}

func TestAppSessionsConfig(t *testing.T) {
	parse := func(block string) (AppSessions, error) {
		c, err := ParseConfig(`{"gate":{"issuer":"https://g.example.com"},"token":{"issuer":"https://i.example.com","audience":"api","jwksUri":"https://i.example.com/jwks"},"defaultOrigin":"https://api.example.com","routes":[]`+block+`}`, time.Now(), nil)
		if err != nil {
			return AppSessions{}, err
		}
		return c.AppSessions, nil
	}
	if a, err := parse(""); err != nil || len(a.names) != 0 {
		t.Errorf("sem bloco: %+v %v", a, err)
	}
	if a, err := parse(`,"appSessions":{"cookies":["PHPSESSID","connect.sid"]}`); err != nil || a.TTL != 24*time.Hour || !a.names["connect_sid"] {
		t.Errorf("%+v %v", a, err)
	}
	if a, err := parse(`,"appSessions":{"cookies":["a"],"ttlSeconds":300}`); err != nil || a.TTL != 5*time.Minute {
		t.Errorf("%+v %v", a, err)
	}
	if a, err := parse(`,"appSessions":{"cookies":["a"],"ttlSeconds":2592000}`); err != nil || a.TTL != 720*time.Hour {
		t.Errorf("%+v %v", a, err)
	}
	for _, b := range []string{`{}`, `{"cookies":[]}`, `{"cookies":[1]}`, `{"cookies":["a","A"]}`, `{"cookies":["a;b"]}`, `{"cookies":["."]}`,
		`{"cookies":["a"],"ttlSeconds":299}`, `{"cookies":["a"],"ttlSeconds":2592001}`, `{"cookies":["a"],"x":1}`, `{"cookies":"a"}`,
		`{"cookies":["a","b","c","d","e","f","g","h","i"]}`} {
		if _, err := parse(`,"appSessions":` + b); !errors.Is(err, ErrConfig) {
			t.Errorf("%s carregou: %v", b, err)
		}
	}
}

// ownerRedis fala só SET NX PX e GETEX PX, o que a ACL do gate permite.
func ownerRedis(t *testing.T, loseRace bool) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		c, err := lis.Accept()
		if err != nil {
			return
		}
		r, db := bufio.NewReader(c), map[string]string{}
		for {
			var n int
			if _, err := fmt.Fscanf(r, "*%d\r\n", &n); err != nil {
				return
			}
			args := make([]string, n)
			for i := range args {
				var l int
				if _, err := fmt.Fscanf(r, "$%d\r\n", &l); err != nil {
					return
				}
				b := make([]byte, l+2)
				if _, err := io.ReadFull(r, b); err != nil {
					return
				}
				args[i] = string(b[:l])
			}
			out := "-ERR\r\n"
			switch cmd := strings.Join(args[:1], ""); {
			case cmd == "GETEX" && n == 4 && args[2] == "PX" && args[3] == "60000":
				if v, ok := db[args[1]]; ok {
					out = fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)
				} else {
					out = "$-1\r\n"
				}
			case cmd == "SET" && n == 6 && args[3] == "NX" && args[4] == "PX" && args[5] == "60000":
				if _, ok := db[args[1]]; ok || loseRace {
					out = "$-1\r\n"
				} else {
					db[args[1]] = args[2]
					out = "+OK\r\n"
				}
			}
			if _, err := io.WriteString(c, out); err != nil {
				return
			}
		}
	}()
	return lis.Addr().String()
}

func TestRedisSessionOwners(t *testing.T) {
	r := NewRedisReplayCache(ownerRedis(t, false), "", 1)
	if v, err := r.Owner("k", time.Minute); v != "" || err != nil {
		t.Errorf("%q %v", v, err)
	}
	for _, who := range []string{"ana", "bob"} {
		if v, err := r.Claim("k", who, time.Minute); v != "ana" || err != nil {
			t.Errorf("%s: %q %v", who, v, err)
		}
	}
	if v, err := r.Owner("k", time.Minute); v != "ana" || err != nil {
		t.Errorf("%q %v", v, err)
	}
	if _, err := NewRedisReplayCache(ownerRedis(t, true), "", 1).Claim("k", "ana", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Errorf("dono que venceu no meio: %v", err)
	}
	if _, err := NewRedisReplayCache("127.0.0.1:1", "", 1).Owner("k", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Redis fora: %v", err)
	}
}

// replyRedis responde a todo comando com a mesma resposta RESP: a ACL de antes do dono da sessão (-NOPERM) ou outro
// erro qualquer do Redis.
func replyRedis(t *testing.T, reply string) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					var n int
					if _, err := fmt.Fscanf(r, "*%d\r\n", &n); err != nil {
						return
					}
					for range n {
						var l int
						if _, err := fmt.Fscanf(r, "$%d\r\n", &l); err != nil {
							return
						}
						if _, err := io.ReadFull(r, make([]byte, l+2)); err != nil {
							return
						}
					}
					if _, err := io.WriteString(c, reply); err != nil {
						return
					}
				}
			}()
		}
	}()
	return lis.Addr().String()
}

const noPerm = "-NOPERM User possessio-gate has no permissions to run the 'getex' command\r\n"

// ACL de antes do dono da sessão: o pedido é recusado (ErrUnavailable) e o erro diz ao operador o que falta na ACL;
// outro erro do Redis não se passa por ACL.
func TestRedisSessionOwnersACL(t *testing.T) {
	r := NewRedisReplayCache(replyRedis(t, noPerm), "", 1)
	for _, call := range []func() error{
		func() error { _, err := r.Owner("k", time.Minute); return err },
		func() error { _, err := r.Claim("k", "ana", time.Minute); return err },
	} {
		err := call()
		if !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrSessionACL) || !strings.Contains(err.Error(), "~possessio:appsess:* e +getex") {
			t.Errorf("NOPERM: %v", err)
		}
	}
	if _, err := NewRedisReplayCache(replyRedis(t, "-ERR unknown command\r\n"), "", 1).Owner("k", time.Minute); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrSessionACL) {
		t.Errorf("outro erro do Redis: %v", err)
	}
}

// Na partida, com appSessions ligado, a ACL sem o dono da sessão impede a subida; Redis fora só avisa; sem o bloco,
// nada é consultado.
func TestSessionOwnersAtStart(t *testing.T) {
	on := &Config{AppSessions: AppSessions{Cookies: []string{"PHPSESSID"}}}
	if stop, warn := SessionOwnersAtStart(on, NewRedisReplayCache(replyRedis(t, noPerm), "", 1)); !errors.Is(stop, ErrSessionACL) || warn != nil {
		t.Errorf("ACL antiga: stop %v warn %v", stop, warn)
	}
	if stop, warn := SessionOwnersAtStart(on, NewRedisReplayCache("127.0.0.1:1", "", 1)); stop != nil || !errors.Is(warn, ErrUnavailable) {
		t.Errorf("Redis fora: stop %v warn %v", stop, warn)
	}
	if stop, warn := SessionOwnersAtStart(on, NewRedisReplayCache(replyRedis(t, "$-1\r\n"), "", 1)); stop != nil || warn != nil {
		t.Errorf("ACL nova: stop %v warn %v", stop, warn)
	}
	if stop, warn := SessionOwnersAtStart(&Config{}, NewRedisReplayCache(replyRedis(t, noPerm), "", 1)); stop != nil || warn != nil {
		t.Errorf("sem appSessions: stop %v warn %v", stop, warn)
	}
}

// ST-1094, limite aceito (BK-AS08): sem uso provado do dono, a sessão fica com quem chega primeiro, e o dono é
// recusado com um motivo que aparece no log.
func TestAppSessionFirstUseWins(t *testing.T) {
	f := owning(t, "enforce")
	if d := f.g.Check(withCookie(f.own("GET", freshPath()), "PHPSESSID=roubada")); !d.Forward {
		t.Fatalf("%+v", d)
	}
	if d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), "PHPSESSID=roubada")); d.Reason != "session.OTHER_SUBJECT" {
		t.Errorf("%+v", d)
	}
}

// racingOwners: a consulta não acha dono, e outro pedido grava antes deste.
type racingOwners struct{}

func (racingOwners) Owner(string, time.Duration) (string, error) { return "", nil }
func (racingOwners) Claim(string, string, time.Duration) (string, error) {
	return "outro-dono", nil
}

// Dois pedidos com a mesma sessão sem dono: o que grava depois é recusado, nunca vira o segundo dono.
func TestAppSessionLostClaimIsARefusal(t *testing.T) {
	for _, mode := range allModes {
		f := owning(t, mode)
		f.g.owners = racingOwners{}
		if d := f.g.Check(withCookie(userReq(f, "GET", freshPath()), "PHPSESSID=corrida")); d.Forward || d.Reason != "session.OTHER_SUBJECT" || d.Status != 403 {
			t.Errorf("%s: %+v", mode, d)
		}
	}
}
