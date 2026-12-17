// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-decodlab confronta a busca de tokens do gate com decodificadores reais. Cada caso é um pedido
// aleatório que leva um token vinculado fora do Authorization, embrulhado por codificações sorteadas. O mesmo
// pedido vai para backends reais (PHP, Node, Python, Java), que dizem se o token aparece no que eles leem, e para o
// gate real numa rota em observação. Falha é o caso em que algum backend lê o token e o gate deixa passar.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/internal/seeded"
	"possessiosec.com/possessio/go/server"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

// labCase é um pedido e de onde ele veio.
type labCase struct {
	place, wraps string
	method, path string
	headers      [][2]string
	body         []byte
}

// allBytes são os 256 valores de byte em ordem, montados sem conversão de int (gosec G115).
var allBytes = func() (t [256]byte) {
	for i := range len(t) - 1 {
		t[i+1] = t[i] + 1
	}
	return t
}()

func pick[T any](r *seeded.Rand, xs ...T) T { return xs[r.IntN(len(xs))] }

// pct percent-codifica cada byte com a chance p; sempre, os que quebrariam o lugar (must).
func pct(r *seeded.Rand, s string, p float64, reserved string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if strings.IndexByte(reserved, c) >= 0 || c <= 0x20 || c >= 0x7f || r.Float64() < p {
			fmt.Fprintf(&b, pick(r, "%%%02X", "%%%02x"), c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func jsonEsc(r *seeded.Rand, s string, p float64) string {
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; c == '"' || c == '\\' || c < 0x20 || r.Float64() < p {
			fmt.Fprintf(&b, pick(r, "\\u%04x", "\\u%04X"), c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// noise põe caracteres fora do alfabeto base64 no meio, que os decodificadores tolerantes pulam.
func noise(r *seeded.Rand, s string) string {
	b := []byte(s)
	for range 1 + r.IntN(4) {
		i := r.IntN(len(b) + 1)
		b = append(b[:i], append([]byte{pick[byte](r, '.', '!', ' ', '-', '_', '*', '~', ':', '$', '\t', '=')}, b[i:]...)...)
	}
	return string(b)
}

// wrap embrulha o token de 0 a 3 vezes.
func wrap(r *seeded.Rand, tok string) (string, string) {
	v, how := tok, []string{}
	if r.IntN(3) == 0 {
		v, how = pick(r, "Bearer ", "DPoP ", "user:", "\x00", "é:", "\xff\xfe", "a=1&t=")+v, append(how, "prefixo")
	}
	for range r.IntN(4) {
		switch r.IntN(6) {
		case 0:
			v, how = pct(r, v, pick(r, 0, 0.05, 0.5, 1), "%&=+;"), append(how, "url")
		case 1:
			v, how = `{"`+pick(r, "t", "access", "a.b")+`":"`+jsonEsc(r, v, pick(r, 0, 0.05, 1))+`"}`, append(how, "json")
		case 2:
			enc := pick(r, base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding)
			v, how = enc.EncodeToString([]byte(v)), append(how, "b64")
		case 3:
			v, how = noise(r, base64.StdEncoding.EncodeToString([]byte(v))), append(how, "b64-ruido")
		case 4:
			v, how = pick(r, "base64-", "x.", "v1:", "s=", "ab")+base64.RawStdEncoding.EncodeToString([]byte(v)), append(how, "b64-prefixo")
		case 5: // bytes trocados ao acaso: quase sempre estraga, às vezes acha uma leitura nova
			b := []byte(v)
			for range 1 + r.IntN(2) {
				i := r.IntN(len(b) + 1)
				b = append(b[:i], append([]byte{allBytes[r.IntN(len(allBytes))]}, b[i:]...)...)
			}
			v, how = string(b), append(how, "byte")
		}
	}
	return v, strings.Join(how, ">")
}

// headerSafe tira o que não cabe numa linha de cabeçalho.
func headerSafe(s string) string {
	return strings.Map(func(c rune) rune {
		if c == '\r' || c == '\n' || c == 0 {
			return -1
		}
		return c
	}, s)
}

func utf16Bytes(s string, le bool) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		if le {
			out = append(out, byte(u&0xff), byte(u>>8))
		} else {
			out = append(out, byte(u>>8), byte(u&0xff))
		}
	}
	return out
}

func build(r *seeded.Rand, tok string) labCase {
	v, how := wrap(r, tok)
	c := labCase{wraps: how, method: "GET", path: "/api/x"}
	name := pick(r, "t", "access_tok", "a[b]", "a[]", "x.y", "state", "q q")
	const urlReserved = "%&=#+;?/\"<>\\^`{|}"
	form := func() string {
		val := pct(r, v, pick(r, 0, 0.1, 1), urlReserved)
		if r.IntN(2) == 0 { // no formulário o espaço também se escreve "+"
			val = strings.ReplaceAll(val, "%20", "+")
		}
		return pick(r, "", "a=1&", "&&", "x;y=2&") + pct(r, name, 0.1, urlReserved) + "=" + val + pick(r, "", "&b=2", "&t2=")
	}
	switch c.place = pick(r, "query", "query-nome", "caminho", "cookie", "cookie-partes", "cabecalho", "form", "json", "multipart", "texto"); c.place {
	case "query":
		c.path += "?" + form()
	case "query-nome":
		c.path += "?" + pct(r, v, 0, urlReserved) + pick(r, "", "=", "=1")
	case "caminho":
		c.path = "/api/" + pct(r, v, 0, urlReserved) + pick(r, "", "/x")
	case "cookie":
		val := headerSafe(v)
		if r.IntN(2) == 0 {
			val = pct(r, v, 0, "%;,\"\\ ")
		}
		c.headers = append(c.headers, [2]string{"Cookie", pick(r, "", "a=1; ", "a=1;") + "sid=" + pick(r, val, `"`+val+`"`) + pick(r, "", "; z=2")})
	case "cookie-partes":
		val, n := pct(r, v, 0, "%;,\"\\ "), 2+r.IntN(3)
		parts := []string{}
		for i := range n {
			parts = append(parts, fmt.Sprintf("s.%d=%s", i, val[len(val)*i/n:len(val)*(i+1)/n]))
		}
		for i := range parts {
			j := r.IntN(i + 1)
			parts[i], parts[j] = parts[j], parts[i]
		}
		c.headers = append(c.headers, [2]string{"Cookie", strings.Join(parts, "; ")})
	case "cabecalho":
		c.headers = append(c.headers, [2]string{pick(r, "X-Token", "X-Auth", "Referer", "X-Forwarded-Authorization", "Accept-Language"), headerSafe(v)})
	default:
		c.method = "POST"
		ct := ""
		switch c.place {
		case "form":
			c.body, ct = []byte(form()), pick(r, "application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=UTF-8", "Application/X-WWW-Form-Urlencoded;charset=iso-8859-1")
		case "json":
			s := `"` + jsonEsc(r, v, pick(r, 0, 0.05, 1)) + `"`
			s = pick(r, s, "["+s+"]", `{"a":{"b":[1,`+s+`]}}`, `{"a" : `+s+` , "a2":null}`)
			c.body, ct = []byte(s), pick(r, "application/json", "application/json; charset=utf-8", "application/vnd.api+json")
			switch r.IntN(8) {
			case 0:
				c.body, ct = utf16Bytes(s, true), "application/json; charset=utf-16le"
			case 1:
				c.body, ct = utf16Bytes(s, false), "application/json; charset=utf-16be"
			}
		case "multipart":
			b := pick(r, "xyz", "----WebKitFormBoundaryabc", "a'b")
			extra := pick(r, "", "Content-Type: text/plain; charset=utf-8\r\n", "Content-Transfer-Encoding: 8bit\r\n")
			file := pick(r, "", "; filename=\"f.txt\"")
			c.body = []byte("--" + b + "\r\nContent-Disposition: form-data; name=\"" + name + "\"" + file + "\r\n" + extra + "\r\n" + v + "\r\n--" + b + "--\r\n")
			ct = "multipart/form-data; boundary=" + pick(r, b, `"`+b+`"`)
		case "texto":
			c.body, ct = []byte(v), pick(r, "text/plain", "application/xml", "application/graphql")
		}
		c.headers = append(c.headers, [2]string{"Content-Type", ct})
		if r.IntN(6) == 0 {
			var z bytes.Buffer
			var w io.WriteCloser
			enc := pick(r, "gzip", "deflate")
			if w = gzip.NewWriter(&z); enc == "deflate" {
				w = zlib.NewWriter(&z)
			}
			_, _ = w.Write(c.body)
			_ = w.Close()
			c.body, c.place = z.Bytes(), c.place+"+"+enc
			c.headers = append(c.headers, [2]string{"Content-Encoding", enc})
		}
	}
	return c
}

func (c labCase) raw() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: lab\r\n", c.method, c.path)
	for _, h := range c.headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	if c.method == "POST" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(c.body))
	}
	b.WriteString("Connection: close\r\n\r\n")
	b.Write(c.body)
	return b.Bytes()
}

// ask manda o pedido cru ao backend; nil quando ele recusou o pedido ou não leu o token.
func ask(addr string, c labCase) (hits []string, status int, err error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err = conn.Write(c.raw()); err != nil {
		return nil, 0, err
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil {
		return nil, res.StatusCode, err
	}
	if res.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &hits); err != nil {
			return nil, res.StatusCode, fmt.Errorf("resposta: %q", raw[:min(len(raw), 200)])
		}
	}
	return hits, res.StatusCode, nil
}

var b64 = base64.RawURLEncoding

func sign(k *ecdsa.PrivateKey, header, claims any) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(claims)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
	must(err)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64.EncodeToString(sig)
}

// emptyRegistry: ninguém tem aparelho; a rota do laboratório não depende do cadastro.
type emptyRegistry struct{}

func (emptyRegistry) FindByJKT(string) (*server.DeviceRecord, error) { return nil, nil }
func (emptyRegistry) HasBoundDevice(string) (bool, error)            { return false, nil }
func (emptyRegistry) Observe(gate.Observation)                       {}

// newGate devolve o gate real com a rota em observação, o cabeçalho Authorization de um cliente sem vínculo (que
// passa sozinho nesse modo) e o token vinculado que os casos carregam.
func newGate() (g *gate.Gate, auth, needle string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	pub, err := k.PublicKey.Bytes()
	must(err)
	jwk := map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256", "x": b64.EncodeToString(pub[1:33]), "y": b64.EncodeToString(pub[33:])}
	now := time.Now()
	cfg, err := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.lab.example.com", "assertionLifetimeSeconds": 30},
		"token":         map[string]any{"issuer": "https://idp.lab.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"dpop":          map[string]any{"maxAgeSeconds": 300, "skewSeconds": 60},
		"callers":       []any{map[string]any{"id": "edge", "edge": true}},
		"defaultOrigin": "https://lab",
		"routes": []any{map[string]any{"id": "api", "match": "/**", "backend": "api", "require": "dpop", "mode": "monitor", "owner": "lab@lab",
			"setAt": now.UTC().Format(time.RFC3339), "expiresAt": now.Add(20 * 24 * time.Hour).UTC().Format(time.RFC3339)}},
	})
	must(err)
	c, err := gate.ParseConfig(string(cfg), now, nil)
	must(err)
	jwks, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
	g = gate.NewWith(c, time.Now, server.NewMemoryReplayCache(time.Now), emptyRegistry{}, server.AssertionKey{Kid: "g1", Priv: k},
		gate.Options{JwksFetch: func() (string, error) { return string(jwks), nil }})
	claims := func(sub string) map[string]any {
		return map[string]any{"iss": "https://idp.lab.example.com", "aud": "api", "sub": sub, "iat": now.Unix(), "exp": now.Add(12 * time.Hour).Unix()}
	}
	hdr := map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "k1"}
	victim := claims("alice")
	victim["cnf"] = map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
	return g, "Bearer " + sign(k, hdr, claims("bob")), sign(k, hdr, victim)
}

func decide(g *gate.Gate, auth string, c labCase) gate.Decision {
	h := map[string][]string{"authorization": {auth}}
	for _, kv := range c.headers {
		n := strings.ToLower(kv[0])
		h[n] = append(h[n], kv[1])
	}
	if c.method == "POST" {
		h["content-length"] = []string{fmt.Sprint(len(c.body))}
	}
	return g.Check(&gate.CheckRequest{RequestID: "d", Method: c.method, RawPath: c.path, Authority: "lab", Headers: h, EdgeCaller: true, Caller: "edge", Body: c.body, BodySeen: true})
}

type miss struct {
	Seed          uint64
	Place, Wraps  string
	Backends      map[string][]string
	Path, Headers string
	Body          []byte
}

func main() {
	n := flag.Uint64("n", 20000, "casos")
	seed := flag.Uint64("seed", 20261217, "semente")
	targets := flag.String("targets", "", "backends: nome=host:porta, separados por vírgula")
	needleOut := flag.String("needle-file", "", "grava o token, espera os backends e segue")
	out := flag.String("out", "", "arquivo JSON do resultado")
	flag.Parse()
	g, auth, needle := newGate()
	if d := decide(g, auth, labCase{method: "GET", path: "/api/x"}); !d.Forward {
		must(fmt.Errorf("controle: o pedido sem token escondido precisa passar: %+v", d))
	}
	if d := decide(g, auth, labCase{method: "GET", path: "/api/x?t=" + needle}); d.Forward {
		must(fmt.Errorf("controle: o token às claras precisa ser recusado"))
	}
	must(os.WriteFile(*needleOut, []byte(needle), 0o600))
	type target struct{ name, addr string }
	var ts []target
	for _, t := range strings.Split(*targets, ",") {
		name, addr, ok := strings.Cut(t, "=")
		if !ok {
			must(fmt.Errorf("alvo inválido: %q", t))
		}
		ts = append(ts, target{name, addr})
		clear := labCase{method: "GET", path: "/api/x?t=" + needle}
		for i := 0; ; i++ {
			if hits, _, err := ask(addr, clear); err == nil && len(hits) > 0 {
				break
			} else if i == 120 {
				must(fmt.Errorf("%s não leu o token às claras: %v %v", name, hits, err))
			}
			time.Sleep(time.Second)
		}
	}
	var mu sync.Mutex
	var misses []miss
	readable, caught, refusedUnread := 0, 0, 0
	byPlace, byBackend, errs := map[string][3]int{}, map[string]int{}, map[string]int{}
	jobs := make(chan uint64)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range jobs {
				s := *seed + i
				c := build(seeded.New(s), needle)
				read := map[string][]string{}
				for _, t := range ts {
					hits, _, err := ask(t.addr, c)
					if err != nil {
						mu.Lock()
						errs[t.name]++
						mu.Unlock()
					} else if len(hits) > 0 {
						read[t.name] = hits
					}
				}
				refused := !decide(g, auth, c).Forward
				mu.Lock()
				p := byPlace[c.place]
				p[0]++
				if len(read) > 0 {
					readable++
					p[1]++
					for b := range read {
						byBackend[b]++
					}
					if refused {
						caught++
						p[2]++
					} else {
						misses = append(misses, miss{s, c.place, c.wraps, read, c.path, fmt.Sprint(c.headers), c.body})
					}
				} else if refused {
					refusedUnread++
				}
				byPlace[c.place] = p
				mu.Unlock()
			}
		})
	}
	for i := range *n {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	sort.Slice(misses, func(i, j int) bool { return misses[i].Seed < misses[j].Seed })
	raw, err := json.MarshalIndent(map[string]any{"cases": *n, "seed": *seed, "readable": readable, "caught": caught, "missed": len(misses),
		"refusedUnread": refusedUnread, "byPlace": byPlace, "byBackend": byBackend, "errors": errs, "misses": misses[:min(len(misses), 200)]}, "", " ")
	must(err)
	must(os.WriteFile(*out, raw, 0o600))
	fmt.Printf("%d casos, %d lidos por algum backend, %d recusados pelo gate, %d falhas; sem resposta: %v\n", *n, readable, caught, len(misses), errs)
	if len(misses) > 0 || readable == 0 {
		os.Exit(3)
	}
}
