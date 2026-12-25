// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

func pubPEM(t testing.TB, k *ecdsa.PublicKey) []byte {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: b})
}

func detached(t testing.TB, k *ecdsa.PrivateKey, payload []byte) []byte {
	t.Helper()
	h := sha256.Sum256(payload)
	s, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(s) + "\n")
}

func putFile(t testing.TB, dir, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func signedDir(t testing.TB, k *ecdsa.PrivateKey, payload []byte) string {
	t.Helper()
	dir := t.TempDir()
	putFile(t, dir, LocalContracts, payload)
	putFile(t, dir, LocalSignature, detached(t, k, payload))
	putFile(t, dir, LocalPublicKey, pubPEM(t, &k.PublicKey))
	return dir
}

func localFile(t testing.TB, mode Mode) *LocalFile {
	t.Helper()
	var none *LocalFile
	f, err := ParseLocal(none.With("orders", mode, orders(t, "enforce")).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

var errLinkOut = errors.New("any error but the ones of the file")

// BK-G94, ST-1260, ST-1261: only the signed bytes are accepted.
func TestLocalFileNeedsTheOperatorSignature(t *testing.T) {
	payload := localFile(t, Monitor).Bytes()
	f, err := ReadLocal(signedDir(t, testKeys.alice, payload))
	if err != nil || f.Sequence != 1 || f.App("orders") == nil || f.App("orders").Mode != Monitor {
		t.Fatal(f, err)
	}
	big, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for name, c := range map[string]struct {
		change func(dir string)
		want   error
	}{
		"no file":       {func(d string) { _ = os.Remove(filepath.Join(d, LocalContracts)) }, ErrLocalAbsent},
		"no signature":  {func(d string) { _ = os.Remove(filepath.Join(d, LocalSignature)) }, ErrLocalUnsigned},
		"empty":         {func(d string) { putFile(t, d, LocalSignature, []byte("\n")) }, ErrLocalUnsigned},
		"not base64":    {func(d string) { putFile(t, d, LocalSignature, []byte("***")) }, ErrLocalSignature},
		"other key":     {func(d string) { putFile(t, d, LocalSignature, detached(t, testKeys.mallory, payload)) }, ErrLocalSignature},
		"one byte":      {func(d string) { putFile(t, d, LocalContracts, append([]byte(" "), payload...)) }, ErrLocalSignature},
		"no public key": {func(d string) { _ = os.Remove(filepath.Join(d, LocalPublicKey)) }, ErrLocalKey},
		"not a key":     {func(d string) { putFile(t, d, LocalPublicKey, []byte("x")) }, ErrLocalKey},
		"other curve":   {func(d string) { putFile(t, d, LocalPublicKey, pubPEM(t, &big.PublicKey)) }, ErrLocalKey},
		"signed garbage": {func(d string) {
			putFile(t, d, LocalContracts, []byte("{"))
			putFile(t, d, LocalSignature, detached(t, testKeys.alice, []byte("{")))
		}, ErrLocalInvalid},
		"too large": {func(d string) { putFile(t, d, LocalContracts, make([]byte, maxLocalFile+1)) }, ErrLocalInvalid},
		// the signature comes before the parser: garbage that is not signed is a signature error, not a parse error
		"unsigned garbage": {func(d string) { putFile(t, d, LocalContracts, []byte(`{"format":`)) }, ErrLocalSignature},
		"unsigned unknown key": {func(d string) {
			putFile(t, d, LocalContracts, bytes.Replace(payload, []byte(`"sequence":1`), []byte(`"sequence":1,"x":1`), 1))
		}, ErrLocalSignature},
		// a link leads nowhere outside the folder, not even to a signed copy
		"link out of the folder": {func(d string) {
			out := signedDir(t, testKeys.alice, payload)
			_ = os.Remove(filepath.Join(d, LocalContracts))
			if err := os.Symlink(filepath.Join(out, LocalContracts), filepath.Join(d, LocalContracts)); err != nil {
				t.Fatal(err)
			}
		}, errLinkOut},
	} {
		d := signedDir(t, testKeys.alice, payload)
		c.change(d)
		f, err := ReadLocal(d)
		if c.want == errLinkOut {
			if f != nil || err == nil || LocalReason(err) != "unreadable" {
				t.Errorf("%s: %v, %v", name, f, err)
			}
			continue
		}
		if f != nil || !errors.Is(err, c.want) || LocalReason(err) == "" {
			t.Errorf("%s: %v, %v", name, f, err)
		}
	}
	if LocalReason(nil) != "" || LocalReason(os.ErrPermission) != "unreadable" {
		t.Error("reason codes")
	}
}

func TestLocalFileContentIsStrict(t *testing.T) {
	good := string(localFile(t, Monitor).Bytes())
	for name, bad := range map[string]string{
		"format":        strings.Replace(good, LocalFormat, "x/1", 1),
		"sequence":      strings.Replace(good, `"sequence":1`, `"sequence":0`, 1),
		"key":           strings.Replace(good, `"sequence":1`, `"sequence":1,"x":1`, 1),
		"mode":          strings.Replace(good, `"mode":"monitor"`, `"mode":"block"`, 1),
		"applications":  `{"format":"` + LocalFormat + `","sequence":1,"applications":{}}`,
		"application":   `{"format":"` + LocalFormat + `","sequence":1,"applications":[1]}`,
		"app key":       `{"format":"` + LocalFormat + `","sequence":1,"applications":[{"host":"x"}]}`,
		"name":          strings.Replace(good, `"application":"orders"`, `"application":"orders;id"`, 1),
		"contract":      `{"format":"` + LocalFormat + `","sequence":1,"applications":[{"mode":"monitor","contracts":{}}]}`,
		"list":          `[]`,
		"duplicate app": strings.Replace(good, `"applications":[`, `"applications":[`+good[strings.Index(good, `"applications":[`)+16:strings.LastIndex(good, `],"format"`)]+`,`, 1),
	} {
		if bad == good {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if _, err := ParseLocal([]byte(bad)); !errors.Is(err, ErrLocalInvalid) {
			t.Errorf("%s: %v", name, err)
		} else if name == "duplicate app" && !strings.Contains(err.Error(), "twice") {
			t.Error(err)
		}
	}
}

func TestLocalFileVersions(t *testing.T) {
	one := localFile(t, Monitor)
	two := one.With("orders", Enforce, one.App("orders").Contracts)
	if two.Sequence != 2 || two.App("orders").Mode != Enforce {
		t.Fatal(two)
	}
	l, loose := LocalDiff(one, two)
	if fmt.Sprint(l) != "[orders: monitor -> enforce]" || loose {
		t.Fatal(l, loose)
	}
	if l, loose = LocalDiff(two, one); fmt.Sprint(l) != "[orders: enforce -> monitor]" || !loose {
		t.Fatal(l, loose)
	}
	wider := mustCompile(t, strings.Replace(text(t, "orders.guard.json"), `"maximum": 100`, `"maximum": 200`, 1))
	if l, loose = LocalDiff(two, two.With("orders", Enforce, wider)); fmt.Sprint(l) != "[orders: contract changed]" || !loose {
		t.Fatal(l, loose)
	}
	if _, loose = LocalDiff(one, one.With("orders", Monitor, wider)); loose {
		t.Fatal("an observation refuses nothing, so nothing loosens")
	}
	gone := two.With("orders", Off, nil)
	if l, loose = LocalDiff(two, gone); fmt.Sprint(l) != "[orders: removed]" || !loose || len(gone.Apps) != 0 {
		t.Fatal(l, loose)
	}
	if l, loose = LocalDiff(nil, one); fmt.Sprint(l) != "[orders: added in monitor]" || loose {
		t.Fatal(l, loose)
	}
	if b := two.Bytes(); two.Digest != sha256Hex(b) {
		t.Fatal("digest")
	}
}

type memLog struct{ rec []gate.DecisionRecord }

func (m *memLog) Record(r gate.DecisionRecord) { m.rec = append(m.rec, r) }

// world is a gate with one application, in the mode given, and a client with a valid proof.
type world struct {
	t        testing.TB
	g        *gate.Gate
	x        *LocalExtension
	log      *memLog
	idp, dev *ecdsa.PrivateKey
	now      time.Time
	jti      atomic.Int64
}

var b64 = base64.RawURLEncoding

func jwkOf(k *ecdsa.PrivateKey) map[string]any {
	p, _ := k.PublicKey.Bytes()
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(p[1:33]), "y": b64.EncodeToString(p[33:])}
}

func jwt(k *ecdsa.PrivateKey, header, payload map[string]any) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, k, sum[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64.EncodeToString(sig)
}

func newWorld(t testing.TB, gateMode string, f *LocalFile) *world {
	t.Helper()
	w := &world{t: t, idp: ec(), dev: ec(), now: time.Unix(1_800_000_000, 0), log: &memLog{}, x: NewLocalExtension()}
	key := jwkOf(w.idp)
	key["kid"], key["alg"] = "idp", "ES256"
	jwks, _ := json.Marshal(key)
	mode := ""
	if gateMode != "enforce" {
		mode = `,"mode":"` + gateMode + `","owner":"team","setAt":"2027-01-10T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z","changedBy":"x"`
	}
	cfg, err := gate.ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[`+
		string(jwks)+`]}},"defaultOrigin":"https://api.example.com","routes":[{"id":"orders","match":"/**","require":"dpop"`+mode+`}]}`, w.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return w.now }
	if f != nil {
		w.x.Install(f)
	}
	w.g = gate.NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "g", Priv: ec()},
		gate.Options{Extensions: []gate.DecisionExtension{w.x}, Audit: w.log})
	return w
}

func (w *world) request(body string, seen bool) *gate.CheckRequest {
	jkt, err := server.Thumbprint(jwkOf(w.dev))
	if err != nil {
		w.t.Fatal(err)
	}
	iat := w.now.Unix()
	tok := jwt(w.idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp"},
		map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": "u", "iat": iat, "exp": iat + 600, "cnf": map[string]any{"jkt": jkt}})
	proof := jwt(w.dev, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwkOf(w.dev)},
		map[string]any{"jti": fmt.Sprintf("jti-%08d", w.jti.Add(1)), "htm": "POST", "htu": "https://api.example.com/orders", "iat": iat, "ath": server.Ath(tok)})
	q := order(body, seen)
	q.Authority = "api.example.com"
	q.Headers["authorization"], q.Headers["dpop"] = []string{"DPoP " + tok}, []string{proof}
	return q
}

func (w *world) send(body string) (gate.Decision, gate.DecisionRecord) {
	w.t.Helper()
	d := w.g.Check(w.request(body, true))
	return d, w.log.rec[len(w.log.rec)-1]
}

const extraField = `{"sku":"ABC-1234","quantity":2,"is_admin":true}`

// BK-G94, BK-G96, ST-1268: in observation the contract, which says enforce, refuses
// nothing and the decision log says what it would refuse, without the value.
func TestContractsStartInObservation(t *testing.T) {
	w := newWorld(t, "enforce", localFile(t, Monitor))
	d, r := w.send(extraField)
	if !d.Forward || r.Decision != "allow" || r.Contract != (gate.Finding{Action: "would_deny", Type: "additional_field", Field: "/"}) {
		t.Fatalf("%+v %+v", d, r)
	}
	if d, r = w.send(validOrder); !d.Forward || r.Contract != (gate.Finding{}) {
		t.Fatalf("conforming request: %+v %+v", d, r)
	}
	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 8, "g")
	l.Record(w.log.rec[0])
	l.Record(w.log.rec[1])
	l.Close()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if !strings.Contains(lines[0], `"contract_action":"would_deny","contract_type":"additional_field","contract_field":"/"`) ||
		strings.Contains(buf.String(), "is_admin") || strings.Contains(lines[1], "contract_") || gate.VerifyChain("g", lines) != 0 {
		t.Fatal(buf.String())
	}
}

// Promoted, the same request is refused and the conforming one passes.
func TestContractsRefuseOnlyWhenPromoted(t *testing.T) {
	w := newWorld(t, "enforce", localFile(t, Enforce))
	d, r := w.send(extraField)
	if d.Forward || d.Status != 400 || d.Reason != "guard.contract_violation" || r.Contract.Action != "deny" || strings.Contains(d.Body, "is_admin") {
		t.Fatalf("%+v %+v", d, r)
	}
	if d, _ = w.send(validOrder); !d.Forward {
		t.Fatalf("conforming request: %+v", d)
	}
	// the application itself in observation in the gate: nothing is refused
	for _, m := range []string{"monitor", "off"} {
		w = newWorld(t, m, localFile(t, Enforce))
		if d, r = w.send(extraField); !d.Forward || r.Contract.Action != "would_deny" {
			t.Fatalf("%s: %+v %+v", m, d, r)
		}
	}
	// no file, another application, contract off: the gate decides alone
	for _, f := range []*LocalFile{nil, localFile(t, Off), (*LocalFile)(nil).With("other", Enforce, mustCompile(t,
		strings.Replace(text(t, "orders.guard.json"), `"application": "orders"`, `"application": "other"`, 1)))} {
		w = newWorld(t, "enforce", f)
		if d, r = w.send(extraField); !d.Forward || r.Contract != (gate.Finding{}) {
			t.Fatalf("%+v %+v", d, r)
		}
	}
	// a refusal of the gate stays the gate's
	w = newWorld(t, "enforce", localFile(t, Enforce))
	if d := w.g.Check(order(extraField, true)); d.Forward || strings.HasPrefix(d.Reason, "guard.") || w.log.rec[0].Contract != (gate.Finding{}) {
		t.Fatalf("%+v", d)
	}
}

// BK-G95, ST-1263: padding the body past what the edge hands over is no way around the contract.
func TestUnseenBodyViolatesTheContract(t *testing.T) {
	w := newWorld(t, "enforce", localFile(t, Enforce))
	d := w.g.Check(w.request(validOrder, false))
	if d.Forward || d.Status != 413 || !strings.Contains(d.Body, "body_not_inspected") {
		t.Fatalf("%+v", d)
	}
	x := NewLocalExtension()
	x.Install(localFile(t, Enforce))
	review := func(method, path string, headers map[string][]string, body string) string {
		c := &gate.Context{RouteID: "orders", Mode: "enforce", Finding: &gate.Finding{},
			Request: &gate.CheckRequest{Method: method, RawPath: path, Headers: headers, Body: []byte(body)}}
		if _, err := x.Review(c, gate.Decision{Forward: true}); err != nil {
			t.Fatal(err)
		}
		return c.Finding.Type
	}
	get := "/orders/6f9619ff-8b86-4d01-b42d-00cf4fc964ff"
	for _, c := range []struct {
		name, method, path string
		headers            map[string][]string
		body, want         string
	}{
		{"plain GET", "GET", get, nil, "", ""},
		{"GET with zero length", "GET", get, map[string][]string{"content-length": {"0"}}, "", ""},
		{"GET announcing a body", "GET", get, map[string][]string{"content-length": {"9"}}, "", "body_not_inspected"},
		{"GET chunked", "GET", get, map[string][]string{"transfer-encoding": {"chunked"}}, "", "body_not_inspected"},
		{"GET with a cut body", "GET", get, nil, "abc", "body_not_inspected"},
		{"POST with no body", "POST", "/orders", nil, "", "missing_body"},
		{"opaque upload", "PUT", "/uploads/a", map[string][]string{"content-length": {"900000"}, "content-type": {"application/octet-stream"}}, "abc", ""},
	} {
		if got := review(c.method, c.path, c.headers, c.body); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// ST-1264: a failure inside an observation never refuses; in enforce it closes.
func TestFailureInsideTheContract(t *testing.T) {
	broken := func(m Mode) *LocalFile {
		f := localFile(t, m)
		f.App("orders").observed.Contracts, f.App("orders").inForce.Contracts = nil, nil
		return f
	}
	w := newWorld(t, "enforce", broken(Monitor))
	if d, r := w.send(validOrder); !d.Forward || r.Contract.Action != "failed" {
		t.Fatalf("%+v %+v", d, r)
	}
	w = newWorld(t, "enforce", broken(Enforce))
	if d, _ := w.send(validOrder); d.Forward || d.Status != 503 {
		t.Fatalf("%+v", d)
	}
}

// Cost of the contract per request: the review alone, and the whole decision
// of the gate with and without it.
func BenchmarkLocalContracts(b *testing.B) {
	f := localFile(b, Monitor)
	x := NewLocalExtension()
	x.Install(f)
	for name, body := range map[string]string{"conforming": validOrder, "violation": extraField} {
		b.Run("review/"+name, func(b *testing.B) {
			c := &gate.Context{RouteID: "orders", Mode: "enforce", Finding: &gate.Finding{}, Request: order(body, true)}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := x.Review(c, gate.Decision{Forward: true}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	for name, file := range map[string]*LocalFile{"without": nil, "with": f} {
		b.Run("gate/"+name, func(b *testing.B) {
			w := newWorld(b, "enforce", file)
			reqs := make([]*gate.CheckRequest, b.N)
			for i := range reqs {
				reqs[i] = w.request(validOrder, true)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for _, q := range reqs {
				if d := w.g.Check(q); !d.Forward {
					b.Fatal(d)
				}
			}
		})
	}
}
