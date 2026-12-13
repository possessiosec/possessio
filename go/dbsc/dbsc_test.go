// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package dbsc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// Casos BK-D1..D9: chaves e JWTs montados à mão.

const appCookie = "long-lived-app-session-value"

var (
	ecKey, otherEC = mustEC(), mustEC()
	rsa2048        = mustRSA(2048)
	rsa1024        = mustWeakRSA1024()
)

func mustEC() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// mustRSA gera chaves de teste de 2048 bits ou mais; a fraca, que o teste quer ver recusada, tem a própria função.
func mustRSA(bits int) *rsa.PrivateKey {
	if bits < 2048 {
		panic("mustRSA: use mustWeakRSA1024 para a chave fraca")
	}
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	return k
}

// mustWeakRSA1024 é a chave RSA de 1024 bits que o DBSC tem que recusar.
func mustWeakRSA1024() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		panic(err)
	}
	return k
}

func b64s(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func jwk(k crypto.Signer, extra string) string {
	switch p := k.Public().(type) {
	case *ecdsa.PublicKey:
		raw, err := p.Bytes() // 0x04 || X || Y
		if err != nil {
			panic(err)
		}
		x, y := raw[1:33], raw[33:]
		return `{"kty":"EC","crv":"P-256","x":"` + b64(x) + `","y":"` + b64(y) + `"` + extra + `}`
	case *rsa.PublicKey:
		return `{"kty":"RSA","n":"` + b64(p.N.Bytes()) + `","e":"` + b64(big.NewInt(int64(p.E)).Bytes()) + `"` + extra + `}`
	}
	panic("chave")
}

func sign(k crypto.Signer, header, payload string) string {
	in := b64s(header) + "." + b64s(payload)
	h := sha256.Sum256([]byte(in))
	var sig []byte
	switch kk := k.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, kk, h[:])
		if err != nil {
			panic(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case *rsa.PrivateKey:
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, kk, crypto.SHA256, h[:]); err != nil {
			panic(err)
		}
	}
	return in + "." + b64(sig)
}

func algOf(k crypto.Signer) string {
	if _, ok := k.(*ecdsa.PrivateKey); ok {
		return "ES256"
	}
	return "RS256"
}

func registration(k crypto.Signer, ch string, iat int64) string {
	return sign(k, `{"alg":"`+algOf(k)+`","typ":"dbsc+jwt"}`, `{"jti":"`+ch+`","iat":`+strconv.FormatInt(iat, 10)+`,"key":`+jwk(k, "")+`}`)
}

func refreshJWT(k crypto.Signer, ch string, iat int64) string {
	return sign(k, `{"alg":"`+algOf(k)+`","typ":"dbsc+jwt"}`, `{"jti":"`+ch+`","iat":`+strconv.FormatInt(iat, 10)+`}`)
}

type fixture struct {
	t      *testing.T
	now    time.Time
	events []string
	s      *Server
}

type recEvents struct{ f *fixture }

func (r recEvents) Registered(s *Session) {
	r.f.events = append(r.f.events, "registered:"+string(s.Assurance))
}
func (r recEvents) Refreshed(*Session) { r.f.events = append(r.f.events, "refreshed") }
func (r recEvents) Refused(x Reason)   { r.f.events = append(r.f.events, "refused:"+string(x)) }
func (r recEvents) RevokedS(_ *Session, x RevocationReason) {
	r.f.events = append(r.f.events, "revoked:"+string(x))
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	s, err := New(Config{Clock: func() time.Time { return f.now }, CookieKey: make([]byte, 32), SessionLifetime: 12 * time.Hour, Events: recEvents{f}})
	if err != nil {
		t.Fatal(err)
	}
	f.s = s
	return f
}

func (f *fixture) unix() int64             { return f.now.Unix() }
func (f *fixture) advance(d time.Duration) { f.now = f.now.Add(d) }

func (f *fixture) offer(sub, cookie string) *RegistrationOffer {
	o, err := f.s.OfferRegistration(sub, cookie)
	if err != nil {
		f.t.Fatal(err)
	}
	return o
}

func (f *fixture) registerEC() *Registration {
	r, err := f.s.Register(registration(ecKey, f.offer("user-1", appCookie).Challenge, f.unix()), Hardware)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func reasonOf(t *testing.T, err error) Reason {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("esperava recusa, veio %v", err)
	}
	return e.Reason
}

func (f *fixture) authz(cookie, bound string) Status {
	a, err := f.s.Authorize(cookie, bound)
	if err != nil {
		f.t.Fatal(err)
	}
	return a.Status
}

// ---- BK-D1 ----

func TestOfferHasSingleUseRandomChallengeValidFiveMinutes(t *testing.T) {
	f := newFixture(t)
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		o := f.offer("user-1", appCookie)
		raw, _ := decode(o.Challenge)
		if len(raw) < 16 || seen[o.Challenge] || o.ExpiresAt.After(f.now.Add(5*time.Minute)) || len(o.Algorithms) != 2 || o.Algorithms[0] != ES256 {
			t.Fatal(o)
		}
		seen[o.Challenge] = true
	}
}

func TestChallengeLifetimeAboveFiveMinutesIsRefusedByTheConfig(t *testing.T) {
	if _, err := New(Config{CookieKey: make([]byte, 32), ChallengeTTL: 6 * time.Minute}); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
}

func TestExpiredUnknownAndReusedChallengesAreRefused(t *testing.T) {
	f := newFixture(t)
	o := f.offer("user-1", appCookie)
	f.advance(5*time.Minute + time.Second)
	_, err := f.s.Register(registration(ecKey, o.Challenge, f.unix()), Unknown)
	if reasonOf(t, err) != Challenge {
		t.Fatal(err)
	}
	o = f.offer("user-1", appCookie)
	if _, err := f.s.Register(registration(ecKey, o.Challenge, f.unix()), Unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Register(registration(ecKey, o.Challenge, f.unix()), Unknown); reasonOf(t, err) != Challenge {
		t.Fatal(err)
	}
	if _, err := f.s.Register(registration(ecKey, b64(make([]byte, 32)), f.unix()), Unknown); reasonOf(t, err) != Challenge {
		t.Fatal(err)
	}
}

// ---- BK-D2 ----

func TestRegistrationStoresTheThumbprintOfTheNewKey(t *testing.T) {
	f := newFixture(t)
	r := f.registerEC()
	m, _ := jsonstrict.ParseObject(jwk(ecKey, ""))
	want, _ := server.Thumbprint(m)
	if r.Session.JKT != want || r.Session.Subject != "user-1" || r.Session.Algorithm != ES256 {
		t.Fatal(r.Session)
	}
}

func TestRegistrationRefusals(t *testing.T) {
	f := newFixture(t)
	head := `{"alg":"ES256","typ":"dbsc+jwt"}`
	body := func(ch, key string) string {
		return `{"jti":"` + ch + `","iat":` + strconv.FormatInt(f.unix(), 10) + `,"key":` + key + `}`
	}
	cases := []struct {
		name string
		jwt  func(ch string) string
		want Reason
	}{
		{"outra chave assina", func(ch string) string { return sign(otherEC, head, body(ch, jwk(ecKey, ""))) }, Signature},
		{"sem chave", func(ch string) string { return refreshJWT(ecKey, ch, f.unix()) }, Key},
		{"membro privado", func(ch string) string { return sign(ecKey, head, body(ch, jwk(ecKey, `,"d":"AAAA"`))) }, Key},
		{"typ errado", func(ch string) string {
			return sign(ecKey, `{"alg":"ES256","typ":"dpop+jwt"}`, body(ch, jwk(ecKey, "")))
		}, Typ},
		{"iat velho", func(ch string) string { return registration(ecKey, ch, f.unix()-3600) }, Iat},
		{"iat futuro", func(ch string) string { return registration(ecKey, ch, f.unix()+3600) }, Iat},
		{"RSA 1024", func(ch string) string { return registration(rsa1024, ch, f.unix()) }, Key},
		{"alg não casa com a chave", func(ch string) string {
			return sign(rsa2048, `{"alg":"ES256","typ":"dbsc+jwt"}`, body(ch, jwk(rsa2048, "")))
		}, Key},
		{"sem assinatura", func(ch string) string {
			j := registration(ecKey, ch, f.unix())
			return j[:strings.LastIndexByte(j, '.')+1]
		}, Malformed},
	}
	for _, c := range cases {
		_, err := f.s.Register(c.jwt(f.offer("user-1", appCookie).Challenge), Unknown)
		if r := reasonOf(t, err); r != c.want {
			t.Errorf("%s: %s", c.name, r)
		}
	}
	for _, alg := range []string{"none", "HS256", "PS256", "ES384", "RS512", "EdDSA", "es256"} {
		ch := f.offer("user-1", appCookie).Challenge
		_, err := f.s.Register(sign(ecKey, `{"alg":"`+alg+`","typ":"dbsc+jwt"}`, body(ch, jwk(ecKey, ""))), Unknown)
		if r := reasonOf(t, err); r != AlgorithmR {
			t.Errorf("%s: %s", alg, r)
		}
	}
	for _, j := range []string{"a.b", "a+b.c.d", ""} {
		if _, err := f.s.Register(j, Unknown); reasonOf(t, err) != Malformed {
			t.Error(j, err)
		}
	}
}

func TestRefusalMessageNeverCarriesTheJwtOrTheChallenge(t *testing.T) {
	f := newFixture(t)
	o := f.offer("user-1", appCookie)
	jwt := registration(otherEC, o.Challenge, f.unix()-3600)
	_, err := f.s.Register(jwt, Unknown)
	if err == nil || strings.Contains(err.Error(), o.Challenge) || strings.Contains(err.Error(), jwt[:20]) {
		t.Fatal(err)
	}
}

func TestRS256With2048BitKeyIsAccepted(t *testing.T) {
	f := newFixture(t)
	r, err := f.s.Register(registration(rsa2048, f.offer("user-1", appCookie).Challenge, f.unix()), Unknown)
	if err != nil || r.Session.Algorithm != RS256 {
		t.Fatal(err)
	}
}

// ---- BK-D3 ----

func TestBoundCookieHasHostPrefixSecureHttpOnlyLaxAndTenMinutes(t *testing.T) {
	f := newFixture(t)
	c := f.registerEC().Cookie
	h := c.SetCookieHeader()
	if !strings.HasPrefix(c.Name, "__Host-") || !c.ExpiresAt.Equal(f.now.Add(10*time.Minute)) || !strings.HasPrefix(h, c.Name+"="+c.Value+";") || strings.Contains(h, "Domain=") {
		t.Fatal(h)
	}
	for _, a := range []string{"Path=/", "Secure", "HttpOnly", "SameSite=Lax", "Max-Age=600"} {
		if !strings.Contains(h, "; "+a) {
			t.Error(a)
		}
	}
}

func TestCookieSettingsThatWeakenTheCookieAreRefused(t *testing.T) {
	k := make([]byte, 32)
	for _, c := range []Config{{CookieKey: k, CookieName: "dbsc"}, {CookieKey: k, SameSite: "None"}, {CookieKey: k, CookieLifetime: -1},
		{CookieKey: make([]byte, 16)}, {}} {
		if _, err := New(c); !errors.Is(err, ErrConfig) {
			t.Error(c, err)
		}
	}
	s, err := New(Config{CookieKey: k, SameSite: "Strict"})
	if err != nil {
		t.Fatal(err)
	}
	if o, err := s.OfferRegistration("u", "c"); err != nil || o.Challenge == "" {
		t.Fatal(err)
	}
}

func TestAuthorization(t *testing.T) {
	f := newFixture(t)
	r := f.registerEC()
	if a, _ := f.s.Authorize(appCookie, r.Cookie.Value); a.Status != Authorized || a.Session.ID != r.Session.ID {
		t.Fatal(a)
	}
	// o cookie longo sozinho nunca autoriza uma sessão vinculada
	if f.authz(appCookie, "") != RefreshRequired {
		t.Fatal()
	}
	// sessão nunca vinculada
	f.offer("user-1", "nunca-vinculado")
	if f.authz("nunca-vinculado", "") != Unbound || f.authz("", "") != Unbound {
		t.Fatal()
	}
	// cookie de outra sessão, adulterado, lixo
	o := f.offer("user-2", "other-app-cookie")
	r2, err := f.s.Register(registration(otherEC, o.Challenge, f.unix()), Unknown)
	if err != nil {
		t.Fatal(err)
	}
	v := r.Cookie.Value
	last := "A"
	if strings.HasSuffix(v, "A") {
		last = "B"
	}
	for _, bad := range []string{r2.Cookie.Value, v[:len(v)-1] + last, "garbage"} {
		if f.authz(appCookie, bad) != RefreshRequired {
			t.Error(bad)
		}
	}
	// cookie curto vence: o cookie longo copiado para de valer
	f.advance(10*time.Minute + time.Second)
	if f.authz(appCookie, r.Cookie.Value) != RefreshRequired {
		t.Fatal()
	}
}

func TestCookieMadeWithAnotherServerKeyIsRefused(t *testing.T) {
	f := newFixture(t)
	r := f.registerEC()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	other, _ := New(Config{Clock: func() time.Time { return f.now }, CookieKey: key})
	o, _ := other.OfferRegistration("user-1", appCookie)
	forged, err := other.Register(registration(ecKey, o.Challenge, f.unix()), Unknown)
	if err != nil || forged.Cookie.Value == r.Cookie.Value {
		t.Fatal(err)
	}
	if f.authz(appCookie, forged.Cookie.Value) != RefreshRequired {
		t.Fatal()
	}
}

// ---- BK-D4 ----

func TestRefresh(t *testing.T) {
	f := newFixture(t)
	r := f.registerEC()
	id := r.Session.ID
	f.advance(11 * time.Minute)
	ch, err := f.s.OfferRefresh(id)
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.s.Refresh(id, refreshJWT(ecKey, ch, f.unix()))
	if err != nil || f.authz(appCookie, c.Value) != Authorized {
		t.Fatal(err)
	}
	// outra chave, mesmo trazendo a chave no corpo
	ch, _ = f.s.OfferRefresh(id)
	if _, err := f.s.Refresh(id, registration(otherEC, ch, f.unix())); reasonOf(t, err) != Signature {
		t.Fatal(err)
	}
	ch, _ = f.s.OfferRefresh(id)
	if _, err := f.s.Refresh(id, refreshJWT(otherEC, ch, f.unix())); reasonOf(t, err) != Signature {
		t.Fatal(err)
	}
	// algoritmo registrado
	ch, _ = f.s.OfferRefresh(id)
	if _, err := f.s.Refresh(id, sign(rsa2048, `{"alg":"RS256","typ":"dbsc+jwt"}`, `{"jti":"`+ch+`"}`)); reasonOf(t, err) != AlgorithmR {
		t.Fatal(err)
	}
	// challenge de outra sessão, reuso, e challenge de registro no refresh e vice-versa
	o := f.offer("user-2", "other-app-cookie")
	r2, _ := f.s.Register(registration(otherEC, o.Challenge, f.unix()), Unknown)
	of2, _ := f.s.OfferRefresh(r2.Session.ID)
	if _, err := f.s.Refresh(id, refreshJWT(ecKey, of2, f.unix())); reasonOf(t, err) != Challenge {
		t.Fatal(err)
	}
	ch, _ = f.s.OfferRefresh(id)
	if _, err := f.s.Refresh(id, refreshJWT(ecKey, ch, f.unix())); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Refresh(id, refreshJWT(ecKey, ch, f.unix())); reasonOf(t, err) != Challenge {
		t.Fatal(err)
	}
	reg := f.offer("user-1", appCookie)
	if _, err := f.s.Refresh(id, refreshJWT(ecKey, reg.Challenge, f.unix())); reasonOf(t, err) != Challenge {
		t.Fatal(err)
	}
	ch, _ = f.s.OfferRefresh(id)
	if _, err := f.s.Register(registration(ecKey, ch, f.unix()), Unknown); reasonOf(t, err) != Challenge {
		t.Fatal(err)
	}
	if _, err := f.s.OfferRefresh("nope"); reasonOf(t, err) != UnknownSession {
		t.Fatal(err)
	}
	if _, err := f.s.Refresh("nope", "a.b.c"); reasonOf(t, err) != UnknownSession {
		t.Fatal(err)
	}
}

// ---- BK-D5 ----

func TestAfterLogoutRefreshOfTheSameSessionIsRefused(t *testing.T) {
	f := newFixture(t)
	r := f.registerEC()
	ch, _ := f.s.OfferRefresh(r.Session.ID)
	if err := f.s.Revoke(r.Session.ID, Logout); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Refresh(r.Session.ID, refreshJWT(ecKey, ch, f.unix())); reasonOf(t, err) != Revoked {
		t.Fatal(err)
	}
	if _, err := f.s.OfferRefresh(r.Session.ID); reasonOf(t, err) != Revoked {
		t.Fatal(err)
	}
	if f.authz(appCookie, r.Cookie.Value) != RevokedS {
		t.Fatal()
	}
}

func TestEveryRevocationReasonRevokes(t *testing.T) {
	f := newFixture(t)
	for _, why := range []RevocationReason{Logout, PasswordChange, DeviceRevoked, SessionExpired} {
		r := f.registerEC()
		var err error
		if why == Logout {
			err = f.s.RevokeLinked(appCookie, why)
		} else {
			err = f.s.Revoke(r.Session.ID, why)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.OfferRefresh(r.Session.ID); reasonOf(t, err) != Revoked {
			t.Error(why, err)
		}
	}
	if !strings.Contains(strings.Join(f.events, " "), "revoked:PASSWORD_CHANGE") {
		t.Fatal(f.events)
	}
}

func TestSessionPastItsLifetimeCannotBeRefreshed(t *testing.T) {
	f := newFixture(t)
	r := f.registerEC()
	f.advance(12*time.Hour + time.Second)
	if _, err := f.s.OfferRefresh(r.Session.ID); reasonOf(t, err) != Expired {
		t.Fatal(err)
	}
	if f.authz(appCookie, r.Cookie.Value) != RevokedS {
		t.Fatal()
	}
}

// ---- BK-D9, BK-D7 ----

func TestSoftwareKeyIsRecordedAsLowerAssurance(t *testing.T) {
	f := newFixture(t)
	r, err := f.s.Register(registration(ecKey, f.offer("user-1", appCookie).Challenge, f.unix()), Software)
	if err != nil || r.Session.Assurance != Software || !Software.LowerThan(Hardware) || !strings.Contains(strings.Join(f.events, " "), "registered:SOFTWARE") {
		t.Fatal(err, f.events)
	}
}

func TestRefusalsAreReportedToTelemetryByReasonOnly(t *testing.T) {
	f := newFixture(t)
	_, _ = f.s.Register("a.b", Unknown)
	if strings.Join(f.events, ",") != "refused:MALFORMED" {
		t.Fatal(f.events)
	}
}

// Os nomes seguem o First Public Working Draft da W3C (21/08/2025), seções 9.1 a 9.4, que é o que o Chrome envia.
func TestWireNamesFollowTheW3CWorkingDraft(t *testing.T) {
	f := newFixture(t)
	o := f.offer("user-1", appCookie)
	h, err := RegistrationHeaderValue(o, "/dbsc/register")
	if !WireVerified || err != nil || h != `(ES256 RS256);path="/dbsc/register";challenge="`+o.Challenge+`"` {
		t.Fatal(h, err)
	}
	got := []string{WireRegistrationHeader, WireResponseHeader, WireChallengeHeader, WireSessionIDHeader}
	want := []string{"Secure-Session-Registration", "Secure-Session-Response", "Secure-Session-Challenge", "Sec-Secure-Session-Id"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("nome %d: %q, esperado %q", i, got[i], want[i])
		}
	}
	if WireSpecVersion != "W3C FPWD 2025-08-21" {
		t.Fatal(WireSpecVersion)
	}
	if _, err := RegistrationHeaderValue(o, `/a";x="y`); err == nil {
		t.Fatal("aceitou")
	}
}

func TestAppCookieIsStoredOnlyAsHash(t *testing.T) {
	f := newFixture(t)
	r := f.registerEC()
	if strings.Contains(r.Session.LinkedRef, appCookie) || r.Session.LinkedRef != LinkRef(appCookie) {
		t.Fatal(r.Session.LinkedRef)
	}
}

// ---- BK-D22: primeiro vínculo vale (ST-16, ST-492) ----

// Duas ofertas de registro para o mesmo cookie da aplicação: o segundo registro, com outra chave, não pode tomar o
// vínculo do primeiro. Se tomasse, quem roubou o cookie e conseguiu uma oferta passaria a dono da sessão vinculada.
func TestSecondRegistrationForBoundCookieIsRefused(t *testing.T) {
	f := newFixture(t)
	o1, o2 := f.offer("user-1", appCookie), f.offer("user-1", appCookie)
	r1, err := f.s.Register(registration(ecKey, o1.Challenge, f.unix()), Hardware)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Register(registration(otherEC, o2.Challenge, f.unix()), Hardware); reasonOf(t, err) != AlreadyBound {
		t.Fatal(err)
	}
	a, err := f.s.Authorize(appCookie, r1.Cookie.Value)
	if err != nil || a.Status != Authorized || a.Session.ID != r1.Session.ID {
		t.Fatal(a, err)
	}
}

// Depois de logout (sessão revogada) ou de a sessão vencer, um login novo pode vincular de novo.
func TestRegistrationAfterRevocationOrExpiryIsAllowed(t *testing.T) {
	f := newFixture(t)
	r1 := f.registerEC()
	if err := f.s.Revoke(r1.Session.ID, Logout); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Register(registration(otherEC, f.offer("user-1", appCookie).Challenge, f.unix()), Hardware); err != nil {
		t.Fatal(err)
	}
	g := newFixture(t)
	g.registerEC()
	g.advance(13 * time.Hour)
	if _, err := g.s.Register(registration(otherEC, g.offer("user-1", appCookie).Challenge, g.unix()), Hardware); err != nil {
		t.Fatal(err)
	}
}

// BK-D22 com dois gates sobre o mesmo armazenamento: a checagem e a gravação são uma inserção condicional do
// armazenamento, não um lock do processo, então duas ofertas para o mesmo cookie em nós diferentes dão um vínculo só.
func TestFirstBindingWinsAcrossGatesSharingTheStore(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	sessions, challenges := NewMemorySessions(), NewMemoryChallenges(clock)
	mk := func() *Server {
		s, err := New(Config{Clock: clock, CookieKey: make([]byte, 32), Sessions: sessions, Challenges: challenges})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := mk(), mk()
	for i := 0; i < 200; i++ {
		cookie := "app-" + strconv.Itoa(i)
		oa, _ := a.OfferRegistration("user-1", cookie)
		ob, _ := b.OfferRegistration("user-1", cookie)
		ja, jb := registration(ecKey, oa.Challenge, now.Unix()), registration(otherEC, ob.Challenge, now.Unix())
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(2)
		go func() { defer wg.Done(); _, errs[0] = a.Register(ja, Hardware) }()
		go func() { defer wg.Done(); _, errs[1] = b.Register(jb, Hardware) }()
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("par %d: exatamente um registro deve valer: %v %v", i, errs[0], errs[1])
		}
		for _, err := range errs {
			if err != nil && reasonOf(t, err) != AlreadyBound {
				t.Fatal(err)
			}
		}
	}
}
