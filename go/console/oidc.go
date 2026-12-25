// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// OIDC is the company sign-in (BK-CO24..CO26): authorization code with PKCE
// and a confidential client. It only signs in accounts that already enrolled
// a passkey and linked their company identity while signed in.
type OIDC struct {
	Issuer       string   // exact issuer; https, or http on a loopback host (tests)
	ClientID     string   // the console's client at the identity provider
	ClientSecret string   // read from a file by the command, never logged
	ACR          []string // accepted acr values; empty = not checked
	Label        string   // the sign-in button text, e.g. the provider's name
	HTTP         *http.Client
}

const (
	oidcCookie     = "possessio_oidc"
	oidcTTL        = 10 * time.Minute // the provider's own sign-in, with its second factor
	oidcSkew       = time.Minute
	oidcMaxBody    = 256 << 10
	oidcDiscFresh  = time.Hour
	oidcMinRefetch = time.Minute
)

type oidcState struct {
	cfg  OIDC
	http *http.Client
	keys *server.JwksResolver

	mu     sync.Mutex
	disc   *oidcDiscovery
	discAt time.Time
}

type oidcDiscovery struct{ auth, token, jwks string }

// loopbackHTTP: plain http is allowed only towards this machine.
func loopbackHTTP(u *url.URL) bool {
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// endpointOK: https, or http on loopback when the issuer itself is http on loopback; no fragment.
func endpointOK(raw string, allowHTTP bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
		return false
	}
	return u.Scheme == "https" || (allowHTTP && u.Scheme == "http" && loopbackHTTP(u))
}

func newOIDC(c OIDC, now func() time.Time) (*oidcState, error) {
	u, err := url.Parse(c.Issuer)
	if err != nil || c.Issuer == "" || u.RawQuery != "" || !endpointOK(c.Issuer, true) {
		return nil, errors.New("console: -oidc-issuer must be https://host[/path] (http only on loopback)")
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return nil, errors.New("console: OIDC needs -oidc-client-id and -oidc-client-secret-file")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // no redirect to another host
	o := &oidcState{cfg: c, http: &cp}
	o.keys = server.NewJwksResolver(func() (string, error) {
		d, err := o.discovery(now())
		if err != nil {
			return "", err
		}
		return o.get(d.jwks)
	}, oidcMinRefetch, server.Clock(now))
	return o, nil
}

func (o *oidcState) allowHTTP() bool { return strings.HasPrefix(o.cfg.Issuer, "http://") }

func readOIDCBody(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, oidcMaxBody+1))
	if err == nil && len(b) > oidcMaxBody {
		err = errors.New("oidc: response too large")
	}
	return b, err
}

func (o *oidcState) get(u string) (string, error) {
	resp, err := o.http.Get(u)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }() // corpo só lido
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("oidc: status " + resp.Status)
	}
	b, err := readOIDCBody(resp.Body)
	return string(b), err
}

// discovery reads the provider metadata, at most once an hour; the issuer it
// states must be the configured one, byte for byte (mix-up).
func (o *oidcState) discovery(now time.Time) (*oidcDiscovery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.disc != nil && now.Sub(o.discAt) < oidcDiscFresh {
		return o.disc, nil
	}
	text, err := o.get(strings.TrimSuffix(o.cfg.Issuer, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	m, err := jsonstrict.ParseObject(text)
	if err != nil {
		return nil, err
	}
	str := func(k string) string { v, _ := m[k].(string); return v }
	d := &oidcDiscovery{auth: str("authorization_endpoint"), token: str("token_endpoint"), jwks: str("jwks_uri")}
	if str("issuer") != o.cfg.Issuer {
		return nil, errors.New("oidc: discovery issuer differs")
	}
	for _, e := range []string{d.auth, d.token, d.jwks} {
		if !endpointOK(e, o.allowHTTP()) {
			return nil, errors.New("oidc: endpoint refused")
		}
	}
	o.disc, o.discAt = d, now
	return d, nil
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return b64.EncodeToString(h[:])
}

// authURL builds the provider's sign-in address for one ceremony.
func (o *oidcState) authURL(d *oidcDiscovery, redirect, state, nonce, verifier string) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", o.cfg.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", "openid")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkceChallenge(verifier))
	q.Set("code_challenge_method", "S256")
	u, _ := url.Parse(d.auth) // conferido em discovery
	if u.RawQuery != "" {
		u.RawQuery += "&" + q.Encode()
	} else {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// oidcError carries a reason for the trail and the page; never a token.
type oidcError struct{ reason string }

func (e *oidcError) Error() string { return "oidc: " + e.reason }

// exchange trades the code for the ID token and verifies it; it returns issuer and subject.
func (o *oidcState) exchange(now time.Time, code, redirect, verifier, nonce string) (string, string, error) {
	d, err := o.discovery(now)
	if err != nil {
		return "", "", &oidcError{"discovery"}
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirect)
	form.Set("code_verifier", verifier)
	req, err := http.NewRequest(http.MethodPost, d.token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", &oidcError{"token_request"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(o.cfg.ClientID), url.QueryEscape(o.cfg.ClientSecret)) // RFC 6749 §2.3.1
	resp, err := o.http.Do(req)
	if err != nil {
		return "", "", &oidcError{"token_unreachable"}
	}
	defer func() { _ = resp.Body.Close() }() // corpo só lido
	body, err := readOIDCBody(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", "", &oidcError{"token_refused"}
	}
	var tr struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(body, &tr) != nil || tr.IDToken == "" {
		return "", "", &oidcError{"no_id_token"}
	}
	v := server.TokenVerifier{Keys: o.keys, Issuer: o.cfg.Issuer, Audience: o.cfg.ClientID, Clock: server.Clock(func() time.Time { return now }), Skew: oidcSkew}
	claims, err := v.Verify(tr.IDToken)
	if err != nil {
		var te *server.TokenError
		if errors.As(err, &te) {
			return "", "", &oidcError{"id_token_" + strings.ToLower(te.Reason)}
		}
		return "", "", &oidcError{"id_token"}
	}
	if n, _ := claims["nonce"].(string); n == "" || subtle.ConstantTimeCompare([]byte(n), []byte(nonce)) != 1 {
		return "", "", &oidcError{"id_token_nonce"}
	}
	if l, isList := claims["aud"].([]any); isList && len(l) > 1 && claims["azp"] != o.cfg.ClientID {
		return "", "", &oidcError{"id_token_azp"}
	}
	iat, ok := claims["iat"].(int64)
	if !ok || iat > now.Unix()+int64(oidcSkew/time.Second) || now.Unix()-iat > int64(oidcTTL/time.Second) {
		return "", "", &oidcError{"id_token_iat"}
	}
	if len(o.cfg.ACR) > 0 {
		acr, _ := claims["acr"].(string)
		found := false
		for _, a := range o.cfg.ACR {
			found = found || a == acr
		}
		if !found {
			return "", "", &oidcError{"id_token_acr"}
		}
	}
	sub, _ := claims["sub"].(string)
	if sub == "" || len(sub) > 255 {
		return "", "", &oidcError{"id_token_sub"}
	}
	return o.cfg.Issuer, sub, nil
}

// ---- handlers ----

func (s *Server) redirectURI() string { return s.cfg.Origin + "/oidc/callback" }

// signinOptions tells the sign-in page whether company sign-in exists (no session needed, nothing secret).
func (s *Server) signinOptions(w http.ResponseWriter, r *http.Request) {
	out := map[string]interface{}{"sso": s.oidc != nil}
	if s.oidc != nil {
		out["label"] = s.oidc.cfg.Label
	}
	writeJSON(w, http.StatusOK, out)
}

// oidcStart creates the ceremony (state, nonce, PKCE verifier, a browser-bound cookie) and returns the provider URL.
func (s *Server) oidcStart(w http.ResponseWriter, link string) {
	if s.oidc == nil {
		fail(w, http.StatusNotFound, "sso_off")
		return
	}
	d, err := s.oidc.discovery(s.cfg.Now())
	if err != nil {
		s.audit("sso_start", link, "failed", "discovery")
		fail(w, http.StatusBadGateway, "sso_unreachable")
		return
	}
	bind := b64.EncodeToString(random(32))
	c := &ceremony{kind: "oidc", ttl: oidcTTL, nonce: b64.EncodeToString(random(32)), verifier: b64.EncodeToString(random(32)), binding: digest(bind), link: link}
	state := s.newCeremony(c)
	if state == "" {
		fail(w, http.StatusServiceUnavailable, "busy")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: bind, Path: "/oidc/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(oidcTTL / time.Second)}) // Lax: the provider's redirect back is a cross-site navigation
	writeJSON(w, http.StatusOK, map[string]string{"url": s.oidc.authURL(d, s.redirectURI(), state, c.nonce, c.verifier)})
}

func (s *Server) oidcBegin(w http.ResponseWriter, r *http.Request) {
	if !s.loginAllowed() {
		fail(w, http.StatusTooManyRequests, "slow_down")
		return
	}
	if s.ops.count() == 0 {
		fail(w, http.StatusConflict, "no_operator")
		return
	}
	s.oidcStart(w, "")
}

func (s *Server) oidcLink(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	s.oidcStart(w, op)
}

// oidcCallback is where the provider sends the browser back. Every outcome
// ends in a redirect to the console with a fixed code, never with provider text.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	back := func(code string) {
		http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: "", Path: "/oidc/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		http.Redirect(w, r, s.cfg.Origin+"/#sso="+code, http.StatusSeeOther)
	}
	if r.Method != http.MethodGet || s.oidc == nil {
		back("refused")
		return
	}
	q := r.URL.Query()
	c := s.takeCeremony(q.Get("state"), "oidc")
	if c == nil {
		s.audit("sso", "", "refused", "state")
		back("expired")
		return
	}
	ck, err := r.Cookie(oidcCookie)
	if err != nil || subtle.ConstantTimeCompare([]byte(digest(ck.Value)), []byte(c.binding)) != 1 {
		s.audit("sso", c.link, "refused", "browser_binding")
		back("refused")
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		s.audit("sso", c.link, "refused", "provider_error")
		back("idp")
		return
	}
	if c.link == "" && !s.loginAllowed() {
		back("slow_down")
		return
	}
	iss, sub, err := s.oidc.exchange(s.cfg.Now(), q.Get("code"), s.redirectURI(), c.verifier, c.nonce)
	if err != nil {
		reason := "exchange"
		var oe *oidcError
		if errors.As(err, &oe) {
			reason = oe.reason
		}
		s.audit("sso", c.link, "refused", reason)
		back("refused")
		return
	}
	if c.link != "" {
		switch err := s.ops.linkSSO(c.link, iss, sub, s.cfg.Now().UTC()); {
		case errors.Is(err, errSSOTaken):
			s.audit("sso_link", c.link, "refused", "taken")
			back("taken")
		case err != nil:
			s.audit("sso_link", c.link, "failed", "store")
			back("refused")
		default:
			s.audit("sso_link", c.link, "ok", ssoID(iss, sub))
			back("linked")
		}
		return
	}
	name := s.ops.findSSO(iss, sub)
	if name == "" {
		s.audit("login", "", "refused", "sso_unlinked")
		back("unlinked")
		return
	}
	s.audit("login", name, "ok", "sso")
	s.startSession(w, name, false)
	back("ok")
}

// unlinkSSO removes a company identity from an account: the account itself, or any account for an admin.
func (s *Server) unlinkSSO(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	var in struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	if !decode(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if in.Name != op && s.ops.roleOf(op) != RoleAdmin {
		s.audit("sso_unlink", op, "refused", "not_admin")
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	if err := s.ops.unlinkSSO(in.Name, in.ID); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errNotFound) {
			code = http.StatusNotFound
		}
		fail(w, code, "unlink")
		return
	}
	s.endSessions(func(se *session) bool { return se.operator == in.Name && se.passkeyAt.IsZero() }) // the ones the company opened
	s.audit("sso_unlink", op, "ok", in.Name+" "+in.ID)
	writeJSON(w, http.StatusOK, map[string]string{"result": "ok"})
}
