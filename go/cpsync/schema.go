// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"regexp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/server"
)

// MaxRelax é o prazo máximo de monitor e off (BK-X4), o mesmo do gate.
const MaxRelax = 30 * 24 * time.Hour

var (
	orgRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	idRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	methodRe  = regexp.MustCompile(`^[A-Z]{1,16}$`)
	stepRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	printRe   = regexp.MustCompile(`^[!-~]{1,128}$`)
	hashRe    = regexp.MustCompile(`^[a-z]{1,16}:[A-Za-z0-9_-]{43}$`)
	deviceRe  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	originRe  = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	segmentRe = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)
	instantRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
)

var requires = map[string]bool{"dpop": true, "dpop+device": true, "dpop+device+mtls": true, "dbsc": true, "dbsc-or-dpop": true,
	"mtls": true, "dpop-or-mtls": true}

// Membros permitidos em cada nível (BK-R17): o que não está aqui é bundle.UNKNOWN_FIELD.
var (
	topMembers      = set("v", "org", "version", "issued", "nextUpdate", "policy", "crl", "deviceCa", "jwks", "registryDelta")
	policyMembers   = set("antiDowngrade", "routes", "posture", "reonboard")
	postureMembers  = set("value", "owner", "reviewBy", "lookbackDays", "crsLevel")
	reonboardMember = set("cardinality", "maxPasskeysPerAccount", "maxAccountsPerPasskey", "deviceLock", "dbsc", "binding", "presumeDays", "grants", "mode")
	grantMember     = set("id", "passkey", "device", "accounts", "role", "createdAt", "until")
	routeMembers    = set("id", "match", "methods", "origin", "backend", "require", "stepUp", "acr", "mode", "owner", "setAt", "expiresAt", "changedBy")
	crlMembers      = set("revoked")
	jwksMembers     = set("keys")
	jwkMembers      = set("kty", "crv", "x", "y", "kid", "alg", "use")
	deltaMembers    = set("since", "revoked")
)

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// RouteSpec é uma rota do bundle, com os mesmos membros de uma rota de possessio-gate.json.
type RouteSpec struct {
	ID, Match, Origin, Backend, Require, ACR, Mode, Owner, ChangedBy string
	Methods, StepUp                                                  []string
	SetAt, ExpiresAt                                                 time.Time
	raw                                                              map[string]any
}

// Policy é a política por rota do bundle.
type Policy struct {
	AntiDowngrade bool
	Routes        []RouteSpec
	Posture       PostureSpec
	Reonboard     ReonboardSpec
}

// PostureSpec é a postura da implantação no bundle (reonboard.md BK-O10..O15, BK-O18): ausente ou "normal", ou
// "paranoia" com dono, data de revisão e, opcionais, a janela de reverificação e o nível do CRS. Só o bundle assinado
// escolhe a postura; nenhum pedido a sinaliza.
type PostureSpec struct {
	Value        string // "" (ausente) ou "normal" ou "paranoia"
	Owner        string
	ReviewBy     time.Time
	LookbackDays int64 // 0 = 14 (paranoia)
	CRSLevel     int64 // 0 = 2 (paranoia)
}

// ReonboardSpec é a política de aparelho do re-onboarding no bundle (reonboard.md BK-O56..O58). Ausente, ou com um
// membro ausente, vale o padrão: uma passkey para uma conta, até 5 passkeys por conta, regra do aparelho desligada,
// DBSC exigido do navegador (BK-O75), enforce. Os grupos de contas compartilhadas não vêm no bundle (são pseudônimos
// de conta): ficam na configuração local.
type ReonboardSpec struct {
	Cardinality           string // one_to_one | one_to_many | many_to_many
	MaxPasskeysPerAccount int64
	MaxAccountsPerPasskey int64
	DeviceLock            string // off | under-attack | always
	DBSC                  string // required | off (desligar afrouxa)
	Binding               string // passkey | device | both (BK-O59)
	PresumeDays           int64  // 30..180; sob ataque, conta presumida é a de login há mais que isso (BK-O68)
	Grants                []GrantSpec
	Mode                  string // enforce | monitor | off
}

// GrantSpec é uma liberação humana temporária (BK-O67): o sujeito é a passkey (hash da credencial), o aparelho (id do
// aparelho) ou os dois; até 90 dias; criar ou alargar afrouxa.
type GrantSpec struct {
	ID, Passkey, Device, Role string
	Accounts                  int64
	CreatedAt, Until          time.Time
}

// Normal devolve a especificação com os padrões preenchidos.
func (r ReonboardSpec) Normal() ReonboardSpec {
	if r.Cardinality == "" {
		r.Cardinality = "one_to_many"
	}
	if r.Cardinality == "one_to_one" {
		r.MaxPasskeysPerAccount = 1
	} else if r.MaxPasskeysPerAccount == 0 {
		r.MaxPasskeysPerAccount = 5
	}
	if r.Cardinality != "many_to_many" {
		r.MaxAccountsPerPasskey = 1
	} else if r.MaxAccountsPerPasskey == 0 {
		r.MaxAccountsPerPasskey = 3
	}
	if r.DeviceLock == "" {
		r.DeviceLock = "off"
	}
	if r.DBSC == "" {
		r.DBSC = "required"
	}
	if r.Binding == "" {
		r.Binding = "passkey"
	}
	if r.PresumeDays == 0 {
		r.PresumeDays = 30
	}
	if r.Mode == "" {
		r.Mode = "enforce"
	}
	return r
}

var (
	cardinalityRank = map[string]int{"one_to_one": 0, "one_to_many": 1, "many_to_many": 2}
	deviceLockRank  = map[string]int{"off": 0, "under-attack": 1, "always": 2}
	dbscRank        = map[string]int{"off": 0, "required": 1}
	bindingRank     = map[string]int{"passkey": 0, "device": 1, "both": 2}
)

func parseReonboard(v any) (ReonboardSpec, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return ReonboardSpec{}, errMalformed
	}
	r := ReonboardSpec{}
	if r.Cardinality, ok = str(m, "cardinality", nil, false); !ok || (r.Cardinality != "" && !hasKey(cardinalityRank, r.Cardinality)) {
		return r, errMalformed
	}
	if r.DeviceLock, ok = str(m, "deviceLock", nil, false); !ok || (r.DeviceLock != "" && !hasKey(deviceLockRank, r.DeviceLock)) {
		return r, errMalformed
	}
	if r.DBSC, ok = str(m, "dbsc", nil, false); !ok || (r.DBSC != "" && !hasKey(dbscRank, r.DBSC)) {
		return r, errMalformed
	}
	if r.Mode, ok = str(m, "mode", nil, false); !ok || (r.Mode != "" && !hasKey(modeRank, r.Mode)) {
		return r, errMalformed
	}
	if r.Binding, ok = str(m, "binding", nil, false); !ok || (r.Binding != "" && !hasKey(bindingRank, r.Binding)) {
		return r, errMalformed
	}
	if _, has := m["presumeDays"]; has {
		n, ok := integer(m, "presumeDays", 30)
		if !ok || n > 180 {
			return r, errMalformed
		}
		r.PresumeDays = n
	}
	if v, has := m["grants"]; has {
		gs, ok := v.([]any)
		if !ok || len(gs) > 64 {
			return r, errMalformed
		}
		ids := map[string]bool{}
		for _, x := range gs {
			g, err := parseGrant(x)
			if err != nil || ids[g.ID] {
				return r, errMalformed
			}
			ids[g.ID] = true
			r.Grants = append(r.Grants, g)
		}
	}
	for _, k := range []string{"maxPasskeysPerAccount", "maxAccountsPerPasskey"} {
		if _, has := m[k]; !has {
			continue
		}
		n, ok := integer(m, k, 1)
		if !ok || n > 20 {
			return r, errMalformed
		}
		if k == "maxPasskeysPerAccount" {
			r.MaxPasskeysPerAccount = n
		} else {
			r.MaxAccountsPerPasskey = n
		}
	}
	// teto de contas só faz sentido em many_to_many; em one_to_one o teto de passkeys é 1 por definição
	if r.MaxAccountsPerPasskey != 0 && r.Cardinality != "many_to_many" || r.MaxPasskeysPerAccount != 0 && r.Cardinality == "one_to_one" {
		return r, errMalformed
	}
	for _, k := range []string{"cardinality", "deviceLock", "dbsc", "binding", "mode"} {
		if v, has := m[k]; has && v == "" {
			return r, errMalformed
		}
	}
	return r, nil
}

func parseGrant(v any) (GrantSpec, error) {
	m, ok := v.(map[string]any)
	if !ok || extra(m, grantMember) {
		return GrantSpec{}, errMalformed
	}
	g := GrantSpec{}
	if g.ID, ok = str(m, "id", idRe, true); !ok {
		return g, errMalformed
	}
	if g.Passkey, ok = str(m, "passkey", hashRe, false); !ok {
		return g, errMalformed
	}
	if g.Device, ok = str(m, "device", hashRe, false); !ok || g.Passkey == "" && g.Device == "" {
		return g, errMalformed
	}
	if g.Role, ok = str(m, "role", nil, false); !ok || g.Role != "" && g.Role != "operator" {
		return g, errMalformed
	}
	if _, has := m["accounts"]; has {
		n, ok := integer(m, "accounts", 1)
		if !ok || n > 20 {
			return g, errMalformed
		}
		g.Accounts = n
	}
	if g.Role == "" && g.Accounts == 0 {
		return g, errMalformed
	}
	var hasC, hasU, okC, okU bool
	g.CreatedAt, hasC, okC = instant(m, "createdAt")
	g.Until, hasU, okU = instant(m, "until")
	if !okC || !okU || !hasC || !hasU || !g.Until.After(g.CreatedAt) || g.Until.Sub(g.CreatedAt) > 90*24*time.Hour {
		return g, errMalformed
	}
	return g, nil
}

func hasKey(m map[string]int, k string) bool {
	_, ok := m[k]
	return ok
}

// Paranoia diz se a postura é paranoia.
func (p PostureSpec) Paranoia() bool { return p.Value == "paranoia" }

func parsePosture(v any) (PostureSpec, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return PostureSpec{}, errMalformed
	}
	val, ok := m["value"].(string)
	if !ok {
		return PostureSpec{}, errMalformed
	}
	switch val {
	case "normal":
		if len(m) != 1 { // normal não leva dono nem revisão
			return PostureSpec{}, errMalformed
		}
		return PostureSpec{Value: val}, nil
	case "paranoia":
		owner, ok1 := str(m, "owner", idRe, true)
		review, present, ok2 := instant(m, "reviewBy")
		if !ok1 || !ok2 || !present {
			return PostureSpec{}, errMalformed
		}
		ps := PostureSpec{Value: val, Owner: owner, ReviewBy: review}
		if _, has := m["lookbackDays"]; has {
			n, ok := integer(m, "lookbackDays", 0)
			if !ok || n > 90 {
				return PostureSpec{}, errMalformed
			}
			ps.LookbackDays = n
		}
		if _, has := m["crsLevel"]; has {
			n, ok := integer(m, "crsLevel", 1)
			if !ok || n > 4 {
				return PostureSpec{}, errMalformed
			}
			ps.CRSLevel = n
		}
		return ps, nil
	}
	return PostureSpec{}, errMalformed
}

// Trust são as listas de confiança e revogação do bundle (ou do estado).
type Trust struct {
	HasCRL, HasDeviceCA, HasJWKS bool
	Revoked                      []string         // x5t#S256
	DeviceCA                     [][]byte         // DER
	DeviceCASet                  map[string]bool  // base64url(SHA-256(DER))
	JWKS                         []map[string]any // chaves públicas como vieram
	JWKSSet                      map[string]bool  // thumbprints RFC 7638
}

// RegistryDelta é o delta opcional do cadastro (carregado e guardado; a aplicação no cadastro fica de fora).
type RegistryDelta struct {
	Since   int64
	Revoked []string
}

type schemaErr struct{ unknown bool }

func (e *schemaErr) Error() string {
	if e.unknown {
		return "membro desconhecido"
	}
	return "esquema"
}

var (
	errUnknown   = &schemaErr{unknown: true}
	errMalformed = &schemaErr{}
)

// unknownMembers é a primeira passada: qualquer membro fora da lista, em qualquer nível, antes de olhar valores
// (a ordem de iteração do map não decide o motivo).
func unknownMembers(top map[string]any) bool {
	if extra(top, topMembers) {
		return true
	}
	if p, ok := top["policy"].(map[string]any); ok {
		if extra(p, policyMembers) {
			return true
		}
		if ps, ok := p["posture"].(map[string]any); ok && extra(ps, postureMembers) {
			return true
		}
		if ro, ok := p["reonboard"].(map[string]any); ok && extra(ro, reonboardMember) {
			return true
		}
		if rs, ok := p["routes"].([]any); ok {
			for _, r := range rs {
				if m, ok := r.(map[string]any); ok && extra(m, routeMembers) {
					return true
				}
			}
		}
	}
	if c, ok := top["crl"].(map[string]any); ok && extra(c, crlMembers) {
		return true
	}
	if j, ok := top["jwks"].(map[string]any); ok {
		if extra(j, jwksMembers) {
			return true
		}
		if ks, ok := j["keys"].([]any); ok {
			for _, k := range ks {
				if m, ok := k.(map[string]any); ok && extra(m, jwkMembers) {
					return true
				}
			}
		}
	}
	if d, ok := top["registryDelta"].(map[string]any); ok && extra(d, deltaMembers) {
		return true
	}
	return false
}

func extra(m map[string]any, allowed map[string]bool) bool {
	for k := range m {
		if !allowed[k] {
			return true
		}
	}
	return false
}

func str(m map[string]any, k string, re *regexp.Regexp, required bool) (string, bool) {
	v, has := m[k]
	if !has {
		return "", !required
	}
	s, ok := v.(string)
	if !ok || (re != nil && !re.MatchString(s)) {
		return "", false
	}
	return s, true
}

func integer(m map[string]any, k string, min int64) (int64, bool) {
	n, ok := m[k].(int64)
	return n, ok && n >= min
}

func strList(m map[string]any, k string, re *regexp.Regexp, max int) ([]string, bool) {
	v, has := m[k]
	if !has {
		return nil, true
	}
	l, ok := v.([]any)
	if !ok || len(l) > max {
		return nil, false
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(l))
	for _, e := range l {
		s, ok := e.(string)
		if !ok || !re.MatchString(s) || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, true
}

func instant(m map[string]any, k string) (time.Time, bool, bool) {
	v, has := m[k]
	if !has {
		return time.Time{}, false, true
	}
	s, ok := v.(string)
	if !ok || !instantRe.MatchString(s) {
		return time.Time{}, true, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, true, err == nil
}

func matchOK(match string) bool {
	if match == "/" || match == "/**" {
		return true
	}
	base := strings.TrimSuffix(match, "/**")
	if strings.Contains(base, "*") || !segmentRe.MatchString(base) {
		return false
	}
	for _, seg := range strings.Split(base, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func parseRoute(m map[string]any) (RouteSpec, error) {
	r := RouteSpec{raw: m}
	var ok bool
	if r.ID, ok = str(m, "id", idRe, true); !ok || r.ID == "default" {
		return r, errMalformed
	}
	if r.Match, ok = str(m, "match", nil, true); !ok || !matchOK(r.Match) {
		return r, errMalformed
	}
	if r.Methods, ok = strList(m, "methods", methodRe, 16); !ok {
		return r, errMalformed
	}
	if r.Origin, ok = str(m, "origin", originRe, false); !ok {
		return r, errMalformed
	}
	if r.Backend, ok = str(m, "backend", idRe, false); !ok {
		return r, errMalformed
	}
	if r.Require, ok = str(m, "require", nil, false); !ok {
		return r, errMalformed
	}
	if r.Require == "" {
		if _, has := m["require"]; has {
			return r, errMalformed
		}
		r.Require = "dpop"
	}
	if !requires[r.Require] {
		return r, errMalformed
	}
	if r.StepUp, ok = strList(m, "stepUp", stepRe, 8); !ok {
		return r, errMalformed
	}
	if r.ACR, ok = str(m, "acr", printRe, false); !ok {
		return r, errMalformed
	}
	if r.Owner, ok = str(m, "owner", nil, false); !ok || len(r.Owner) > 128 {
		return r, errMalformed
	}
	if r.ChangedBy, ok = str(m, "changedBy", nil, false); !ok || len(r.ChangedBy) > 128 {
		return r, errMalformed
	}
	var hasS, hasE, okS, okE bool
	r.SetAt, hasS, okS = instant(m, "setAt")
	r.ExpiresAt, hasE, okE = instant(m, "expiresAt")
	if !okS || !okE {
		return r, errMalformed
	}
	if r.Mode, ok = str(m, "mode", nil, false); !ok {
		return r, errMalformed
	}
	switch r.Mode {
	case "":
		if _, has := m["mode"]; has {
			return r, errMalformed
		}
		r.Mode = "enforce"
	case "enforce":
	case "monitor", "off":
		if strings.TrimSpace(r.Owner) == "" || !hasS || !hasE || r.ExpiresAt.After(r.SetAt.Add(MaxRelax)) {
			return r, errMalformed
		}
	default:
		return r, errMalformed
	}
	return r, nil
}

func parsePolicy(v any) (Policy, error) {
	p := Policy{}
	m, ok := v.(map[string]any)
	if !ok {
		return p, errMalformed
	}
	ad, ok := m["antiDowngrade"].(bool)
	if !ok {
		return p, errMalformed
	}
	p.AntiDowngrade = ad
	rs, ok := m["routes"].([]any)
	if !ok || len(rs) > 512 {
		return p, errMalformed
	}
	ids := map[string]bool{}
	for _, x := range rs {
		rm, ok := x.(map[string]any)
		if !ok {
			return p, errMalformed
		}
		r, err := parseRoute(rm)
		if err != nil {
			return p, err
		}
		if ids[r.ID] {
			return p, errMalformed
		}
		ids[r.ID] = true
		p.Routes = append(p.Routes, r)
	}
	if pv, present := m["posture"]; present {
		ps, err := parsePosture(pv)
		if err != nil {
			return p, err
		}
		p.Posture = ps
	}
	if rv, present := m["reonboard"]; present {
		rs, err := parseReonboard(rv)
		if err != nil {
			return p, err
		}
		p.Reonboard = rs
	}
	return p, nil
}

var stdB64 = base64.StdEncoding.Strict()

func parseTrust(top map[string]any) (Trust, *RegistryDelta, error) {
	t := Trust{DeviceCASet: map[string]bool{}, JWKSSet: map[string]bool{}}
	if v, has := top["crl"]; has {
		c, ok := v.(map[string]any)
		if !ok {
			return t, nil, errMalformed
		}
		if _, has := c["revoked"]; !has {
			return t, nil, errMalformed
		}
		rev, ok := strList(c, "revoked", x5tRe, 65536)
		if !ok {
			return t, nil, errMalformed
		}
		for _, x := range rev {
			if b, err := b64Strict(x); err != nil || len(b) != 32 {
				return t, nil, errMalformed
			}
		}
		t.HasCRL, t.Revoked = true, rev
	}
	if v, has := top["deviceCa"]; has {
		l, ok := v.([]any)
		if !ok || len(l) > 16 {
			return t, nil, errMalformed
		}
		t.HasDeviceCA = true
		for _, e := range l {
			s, ok := e.(string)
			if !ok || len(s) > 16384 {
				return t, nil, errMalformed
			}
			der, err := stdB64.DecodeString(s)
			if err != nil || stdB64.EncodeToString(der) != s {
				return t, nil, errMalformed
			}
			c, err := x509.ParseCertificate(der)
			if err != nil || !c.BasicConstraintsValid || !c.IsCA {
				return t, nil, errMalformed
			}
			h := sha256.Sum256(der)
			k := b64u.EncodeToString(h[:])
			if t.DeviceCASet[k] {
				return t, nil, errMalformed
			}
			t.DeviceCASet[k] = true
			t.DeviceCA = append(t.DeviceCA, der)
		}
	}
	if v, has := top["jwks"]; has {
		j, ok := v.(map[string]any)
		if !ok {
			return t, nil, errMalformed
		}
		ks, ok := j["keys"].([]any)
		if !ok || len(ks) == 0 || len(ks) > 32 {
			return t, nil, errMalformed
		}
		kids := map[string]bool{}
		t.HasJWKS = true
		for _, e := range ks {
			k, ok := e.(map[string]any)
			if !ok {
				return t, nil, errMalformed
			}
			kid, ok1 := str(k, "kid", printRe, true)
			alg, ok2 := str(k, "alg", nil, false)
			use, ok3 := str(k, "use", nil, false)
			if !ok1 || !ok2 || !ok3 || kids[kid] || (alg != "" && alg != "ES256") || (use != "" && use != "sig") {
				return t, nil, errMalformed
			}
			if _, has := k["alg"]; has && alg == "" {
				return t, nil, errMalformed
			}
			if _, has := k["use"]; has && use == "" {
				return t, nil, errMalformed
			}
			kids[kid] = true
			if _, err := server.P256PublicKey(map[string]any{"kty": k["kty"], "crv": k["crv"], "x": k["x"], "y": k["y"]}); err != nil {
				return t, nil, errMalformed
			}
			tp, err := server.Thumbprint(k)
			if err != nil {
				return t, nil, errMalformed
			}
			t.JWKSSet[tp] = true
			t.JWKS = append(t.JWKS, k)
		}
	}
	var delta *RegistryDelta
	if v, has := top["registryDelta"]; has {
		d, ok := v.(map[string]any)
		if !ok {
			return t, nil, errMalformed
		}
		since, ok := integer(d, "since", 0)
		if !ok {
			return t, nil, errMalformed
		}
		if _, has := d["revoked"]; !has {
			return t, nil, errMalformed
		}
		rev, ok := strList(d, "revoked", deviceRe, 65536)
		if !ok {
			return t, nil, errMalformed
		}
		delta = &RegistryDelta{Since: since, Revoked: rev}
	}
	return t, delta, nil
}

var x5tRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// b64Strict decodifica base64url sem padding e recusa bits finais sobrando (a recodificação precisa bater).
func b64Strict(s string) ([]byte, error) {
	b, err := b64u.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if b64u.EncodeToString(b) != s {
		return nil, errMalformed
	}
	return b, nil
}

var b64u = base64.RawURLEncoding

// PolicyFromJSON confere e lê o membro policy de um bundle (as mesmas regras de verify), para quem prepara ou lê
// política fora do sync: a configuração local do re-onboarding e a console.
func PolicyFromJSON(m map[string]any) (Policy, error) {
	if unknownMembers(map[string]any{"policy": m}) {
		return Policy{}, errUnknown
	}
	return parsePolicy(m)
}
