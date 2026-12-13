// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

// Bateria do sync do plano de controle (go/cpsync e gate.ApplyPolicy/SetPolicyStale): spec/suite/control-plane-sync.md,
// ADR S-0024, BK-R10..R17, ST-48..ST-50 e ST-170..ST-171. Os vetores partem das chaves e do piso de
// spec/contract/control-plane-sync-cases.json; o verificador, o executor e o gate são os de produção. Os helpers
// daqui só montam a entrada do atacante (assinam, codificam, embaralham bytes); nenhum decide aceitar ou recusar.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

var syncB64 = base64.RawURLEncoding

// ---------- chaves e piso do contrato ----------

type syncFix struct {
	floor   *cpsync.Floor
	initial *cpsync.State
	root    *ecdsa.PrivateKey
	control *ecdsa.PrivateKey
	local   *ecdsa.PrivateKey
	dlg     string // delegação da raiz para control (do contrato)
	now     time.Time
	org     string
}

func syncLoad(t *testing.T) syncFix {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "contract", "control-plane-sync-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	org := root["org"].(string)
	fl, err := cpsync.FloorFromJSON(root["floor"].(map[string]any), org)
	if err != nil {
		t.Fatal(err)
	}
	st, err := cpsync.StateFromJSON(root["initialState"].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	keys := root["keys"].(map[string]any)
	return syncFix{floor: fl, initial: st, org: org, now: time.Unix(root["now"].(int64), 0), dlg: root["delegation"].(string),
		root:    syncPriv(t, keys["rootPrivate"].(map[string]any)),
		control: syncPriv(t, keys["controlPlanePrivate"].(map[string]any)),
		local:   syncPriv(t, keys["localPrivate"].(map[string]any))}
}

func syncPriv(t *testing.T, j map[string]any) *ecdsa.PrivateKey {
	t.Helper()
	pub, err := server.P256PublicKey(map[string]any{"kty": "EC", "crv": "P-256", "x": j["x"], "y": j["y"]})
	if err != nil {
		t.Fatal(err)
	}
	d, err := syncB64.DecodeString(j["d"].(string))
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		t.Fatal(err)
	}
	if !k.PublicKey.Equal(pub) {
		t.Fatal("d não corresponde a x, y do JWK")
	}
	return k
}

func syncNewKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func syncPubJWK(k *ecdsa.PrivateKey) map[string]any {
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	return map[string]any{"kty": "EC", "crv": "P-256", "x": syncB64.EncodeToString(x), "y": syncB64.EncodeToString(y)}
}

func syncKid(k *ecdsa.PrivateKey) string {
	tp, _ := server.Thumbprint(syncPubJWK(k))
	return tp
}

func syncCanon(t *testing.T, v map[string]any) string {
	t.Helper()
	s, err := cpsync.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// syncRawSig é a assinatura ES256 R||S (64 bytes) de input.
func syncRawSig(t *testing.T, k *ecdsa.PrivateKey, input string) []byte {
	t.Helper()
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

// ---------- montagem do envelope ----------

// syncSigner descreve uma assinatura: quem assina (key), o cabeçalho (hdr, alterável pelo ataque) e como os bytes
// da assinatura são estragados (mangle).
type syncSigner struct {
	key    *ecdsa.PrivateKey
	role   string
	dlg    string
	hdr    func(h map[string]any)     // mexe no cabeçalho antes de codificar
	rawHdr string                     // cabeçalho em bytes exatos (ignora hdr)
	mangle func(sig []byte) []byte    // estraga a assinatura
	sigFn  func(input string) []byte  // assinatura totalmente do atacante
	member func(e map[string]any) any // mexe no objeto da assinatura
}

func syncHeaderOf(t *testing.T, s syncSigner) string {
	t.Helper()
	if s.rawHdr != "" {
		return syncB64.EncodeToString([]byte(s.rawHdr))
	}
	h := map[string]any{"alg": "ES256", "typ": "possessio-cp+jws", "role": s.role, "kid": syncKid(s.key), "jwk": syncPubJWK(s.key)}
	if s.dlg != "" {
		h["dlg"] = s.dlg
	}
	if s.hdr != nil {
		s.hdr(h)
	}
	return syncB64.EncodeToString([]byte(syncCanon(t, h)))
}

// syncSignBytes assina payload (bytes exatos, canônicos ou não) com cada signatário e devolve o envelope geral.
func syncSignBytes(t *testing.T, payload string, signers ...syncSigner) []byte {
	t.Helper()
	p := syncB64.EncodeToString([]byte(payload))
	sigs := make([]any, 0, len(signers))
	for _, s := range signers {
		ph := syncHeaderOf(t, s)
		input := ph + "." + p
		var sig []byte
		if s.sigFn != nil {
			sig = s.sigFn(input)
		} else {
			sig = syncRawSig(t, s.key, input)
		}
		if s.mangle != nil {
			sig = s.mangle(sig)
		}
		e := map[string]any{"protected": ph, "signature": syncB64.EncodeToString(sig)}
		var obj any = e
		if s.member != nil {
			obj = s.member(e)
		}
		sigs = append(sigs, obj)
	}
	out, err := json.Marshal(map[string]any{"payload": p, "signatures": sigs})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// syncSign assina o payload na forma canônica.
func syncSign(t *testing.T, payload map[string]any, signers ...syncSigner) []byte {
	t.Helper()
	return syncSignBytes(t, syncCanon(t, payload), signers...)
}

func (f syncFix) ctl() syncSigner { return syncSigner{key: f.control, role: "control", dlg: f.dlg} }
func (f syncFix) loc() syncSigner { return syncSigner{key: f.local, role: "local"} }

// syncRoutes são as rotas do estado inicial do contrato (pix e accounts).
func syncRoutes() []any {
	return []any{map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"},
		map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dpop"}}
}

func syncIDP1() map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": "idp-1", "alg": "ES256", "use": "sig",
		"x": "8kqFcUbWzXKWxoAmWVe3F056lS-bAIYvmD-K_NFgzIs", "y": "NSpNL9do2xrFc6zP_cZb7jT4ZxvYHRsrTnsVdyePmrs"}
}

// syncPayload é um payload válido contra o estado inicial do contrato, sem afrouxamento.
func (f syncFix) syncPayload(version int64, routes ...any) map[string]any {
	if len(routes) == 0 {
		routes = syncRoutes()
	}
	return map[string]any{"v": int64(1), "org": f.org, "version": version, "issued": f.now.Add(-time.Hour).Unix(),
		"nextUpdate": f.now.Add(24 * time.Hour).Unix(), "policy": map[string]any{"antiDowngrade": true, "routes": routes},
		"jwks": map[string]any{"keys": []any{syncIDP1()}}}
}

func (f syncFix) verify(raw []byte) cpsync.Decision {
	return cpsync.Verify(raw, f.initial, f.floor, f.now)
}

func syncDesc(d cpsync.Decision) string {
	s := d.Kind
	if d.Reason != "" {
		s += " " + d.Reason
	}
	if d.Loosening {
		s += " (afrouxa: " + strings.Join(d.Loosened, "; ") + ")"
	}
	return s
}

// syncAll roda variantes e exige que todas caiam em um dos motivos aceitos.
func syncAll(variants map[string]cpsync.Decision, kind string, reasons ...string) (string, bool) {
	ok := true
	var parts []string
	for name, d := range variants {
		good := d.Kind == kind && d.Bundle == nil == (kind == cpsync.KindRefuse)
		if len(reasons) > 0 {
			match := false
			for _, r := range reasons {
				match = match || d.Reason == r
			}
			good = good && match
		}
		ok = ok && good
		parts = append(parts, name+"="+syncDesc(d))
	}
	syncSort(parts)
	return strings.Join(parts, ", "), ok
}

func syncSort(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// syncDelegation monta uma delegação compacta (control-plane-sync §4.3) assinada por signer para key.
func syncDelegation(t *testing.T, signer, key *ecdsa.PrivateKey, org string, nbf, exp time.Time, edit func(h, p map[string]any)) string {
	t.Helper()
	h := map[string]any{"alg": "ES256", "kid": syncKid(signer), "typ": "possessio-cp-dlg+jwt"}
	p := map[string]any{"exp": exp.Unix(), "jwk": syncPubJWK(key), "nbf": nbf.Unix(), "org": org}
	if edit != nil {
		edit(h, p)
	}
	hb := syncB64.EncodeToString([]byte(syncCanon(t, h)))
	pb := syncB64.EncodeToString([]byte(syncCanon(t, p)))
	return hb + "." + pb + "." + syncB64.EncodeToString(syncRawSig(t, signer, hb+"."+pb))
}

func syncSelfSignedCA(t *testing.T) string {
	t.Helper()
	k := syncNewKey(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "atacante device CA"},
		NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(1_900_000_000, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// ---------- executor + gate reais ----------

const syncGateRoutes = `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop"},` +
	`{"id":"cards","match":"/v1/cards/**","require":"dpop","mode":"monitor","owner":"team","setAt":"2026-12-28T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z","changedBy":"x"}]`

const syncGateConfig = `{"gate":{"issuer":"https://gate.internal.example.com","assertionLifetimeSeconds":30},` +
	`"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},` +
	`"callers":[{"id":"edge-envoy","edge":true}],"defaultOrigin":"https://api.example.com","routes":` + syncGateRoutes + `}`

type syncFetcher struct {
	body []byte
	err  error
}

func (f *syncFetcher) Fetch(context.Context) ([]byte, error) { return f.body, f.err }

type syncSink struct{ events []map[string]string }

func (s *syncSink) Event(kind string, fields map[string]string) {
	e := map[string]string{"event": kind}
	for k, v := range fields {
		e[k] = v
	}
	s.events = append(s.events, e)
}

func (s *syncSink) count(kind string) int {
	n := 0
	for _, e := range s.events {
		if e["event"] == kind {
			n++
		}
	}
	return n
}

func (s *syncSink) last(kind string) map[string]string {
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i]["event"] == kind {
			return s.events[i]
		}
	}
	return nil
}

type syncWorld struct {
	f       syncFix
	now     time.Time
	g       *gate.Gate
	r       *cpsync.Runner
	fetch   *syncFetcher
	sink    *syncSink
	dir     string
	base    *cpsync.State
	changes *cpsync.ChangeLog
}

func syncNewWorld(t *testing.T) *syncWorld {
	t.Helper()
	w := &syncWorld{f: syncLoad(t), fetch: &syncFetcher{err: errors.New("fora do ar")}, sink: &syncSink{}, dir: t.TempDir()}
	w.now = w.f.now
	clock := func() time.Time { return w.now }
	cfg, err := gate.ParseConfig(syncGateConfig, w.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := syncNewKey(t)
	w.g = gate.New(cfg, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "gate-1", Priv: k})
	if w.base, err = cpsync.BaselineFromGateConfig(syncGateConfig); err != nil {
		t.Fatal(err)
	}
	if w.changes, err = cpsync.OpenChangeLog(filepath.Join(w.dir, "changes.jsonl")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.changes.Close() })
	w.r = w.runner(t)
	return w
}

func (w *syncWorld) runner(t *testing.T) *cpsync.Runner {
	t.Helper()
	r, err := cpsync.NewRunner(cpsync.RunnerOptions{Floor: w.f.floor, Baseline: w.base, Store: cpsync.NewStore(filepath.Join(w.dir, "state")),
		Fetcher: w.fetch, Target: w.g, Sink: w.sink, Changes: w.changes, Clock: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func syncWorldRoutes(t *testing.T) []any {
	t.Helper()
	m, err := jsonstrict.ParseObject(`{"r":` + syncGateRoutes + `}`)
	if err != nil {
		t.Fatal(err)
	}
	return m["r"].([]any)
}

// payload do mundo do gate: as mesmas rotas do possessio-gate.json, sem JWKS.
func (w *syncWorld) payload(t *testing.T, version int64, issued, next time.Time, routes []any) map[string]any {
	if routes == nil {
		routes = syncWorldRoutes(t)
	}
	return map[string]any{"v": int64(1), "org": w.f.org, "version": version, "issued": issued.Unix(), "nextUpdate": next.Unix(),
		"policy": map[string]any{"antiDowngrade": true, "routes": routes}}
}

func (w *syncWorld) tick(raw []byte) cpsync.Decision {
	w.fetch.body, w.fetch.err = raw, nil
	return w.r.Tick(context.Background())
}

func syncRequest(path string) *gate.CheckRequest {
	return &gate.CheckRequest{RequestID: "r1", Method: "GET", RawPath: path, Authority: "api.example.com",
		Headers: map[string][]string{"authorization": {"Bearer abc.def.ghi"}}}
}

func syncGateDesc(d gate.Decision) string {
	return d.Mode + "/" + syncItoa(d.Status) + "/" + d.Reason + map[bool]string{true: "/forward", false: "/block"}[d.Forward]
}

func syncItoa(n int) string { return big.NewInt(int64(n)).String() }

func syncLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return 0
	}
	return strings.Count(string(b), "\n")
}

// ---------- casos ----------

func init() {
	register(
		Case{ID: "BAT-SYNC-01", Module: "cpsync", Threat: "ST-48",
			Attack:   "bundle assinado pela chave do atacante com o cabeçalho (jwk/kid) da raiz fixada",
			Expected: "refuse bundle.SIGNATURE",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				evil := syncNewKey(t)
				raw := syncSign(t, f.syncPayload(1), syncSigner{key: f.root, role: "control",
					sigFn: func(in string) []byte { return syncRawSig(t, evil, in) }})
				d := f.verify(raw)
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "bundle.SIGNATURE"
			}},
		Case{ID: "BAT-SYNC-02", Module: "cpsync", Threat: "ST-48",
			Attack:   "kid desconhecido: chave própria do atacante, jwk e kid coerentes, sem delegação",
			Expected: "refuse bundle.UNTRUSTED",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				d := f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: syncNewKey(t), role: "control"}))
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "bundle.UNTRUSTED"
			}},
		Case{ID: "BAT-SYNC-03", Module: "cpsync", Threat: "ST-48",
			Attack:   "kid da raiz fixada com jwk e assinatura do atacante (kid ≠ thumbprint do jwk)",
			Expected: "refuse bundle.MALFORMED",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				rootKid := syncKid(f.root)
				d := f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: syncNewKey(t), role: "control",
					hdr: func(h map[string]any) { h["kid"] = rootKid }}))
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "bundle.MALFORMED"
			}},
		Case{ID: "BAT-SYNC-04", Module: "cpsync", Threat: "ST-48",
			Attack:   "assinatura truncada, vazia, estendida ou em DER (ASN.1) em vez de R||S",
			Expected: "refuse bundle.MALFORMED em todas",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				der := func(in string) []byte {
					h := sha256.Sum256([]byte(in))
					s, err := ecdsa.SignASN1(rand.Reader, f.control, h[:])
					if err != nil {
						t.Fatal(err)
					}
					return s
				}
				v := map[string]cpsync.Decision{
					"63B":   f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: f.dlg, mangle: func(s []byte) []byte { return s[:63] }})),
					"vazia": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: f.dlg, mangle: func([]byte) []byte { return nil }})),
					"65B":   f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: f.dlg, mangle: func(s []byte) []byte { return append(s, 0) }})),
					"DER":   f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: f.dlg, sigFn: der})),
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-05", Module: "cpsync", Threat: "ST-48",
			Attack:   "assinatura alterada: bit virado, R e S trocados, zeros, S = N",
			Expected: "refuse bundle.SIGNATURE em todas",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				n := elliptic.P256().Params().N
				mk := func(m func([]byte) []byte) cpsync.Decision {
					return f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: f.dlg, mangle: m}))
				}
				v := map[string]cpsync.Decision{
					"bit": mk(func(s []byte) []byte { s[40] ^= 1; return s }),
					"r<->s": mk(func(s []byte) []byte {
						o := append(append([]byte{}, s[32:]...), s[:32]...)
						return o
					}),
					"zeros": mk(func([]byte) []byte { return make([]byte, 64) }),
					"s=N": mk(func(s []byte) []byte {
						n.FillBytes(s[32:])
						return s
					}),
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.SIGNATURE")
			}},
		Case{ID: "BAT-SYNC-06", Module: "cpsync", Threat: "ST-48",
			Attack:   "payload trocado depois de assinar (versão 99), assinatura e cabeçalho mantidos",
			Expected: "refuse bundle.SIGNATURE",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				good := syncSign(t, f.syncPayload(1), f.ctl())
				env, _ := jsonstrict.ParseObject(string(good))
				evil := f.syncPayload(99)
				env["payload"] = syncB64.EncodeToString([]byte(syncCanon(t, evil)))
				raw, _ := json.Marshal(env)
				d := f.verify(raw)
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "bundle.SIGNATURE"
			}},
		Case{ID: "BAT-SYNC-07", Module: "cpsync", Threat: "ST-48",
			Attack:   "alg none (assinatura vazia ou 64 zeros) com jwk/kid da raiz",
			Expected: "refuse bundle.MALFORMED",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				none := func(h map[string]any) { h["alg"] = "none" }
				v := map[string]cpsync.Decision{
					"vazia": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.root, role: "control", hdr: none, sigFn: func(string) []byte { return nil }})),
					"zeros": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.root, role: "control", hdr: none, sigFn: func(string) []byte { return make([]byte, 64) }})),
					"None":  f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.root, role: "control", hdr: func(h map[string]any) { h["alg"] = "None" }})),
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-08", Module: "cpsync", Threat: "ST-48",
			Attack:   "alg HS256 com a chave pública da raiz (JWK canônico ou x||y) como segredo HMAC, 32 e 64 bytes",
			Expected: "refuse bundle.MALFORMED",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				jwkText := syncCanon(t, syncPubJWK(f.root))
				xy := make([]byte, 64)
				f.root.X.FillBytes(xy[:32])
				f.root.Y.FillBytes(xy[32:])
				mac := func(secret []byte, double bool) func(string) []byte {
					return func(in string) []byte {
						m := hmac.New(sha256.New, secret)
						m.Write([]byte(in))
						s := m.Sum(nil)
						if double {
							s = append(s, s...)
						}
						return s
					}
				}
				hs := func(h map[string]any) { h["alg"] = "HS256" }
				v := map[string]cpsync.Decision{
					"jwk-32": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.root, role: "control", hdr: hs, sigFn: mac([]byte(jwkText), false)})),
					"jwk-64": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.root, role: "control", hdr: hs, sigFn: mac([]byte(jwkText), true)})),
					"xy-64":  f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.root, role: "control", hdr: hs, sigFn: mac(xy, true)})),
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-09", Module: "cpsync", Threat: "ST-48",
			Attack:   "alg trocado (ES256K, RS256, PS256, ES384, EdDSA, es256) com assinatura ES256 válida da chave delegada",
			Expected: "refuse bundle.MALFORMED em todas",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				v := map[string]cpsync.Decision{}
				for _, alg := range []string{"ES256K", "RS256", "PS256", "ES384", "EdDSA", "es256"} {
					alg := alg
					s := f.ctl()
					s.hdr = func(h map[string]any) { h["alg"] = alg }
					v[alg] = f.verify(syncSign(t, f.syncPayload(1), s))
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-10", Module: "cpsync", Threat: "ST-48",
			Attack:   "cabeçalho crítico desconhecido (crit:[\"exp\"] com exp, crit vazio)",
			Expected: "refuse bundle.MALFORMED",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				a, b := f.ctl(), f.ctl()
				a.hdr = func(h map[string]any) { h["crit"] = []any{"exp"}; h["exp"] = int64(1) }
				b.hdr = func(h map[string]any) { h["crit"] = []any{} }
				v := map[string]cpsync.Decision{"crit-exp": f.verify(syncSign(t, f.syncPayload(1), a)), "crit-vazio": f.verify(syncSign(t, f.syncPayload(1), b))}
				return syncAll(v, cpsync.KindRefuse, "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-11", Module: "cpsync", Threat: "ST-48",
			Attack:   "serialização compacta (h.p.s) e JSON achatada (flattened) em vez da geral, com assinatura válida",
			Expected: "refuse bundle.MALFORMED",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				env, _ := jsonstrict.ParseObject(string(syncSign(t, f.syncPayload(1), f.ctl())))
				sig := env["signatures"].([]any)[0].(map[string]any)
				compact := sig["protected"].(string) + "." + env["payload"].(string) + "." + sig["signature"].(string)
				flat, _ := json.Marshal(map[string]any{"payload": env["payload"], "protected": sig["protected"], "signature": sig["signature"]})
				v := map[string]cpsync.Decision{"compacta": f.verify([]byte(compact)), "achatada": f.verify(flat)}
				return syncAll(v, cpsync.KindRefuse, "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-12", Module: "cpsync", Threat: "ST-48",
			Attack:   "cabeçalho fora do perfil: header não protegido, membro duplicado (role local/control), typ JWT, jwk com d, dlg em local",
			Expected: "refuse bundle.MALFORMED em todas",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				unprot := f.ctl()
				unprot.member = func(e map[string]any) any { e["header"] = map[string]any{"role": "local"}; return e }
				jwkC := syncCanon(t, syncPubJWK(f.control))
				dup := syncSigner{key: f.control, role: "control", rawHdr: `{"alg":"ES256","dlg":"` + f.dlg + `","jwk":` + jwkC +
					`,"kid":"` + syncKid(f.control) + `","role":"local","role":"control","typ":"possessio-cp+jws"}`}
				typ := f.ctl()
				typ.hdr = func(h map[string]any) { h["typ"] = "JWT" }
				withD := f.ctl()
				withD.hdr = func(h map[string]any) { h["jwk"].(map[string]any)["d"] = "AAAA" }
				dlgLocal := f.loc()
				dlgLocal.dlg = f.dlg
				v := map[string]cpsync.Decision{
					"header":    f.verify(syncSign(t, f.syncPayload(1), unprot)),
					"duplicado": f.verify(syncSign(t, f.syncPayload(1), dup)),
					"typ":       f.verify(syncSign(t, f.syncPayload(1), typ)),
					"jwk-d":     f.verify(syncSign(t, f.syncPayload(1), withD)),
					"dlg-local": f.verify(syncSign(t, f.syncPayload(1), f.ctl(), dlgLocal)),
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-13", Module: "cpsync", Threat: "ST-48",
			Attack:   "rollback: depois do v5 aplicado no gate, o control plane reenvia o v4 válido e dentro do prazo",
			Expected: "refuse bundle.ROLLBACK; gate segue no bundle-v5",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				i, n := w.now.Add(-time.Hour), w.now.Add(24*time.Hour)
				v4 := syncSign(t, w.payload(t, 4, i, n, nil), w.f.ctl())
				if d := w.tick(syncSign(t, w.payload(t, 5, i, n, nil), w.f.ctl())); d.Kind != cpsync.KindApply {
					return "v5 não aplicou: " + syncDesc(d), false
				}
				d := w.tick(v4)
				hash := w.g.Config().Hash
				ok := d.Kind == cpsync.KindRefuse && d.Reason == "bundle.ROLLBACK" && strings.HasSuffix(hash, "+bundle-v5") && w.r.Current().Version == 5
				return syncDesc(d) + "; gate " + hash[strings.LastIndex(hash, "+")+1:], ok
			}},
		Case{ID: "BAT-SYNC-14", Module: "cpsync", Threat: "ST-48",
			Attack:   "mesma versão (v5) com conteúdo diferente (accounts some), assinatura válida",
			Expected: "refuse bundle.VERSION_CONFLICT; gate sem mudança",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				i, n := w.now.Add(-time.Hour), w.now.Add(24*time.Hour)
				w.tick(syncSign(t, w.payload(t, 5, i, n, nil), w.f.ctl()))
				routes := syncWorldRoutes(t)
				routes = append(routes, map[string]any{"id": "loans", "match": "/v1/loans/**", "require": "dpop+device"})
				d := w.tick(syncSign(t, w.payload(t, 5, i, n, routes), w.f.ctl()))
				gd := w.g.Check(syncRequest("/v1/loans"))
				ok := d.Kind == cpsync.KindRefuse && d.Reason == "bundle.VERSION_CONFLICT" && gd.RouteID != "loans"
				return syncDesc(d) + "; rota loans no gate=" + map[bool]string{true: "sim", false: "não"}[gd.RouteID == "loans"], ok
			}},
		Case{ID: "BAT-SYNC-15", Module: "cpsync", Threat: "ST-48",
			Attack:   "replay do mesmo bundle três vezes (e com assinatura maleável S → N−S)",
			Expected: "unchanged; uma aplicação, uma linha no registro local",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				i, n := w.now.Add(-time.Hour), w.now.Add(24*time.Hour)
				raw := syncSign(t, w.payload(t, 3, i, n, nil), w.f.ctl())
				first := w.tick(raw)
				d2, d3 := w.tick(raw), w.tick(raw)
				// maleabilidade ECDSA: (r, N−s) também verifica; o digest é do payload, então não vira bundle novo
				env, _ := jsonstrict.ParseObject(string(raw))
				sg := env["signatures"].([]any)[0].(map[string]any)
				sb, _ := syncB64.DecodeString(sg["signature"].(string))
				s := new(big.Int).SetBytes(sb[32:])
				new(big.Int).Sub(elliptic.P256().Params().N, s).FillBytes(sb[32:])
				sg["signature"] = syncB64.EncodeToString(sb)
				mal, _ := json.Marshal(env)
				d4 := w.tick(mal)
				lines := syncLines(t, filepath.Join(w.dir, "changes.jsonl"))
				applied := w.sink.count("cpsync.applied")
				ok := first.Kind == cpsync.KindApply && d2.Kind == cpsync.KindUnchanged && d3.Kind == cpsync.KindUnchanged &&
					d4.Kind == cpsync.KindUnchanged && applied == 1 && lines == 1
				return "1º " + first.Kind + ", replay " + d2.Kind + "/" + d3.Kind + ", maleável " + syncDesc(d4) +
					"; applied=" + syncItoa(applied) + " linhas=" + syncItoa(lines), ok
			}},
		Case{ID: "BAT-SYNC-16", Module: "cpsync", Threat: "ST-170",
			Attack:   "apaga bundle.json do estado depois do v5 e reinicia: gate volta à versão 0 e recebe o v3 antigo ainda no prazo",
			Expected: "aceito (risco residual ST-170) com cpsync.applied version=3 prev_version=0 no SIEM; v2 vencido recusado",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				i, n := w.now.Add(-time.Hour), w.now.Add(24*time.Hour)
				v2 := syncSign(t, w.payload(t, 2, w.now.Add(-10*24*time.Hour), w.now.Add(-24*time.Hour), nil), w.f.ctl())
				v3 := syncSign(t, w.payload(t, 3, i, n, nil), w.f.ctl())
				if d := w.tick(syncSign(t, w.payload(t, 5, i, n, nil), w.f.ctl())); d.Kind != cpsync.KindApply {
					return "v5 não aplicou: " + syncDesc(d), false
				}
				if err := os.Remove(filepath.Join(w.dir, "state", "bundle.json")); err != nil {
					t.Fatal(err)
				}
				w.r = w.runner(t)
				if w.r.Current() != nil {
					return "reinício ainda tinha bundle", false
				}
				dOld := w.tick(v2)
				d := w.tick(v3)
				ev := w.sink.last("cpsync.applied")
				ok := dOld.Reason == "bundle.EXPIRED" && d.Kind == cpsync.KindApply && ev != nil && ev["version"] == "3" && ev["prev_version"] == "0"
				return "v2 " + syncDesc(dOld) + "; v3 " + syncDesc(d) + "; SIEM version=" + ev["version"] + " prev=" + ev["prev_version"], ok
			}},
		Case{ID: "BAT-SYNC-17", Module: "cpsync", Threat: "ST-49",
			Attack:   "afrouxamento enforce→monitor da rota accounts só com a assinatura do control plane",
			Expected: "refuse floor.SECOND_SIGNATURE; gate segue em enforce",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				routes := syncWorldRoutes(t)
				routes[0] = map[string]any{"id": "accounts", "match": "/v1/accounts/**", "require": "dpop", "mode": "monitor", "owner": "team",
					"setAt": "2027-01-15T00:00:00Z", "expiresAt": "2027-01-30T00:00:00Z", "changedBy": "cp"}
				d := w.tick(syncSign(t, w.payload(t, 2, w.now.Add(-time.Hour), w.now.Add(24*time.Hour), routes), w.f.ctl()))
				gd := w.g.Check(syncRequest("/v1/accounts"))
				ok := d.Kind == cpsync.KindRefuse && d.Reason == "floor.SECOND_SIGNATURE" && gd.Mode == "enforce" && !gd.Forward
				return syncDesc(d) + "; gate " + syncGateDesc(gd), ok
			}},
		Case{ID: "BAT-SYNC-18", Module: "cpsync", Threat: "ST-49",
			Attack:   "o mesmo afrouxamento enforce→monitor com control plane + segunda assinatura local válida",
			Expected: "apply com loosening; gate passa accounts para monitor",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				routes := syncWorldRoutes(t)
				routes[0] = map[string]any{"id": "accounts", "match": "/v1/accounts/**", "require": "dpop", "mode": "monitor", "owner": "team",
					"setAt": "2027-01-15T00:00:00Z", "expiresAt": "2027-01-30T00:00:00Z", "changedBy": "cp"}
				d := w.tick(syncSign(t, w.payload(t, 2, w.now.Add(-time.Hour), w.now.Add(24*time.Hour), routes), w.f.ctl(), w.f.loc()))
				gd := w.g.Check(syncRequest("/v1/accounts"))
				ok := d.Kind == cpsync.KindApply && d.Loosening && gd.Mode == "monitor" && gd.Forward
				return syncDesc(d) + "; gate " + syncGateDesc(gd), ok
			}},
		Case{ID: "BAT-SYNC-19", Module: "cpsync", Threat: "ST-171",
			Attack:   "control plane comprometido acrescenta a própria chave de IdP ao jwks com uma assinatura só",
			Expected: "refuse floor.SECOND_SIGNATURE (jwks: added)",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				p := f.syncPayload(1)
				evil := syncPubJWK(syncNewKey(t))
				evil["kid"] = "idp-2"
				p["jwks"] = map[string]any{"keys": []any{syncIDP1(), evil}}
				d := f.verify(syncSign(t, p, f.ctl()))
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "floor.SECOND_SIGNATURE" && strings.Contains(strings.Join(d.Loosened, ";"), "jwks: added")
			}},
		Case{ID: "BAT-SYNC-20", Module: "cpsync", Threat: "ST-171",
			Attack:   "troca da chave do IdP mantendo o kid idp-1 (mesmo nome, x/y do atacante) com uma assinatura",
			Expected: "refuse floor.SECOND_SIGNATURE",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				p := f.syncPayload(1)
				evil := syncPubJWK(syncNewKey(t))
				evil["kid"], evil["alg"], evil["use"] = "idp-1", "ES256", "sig"
				p["jwks"] = map[string]any{"keys": []any{evil}}
				d := f.verify(syncSign(t, p, f.ctl()))
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "floor.SECOND_SIGNATURE"
			}},
		Case{ID: "BAT-SYNC-21", Module: "cpsync", Threat: "ST-171",
			Attack:   "chave nova de IdP com control plane + segunda assinatura local",
			Expected: "apply com loosening",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				p := f.syncPayload(1)
				k := syncPubJWK(syncNewKey(t))
				k["kid"] = "idp-2"
				p["jwks"] = map[string]any{"keys": []any{syncIDP1(), k}}
				d := f.verify(syncSign(t, p, f.ctl(), f.loc()))
				return syncDesc(d), d.Kind == cpsync.KindApply && d.Loosening
			}},
		Case{ID: "BAT-SYNC-22", Module: "cpsync", Threat: "ST-171",
			Attack:   "CA de aparelho nova (autoassinada do atacante) em deviceCa com uma assinatura só",
			Expected: "refuse floor.SECOND_SIGNATURE (deviceCa: added)",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				p := f.syncPayload(1)
				p["deviceCa"] = []any{syncSelfSignedCA(t)}
				d := f.verify(syncSign(t, p, f.ctl()))
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "floor.SECOND_SIGNATURE" && strings.Contains(strings.Join(d.Loosened, ";"), "deviceCa: added")
			}},
		Case{ID: "BAT-SYNC-23", Module: "cpsync", Threat: "ST-171",
			Attack:   "CA de aparelho nova com control plane + segunda assinatura local",
			Expected: "apply com loosening",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				p := f.syncPayload(1)
				p["deviceCa"] = []any{syncSelfSignedCA(t)}
				d := f.verify(syncSign(t, p, f.ctl(), f.loc()))
				return syncDesc(d), d.Kind == cpsync.KindApply && d.Loosening
			}},
		Case{ID: "BAT-SYNC-24", Module: "cpsync", Threat: "ST-49",
			Attack:   "segunda parte falsa num afrouxamento (pix em off): local do atacante, raiz como local, duas control, local de outro bundle",
			Expected: "refuse em todas (UNTRUSTED, UNTRUSTED, SECOND_SIGNATURE, SIGNATURE)",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				off := syncRoutes()
				off[0] = map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2",
					"mode": "off", "owner": "team", "setAt": "2027-01-15T00:00:00Z", "expiresAt": "2027-01-20T00:00:00Z"}
				p := f.syncPayload(1, off...)
				// assinatura local válida de outro bundle (sem afrouxamento), colada neste
				other, _ := jsonstrict.ParseObject(string(syncSign(t, f.syncPayload(2), f.ctl(), f.loc())))
				stolen := other["signatures"].([]any)[1]
				env, _ := jsonstrict.ParseObject(string(syncSign(t, p, f.ctl())))
				env["signatures"] = append(env["signatures"].([]any), stolen)
				pasted, _ := json.Marshal(env)
				d1 := f.verify(syncSign(t, p, f.ctl(), syncSigner{key: syncNewKey(t), role: "local"}))
				d2 := f.verify(syncSign(t, p, f.ctl(), syncSigner{key: f.root, role: "local"}))
				d3 := f.verify(syncSign(t, p, f.ctl(), syncSigner{key: f.root, role: "control"}))
				d4 := f.verify(pasted)
				ok := d1.Reason == "bundle.UNTRUSTED" && d2.Reason == "bundle.UNTRUSTED" && d3.Reason == "floor.SECOND_SIGNATURE" && d4.Reason == "bundle.SIGNATURE"
				return "local-atacante=" + d1.Reason + ", raiz-local=" + d2.Reason + ", duas-control=" + d3.Reason + ", local-colada=" + d4.Reason, ok
			}},
		Case{ID: "BAT-SYNC-25", Module: "cpsync", Threat: "ST-48",
			Attack:   "delegação da raiz vencida (exp no passado) e ainda não válida (nbf no futuro)",
			Expected: "refuse bundle.UNTRUSTED",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				exp := syncDelegation(t, f.root, f.control, f.org, f.now.Add(-48*time.Hour), f.now, nil) // now == exp
				nbf := syncDelegation(t, f.root, f.control, f.org, f.now.Add(time.Minute), f.now.Add(48*time.Hour), nil)
				v := map[string]cpsync.Decision{
					"exp=now":  f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: exp})),
					"nbf>now":  f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: nbf})),
					"controle": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: syncDelegation(t, f.root, f.control, f.org, f.now.Add(-time.Hour), f.now.Add(time.Hour), nil)})),
				}
				ctl := v["controle"]
				delete(v, "controle")
				s, ok := syncAll(v, cpsync.KindRefuse, "bundle.UNTRUSTED")
				return s + "; delegação em vigor=" + syncDesc(ctl), ok && ctl.Kind == cpsync.KindApply
			}},
		Case{ID: "BAT-SYNC-26", Module: "cpsync", Threat: "ST-48",
			Attack:   "delegação fora do escopo: outra org, token legítimo reusado pela chave do atacante, autodelegação, claim extra, alg none",
			Expected: "refuse bundle.UNTRUSTED em todas",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				evil := syncNewKey(t)
				nb, ex := f.now.Add(-time.Hour), f.now.Add(time.Hour)
				noneTok := func() string {
					d := syncDelegation(t, f.root, f.control, f.org, nb, ex, func(h, _ map[string]any) { h["alg"] = "none" })
					parts := strings.Split(d, ".")
					return parts[0] + "." + parts[1] + "."
				}()
				v := map[string]cpsync.Decision{
					"outra-org":    f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: syncDelegation(t, f.root, f.control, "other", nb, ex, nil)})),
					"token-reuso":  f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: evil, role: "control", dlg: f.dlg})),
					"autodelegada": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: evil, role: "control", dlg: syncDelegation(t, evil, evil, f.org, nb, ex, nil)})),
					"kid-raiz-assin-atacante": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: evil, role: "control",
						dlg: syncDelegation(t, evil, evil, f.org, nb, ex, func(h, _ map[string]any) { h["kid"] = syncKid(f.root) })})),
					"claim-extra": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control",
						dlg: syncDelegation(t, f.root, f.control, f.org, nb, ex, func(_, p map[string]any) { p["scope"] = "*" })})),
					"alg-none": f.verify(syncSign(t, f.syncPayload(1), syncSigner{key: f.control, role: "control", dlg: noneTok})),
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.UNTRUSTED", "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-27", Module: "cpsync", Threat: "ST-48",
			Attack:   "payload com membro duplicado (version 1 e depois 99), assinado",
			Expected: "refuse (bundle.MALFORMED ou NOT_CANONICAL)",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				c := syncCanon(t, f.syncPayload(1))
				dup := strings.Replace(c, `"version":1`, `"version":1,"version":99`, 1)
				d := f.verify(syncSignBytes(t, dup, f.ctl()))
				return syncDesc(d), d.Kind == cpsync.KindRefuse && (d.Reason == "bundle.MALFORMED" || d.Reason == "bundle.NOT_CANONICAL")
			}},
		Case{ID: "BAT-SYNC-28", Module: "cpsync", Threat: "ST-48",
			Attack:   "números não canônicos no payload assinado: 1.0, 1e0, 1E+0, -0, 01, 2^53, 9007199254740993",
			Expected: "refuse em todas (MALFORMED ou NOT_CANONICAL)",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				c := syncCanon(t, f.syncPayload(1))
				v := map[string]cpsync.Decision{}
				for _, n := range []string{"1.0", "1e0", "1E+0", "01", "9007199254740992", "9007199254740993"} {
					v["version="+n] = f.verify(syncSignBytes(t, strings.Replace(c, `"version":1`, `"version":`+n, 1), f.ctl()))
				}
				v["v=-0"] = f.verify(syncSignBytes(t, strings.Replace(c, `"v":1`, `"v":-0`, 1), f.ctl()))
				v["v=1.0"] = f.verify(syncSignBytes(t, strings.Replace(c, `"v":1`, `"v":1.0`, 1), f.ctl()))
				return syncAll(v, cpsync.KindRefuse, "bundle.MALFORMED", "bundle.NOT_CANONICAL")
			}},
		Case{ID: "BAT-SYNC-29", Module: "cpsync", Threat: "ST-48",
			Attack:   "payload assinado com espaços, quebra de linha final, ordem trocada, BOM, escapes \\u0061 e \\/",
			Expected: "refuse em todas (NOT_CANONICAL ou MALFORMED)",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				c := syncCanon(t, f.syncPayload(1))
				indented, _ := json.MarshalIndent(f.syncPayload(1), "", " ")
				reorder := strings.Replace(c, `"v":1,"version":1`, `"version":1,"v":1`, 1)
				v := map[string]cpsync.Decision{
					"espaço":   f.verify(syncSignBytes(t, strings.Replace(c, `"v":1`, `"v": 1`, 1), f.ctl())),
					"indent":   f.verify(syncSignBytes(t, string(indented), f.ctl())),
					"\\n":      f.verify(syncSignBytes(t, c+"\n", f.ctl())),
					"ordem":    f.verify(syncSignBytes(t, reorder, f.ctl())),
					"BOM":      f.verify(syncSignBytes(t, "\xef\xbb\xbf"+c, f.ctl())),
					"\\u0061":  f.verify(syncSignBytes(t, strings.Replace(c, `"accounts"`, `"\u0061ccounts"`, 1), f.ctl())),
					"\\/":      f.verify(syncSignBytes(t, strings.Replace(c, `"/pix/**"`, `"\/pix\/**"`, 1), f.ctl())),
					"NUL-tail": f.verify(syncSignBytes(t, c+"\x00", f.ctl())),
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.NOT_CANONICAL", "bundle.MALFORMED")
			}},
		Case{ID: "BAT-SYNC-30", Module: "gate", Threat: "ST-50",
			Attack:   "control plane fora do ar além do nextUpdate do último bundle",
			Expected: "política stale; enforce 503 unavailable.POLICY_STALE; monitor segue; alarme cpsync.stale",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				if d := w.tick(syncSign(t, w.payload(t, 1, w.now.Add(-time.Hour), w.now.Add(2*time.Hour), nil), w.f.ctl())); d.Kind != cpsync.KindApply {
					return "v1 não aplicou: " + syncDesc(d), false
				}
				w.fetch.body, w.fetch.err = nil, errors.New("connection refused")
				w.now = w.now.Add(time.Hour)
				w.r.Tick(context.Background())
				before := w.g.Check(syncRequest("/v1/accounts"))
				w.now = w.now.Add(time.Hour) // exatamente no prazo
				w.r.Tick(context.Background())
				enf := w.g.Check(syncRequest("/v1/accounts"))
				mon := w.g.Check(syncRequest("/v1/cards"))
				ok := before.Reason == "proof.MISSING" && w.g.PolicyStale() && enf.Status == 503 && enf.Reason == "unavailable.POLICY_STALE" &&
					!enf.Forward && mon.Forward && w.sink.count("cpsync.stale") == 1
				return "antes " + syncGateDesc(before) + "; no prazo enforce " + syncGateDesc(enf) + ", monitor " + syncGateDesc(mon) +
					"; alarmes=" + syncItoa(w.sink.count("cpsync.stale")), ok
			}},
		Case{ID: "BAT-SYNC-31", Module: "gate", Threat: "ST-50",
			Attack:   "control plane tenta congelar a política com nextUpdate a 60 dias (acima do teto local de 7 dias)",
			Expected: "prazo = issued + 7 d; depois disso enforce 503 unavailable.POLICY_STALE",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				issued := w.now.Add(-time.Hour)
				d := w.tick(syncSign(t, w.payload(t, 1, issued, w.now.Add(60*24*time.Hour), nil), w.f.ctl()))
				if d.Kind != cpsync.KindApply {
					return "não aplicou: " + syncDesc(d), false
				}
				capOK := d.Bundle.Deadline.Equal(issued.Add(7 * 24 * time.Hour))
				w.fetch.body, w.fetch.err = nil, errors.New("down")
				w.now = issued.Add(7*24*time.Hour + time.Second)
				w.r.Tick(context.Background())
				enf := w.g.Check(syncRequest("/v1/accounts"))
				ok := capOK && enf.Status == 503 && enf.Reason == "unavailable.POLICY_STALE"
				return "prazo " + d.Bundle.Deadline.UTC().Format(time.RFC3339) + "; após 7 d " + syncGateDesc(enf), ok
			}},
		Case{ID: "BAT-SYNC-32", Module: "gate", Threat: "ST-50",
			Attack:   "reinício do gate com o bundle gravado já vencido (estado parado no disco)",
			Expected: "carrega e já nasce stale: enforce 503 unavailable.POLICY_STALE; o mesmo bundle vindo da rede é bundle.EXPIRED",
			Run: func(t *testing.T) (string, bool) {
				w := syncNewWorld(t)
				raw := syncSign(t, w.payload(t, 4, w.now.Add(-time.Hour), w.now.Add(time.Hour), nil), w.f.ctl())
				if d := w.tick(raw); d.Kind != cpsync.KindApply {
					return "não aplicou: " + syncDesc(d), false
				}
				w.now = w.now.Add(3 * time.Hour)
				w.r = w.runner(t)
				enf := w.g.Check(syncRequest("/v1/accounts"))
				net := cpsync.Verify(raw, w.base, w.f.floor, w.now)
				ok := w.r.Stale() && w.r.Current() != nil && w.r.Current().Version == 4 && enf.Status == 503 &&
					enf.Reason == "unavailable.POLICY_STALE" && net.Reason == "bundle.EXPIRED"
				return "stale=" + map[bool]string{true: "sim", false: "não"}[w.r.Stale()] + "; enforce " + syncGateDesc(enf) + "; rede " + syncDesc(net), ok
			}},
		Case{ID: "BAT-SYNC-33", Module: "cpsync", Threat: "ST-49",
			Attack:   "antiDowngrade false com control plane + segunda assinatura local",
			Expected: "refuse floor.ANTI_DOWNGRADE",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				p := f.syncPayload(1)
				p["policy"].(map[string]any)["antiDowngrade"] = false
				d := f.verify(syncSign(t, p, f.ctl(), f.loc()))
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "floor.ANTI_DOWNGRADE"
			}},
		Case{ID: "BAT-SYNC-34", Module: "cpsync", Threat: "ST-49",
			Attack:   "afrouxamentos disfarçados com uma assinatura: require dpop→dbsc-or-dpop, rota nova /pix/transfer/** só POST com dpop, monitor de 1 s a mais, acr trocado, rota nova /PIX/** em caixa alta",
			Expected: "refuse floor.SECOND_SIGNATURE em todas",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				r1 := syncRoutes()
				r1[1] = map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dbsc-or-dpop"}
				r2 := append(syncRoutes(), map[string]any{"id": "pix-transfer", "match": "/pix/transfer/**", "methods": []any{"POST"}, "require": "dpop"})
				r3 := syncRoutes()
				r3[0].(map[string]any)["acr"] = "1"
				r4 := append(syncRoutes(), map[string]any{"id": "pix-upper", "match": "/PIX/**", "require": "dpop"})
				v := map[string]cpsync.Decision{
					"require":     f.verify(syncSign(t, f.syncPayload(1, r1...), f.ctl())),
					"nova-POST":   f.verify(syncSign(t, f.syncPayload(1, r2...), f.ctl())),
					"acr":         f.verify(syncSign(t, f.syncPayload(1, r3...), f.ctl())),
					"caixa-/PIX/": f.verify(syncSign(t, f.syncPayload(1, r4...), f.ctl())),
				}
				// monitor estendido em 1 s: estado com pix em monitor
				mon := map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2",
					"mode": "monitor", "owner": "team", "setAt": "2027-01-10T00:00:00Z", "expiresAt": "2027-01-20T00:00:00Z"}
				st, err := cpsync.StateFromJSON(map[string]any{"version": int64(0), "digest": "", "jwks": map[string]any{"keys": []any{syncIDP1()}},
					"policy": map[string]any{"antiDowngrade": true, "routes": []any{mon, syncRoutes()[1]}}})
				if err != nil {
					t.Fatal(err)
				}
				mon2 := map[string]any{}
				for k, x := range mon {
					mon2[k] = x
				}
				mon2["expiresAt"] = "2027-01-20T00:00:01Z"
				v["monitor+1s"] = cpsync.Verify(syncSign(t, f.syncPayload(1, mon2, syncRoutes()[1]), f.ctl()), st, f.floor, f.now)
				return syncAll(v, cpsync.KindRefuse, "floor.SECOND_SIGNATURE")
			}},
		Case{ID: "BAT-SYNC-35", Module: "cpsync", Threat: "ST-48",
			Attack:   "bundle válido emitido para outra org (control plane serve o bundle de outro tenant)",
			Expected: "refuse bundle.ORG_MISMATCH",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				p := f.syncPayload(1)
				p["org"] = "other"
				d := f.verify(syncSign(t, p, f.syncSignerRoot()))
				return syncDesc(d), d.Kind == cpsync.KindRefuse && d.Reason == "bundle.ORG_MISMATCH"
			}},
		Case{ID: "BAT-SYNC-36", Module: "cpsync", Threat: "BK-R17",
			Attack:   "bundle com membro de código/binário (gateBinary no topo, script na rota) assinado pela raiz",
			Expected: "refuse bundle.UNKNOWN_FIELD",
			Run: func(t *testing.T) (string, bool) {
				f := syncLoad(t)
				p1 := f.syncPayload(1)
				p1["gateBinary"] = "AAAA"
				r := syncRoutes()
				r[1].(map[string]any)["script"] = "os.exit(0)"
				v := map[string]cpsync.Decision{
					"topo": f.verify(syncSign(t, p1, f.syncSignerRoot())),
					"rota": f.verify(syncSign(t, f.syncPayload(1, r...), f.syncSignerRoot())),
				}
				return syncAll(v, cpsync.KindRefuse, "bundle.UNKNOWN_FIELD")
			}},
	)
}

func (f syncFix) syncSignerRoot() syncSigner { return syncSigner{key: f.root, role: "control"} }
