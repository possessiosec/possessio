// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gatehost

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/deceive/zone"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/reonboard"
)

var (
	ctlSigner = cpsync.Signer{Role: "control", Kid: "kid-control"}
	locSigner = cpsync.Signer{Role: "local", Kid: "kid-local"}
)

// BK-O18: a postura e a política de aparelho chegam pelo bundle; apertar vale com a assinatura de controle, afrouxar
// precisa também da local, e o motor confere de novo (uma falha do sync não basta para afrouxar).
// ST-853: bundle com uma assinatura não afrouxa a política de aparelho nem desliga o DBSC.
func TestApplyFromBundleOnlyTightensWithOneSignature(t *testing.T) {
	w := newWorld(t)
	review := w.clock.Now().Add(7 * 24 * time.Hour)
	lock := cpsync.ReonboardSpec{DeviceLock: "under-attack"}
	if err := Apply(w.eng, cpsync.ReonboardUpdate{Version: 1, Posture: cpsync.PostureSpec{Value: "normal"}, Policy: &lock,
		Signers: []cpsync.Signer{ctlSigner}}); err != nil {
		t.Fatal(err)
	}
	if p := w.eng.Policy(); p.DeviceLock != reonboard.LockUnderAttack || p.Kind != reonboard.OneToMany || p.MaxPasskeysPerAccount != 5 {
		t.Fatalf("política: %+v", p)
	}
	att := cpsync.PostureSpec{Value: "paranoia", Owner: "soc", ReviewBy: review, CRSLevel: 3}
	if err := Apply(w.eng, cpsync.ReonboardUpdate{Version: 2, Posture: att, Policy: &lock, Signers: []cpsync.Signer{ctlSigner}}); err != nil {
		t.Fatal(err)
	}
	if st := w.eng.Posture(); !st.Paranoid() || st.CRSLevel != 3 || st.Owner != "soc" || !w.eng.Policy().Locked(true) {
		t.Fatalf("postura: %+v", st)
	}
	// reaplicar o mesmo bundle não muda nada nem falha
	if err := Apply(w.eng, cpsync.ReonboardUpdate{Version: 3, Posture: att, Policy: &lock, Signers: []cpsync.Signer{ctlSigner}}); err != nil {
		t.Fatal(err)
	}
	// afrouxar com uma assinatura: sair da paranoia, desligar a regra, baixar o CRS
	off := cpsync.ReonboardSpec{DeviceLock: "off"}
	for _, u := range []cpsync.ReonboardUpdate{
		{Version: 4, Posture: cpsync.PostureSpec{Value: "normal"}, Policy: &lock, Signers: []cpsync.Signer{ctlSigner}},
		{Version: 4, Posture: att, Policy: &off, Signers: []cpsync.Signer{ctlSigner}},
		{Version: 4, Posture: cpsync.PostureSpec{Value: "paranoia", Owner: "soc", ReviewBy: review, CRSLevel: 1}, Policy: &lock, Signers: []cpsync.Signer{ctlSigner}},
		{Version: 4, Posture: att, Policy: &cpsync.ReonboardSpec{Cardinality: "many_to_many", DeviceLock: "under-attack"}, Signers: []cpsync.Signer{ctlSigner}},
		{Version: 4, Posture: att, Policy: &cpsync.ReonboardSpec{DeviceLock: "under-attack", DBSC: "off"}, Signers: []cpsync.Signer{ctlSigner}},
	} {
		if err := Apply(w.eng, u); err == nil {
			t.Errorf("afrouxou com uma assinatura: %+v", u)
		}
	}
	if !w.eng.Posture().Paranoid() || w.eng.Posture().CRSLevel != 3 || w.eng.Policy().DeviceLock != reonboard.LockUnderAttack ||
		!w.eng.Policy().NeedsDBSC() {
		t.Fatal("estado mudou depois de recusa")
	}
	if err := Apply(w.eng, cpsync.ReonboardUpdate{Version: 5, Posture: cpsync.PostureSpec{Value: "normal"}, Policy: &off,
		Signers: []cpsync.Signer{ctlSigner, locSigner}}); err != nil {
		t.Fatal(err)
	}
	if w.eng.Posture().Paranoid() || w.eng.Policy().DeviceLock != reonboard.LockOff {
		t.Fatal("duas assinaturas não afrouxaram")
	}
	// bundle gravado recusado no reinício: só a postura vem, a política fica
	if err := Apply(w.eng, cpsync.ReonboardUpdate{Version: 6, Posture: att, Signers: []cpsync.Signer{ctlSigner}}); err != nil ||
		!w.eng.Posture().Paranoid() || w.eng.Policy().DeviceLock != reonboard.LockOff {
		t.Fatalf("hold: %v %+v", err, w.eng.Policy())
	}
}

func TestLocalPolicyParameter(t *testing.T) { // BK-O56
	p, signers, err := PolicyChange([]byte(`{"cardinality":"one_to_one","deviceLock":"always"}`))
	if err != nil || p.Kind != reonboard.OneToOne || p.DeviceLock != reonboard.LockAlways || p.MaxPasskeysPerAccount != 1 ||
		len(signers) != 1 || signers[0].Role != reonboard.RoleLocal {
		t.Fatalf("%+v %v %v", p, signers, err)
	}
	p, _, err = PolicyChange([]byte(`{}`))
	if err != nil || p.Kind != reonboard.OneToMany || p.DeviceLock != reonboard.LockOff || p.MaxPasskeysPerAccount != 5 {
		t.Fatalf("padrão: %+v %v", p, err)
	}
	for _, bad := range []string{`{"deviceLock":"sometimes"}`, `{"cardinality":"one_to_one","maxPasskeysPerAccount":3}`,
		`{"maxAccountsPerPasskey":2}`, `{"maxPasskeysPerAccount":50}`, `{"extra":1}`, `{"deviceLock":""}`, `[]`} {
		if _, _, err := PolicyChange([]byte(bad)); err == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
}

type divertEngine struct{ stubEngine }

func (*divertEngine) Handle(context.Context, reonboard.Request) reonboard.Response {
	h := http.Header{}
	h.Add("Set-Cookie", "app_session=; Max-Age=0")
	return reonboard.Response{Status: 403, Header: h, Body: []byte(`{"error":"policy_violation"}`), Divert: true, DivertID: "div-1", DivertSignal: reonboard.S1}
}

type fakeDecoy struct{ got []zone.ZoneRequest }

func (d *fakeDecoy) Handle(req zone.ZoneRequest) zone.Handled {
	d.got = append(d.got, req)
	return zone.Handled{Response: zone.FakeResponse{Status: 200, Headers: map[string]string{"content-type": "application/json", "Set-Cookie": "x=y"},
		Body: []byte(`{"balance":"1000.00"}`)}}
}

// BK-O64: com zona, o aparelho desviado recebe a resposta falsa dela, sem cookie e sem encaminhar; sem zona, a recusa.
// ST-854: o engano responde sem cookie e sem encaminhar.
func TestDivertAnsweredByTheDecoy(t *testing.T) {
	ctx := &gate.Context{Path: "/account", Request: &gate.CheckRequest{Method: "get", RawPath: "/account?x=1",
		Headers: map[string][]string{"cookie": {"app_session=s"}}, SourceAddress: "203.0.113.7"}}
	h, err := New(&divertEngine{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := h.Handle(ctx, false)
	if err != nil || d.Forward || d.Status != 403 || d.Reason == "reonboard.DIVERT" {
		t.Fatalf("sem zona: %+v %v", d, err)
	}
	z := &fakeDecoy{}
	h.WithDecoy(z)
	d, err = h.Handle(ctx, false)
	if err != nil || d.Forward || d.Kind != "respond" || d.Status != 200 || d.Reason != "reonboard.DIVERT" || !strings.Contains(d.Body, "balance") ||
		len(d.ResponseCookies) != 0 || d.ResponseHeaders["set-cookie"] != "" || d.ResponseHeaders["cache-control"] != "no-store" {
		t.Fatalf("com zona: %+v %v", d, err)
	}
	if len(z.got) != 1 || z.got[0].SessionID != "div-1" || z.got[0].Source != "203.0.113.0/24" || z.got[0].Signal != "reonboard.S1" ||
		z.got[0].Method != "GET" || z.got[0].PathAndQuery != "/account?x=1" {
		t.Fatalf("pedido à zona: %+v", z.got)
	}
}
