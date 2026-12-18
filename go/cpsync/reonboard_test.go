// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// BK-O18, BK-O56..O58: o membro reonboard e os opcionais da postura no bundle; o que não é conhecido é recusado.
func TestReonboardMembersParse(t *testing.T) {
	base := func(ro any) map[string]any {
		return map[string]any{"antiDowngrade": true, "routes": []any{}, "reonboard": ro}
	}
	p, err := PolicyFromJSON(base(map[string]any{"cardinality": "many_to_many", "maxAccountsPerPasskey": int64(2), "deviceLock": "under-attack"}))
	if err != nil || p.Reonboard.Cardinality != "many_to_many" || p.Reonboard.MaxAccountsPerPasskey != 2 || p.Reonboard.DeviceLock != "under-attack" {
		t.Fatalf("%+v %v", p.Reonboard, err)
	}
	if n := (ReonboardSpec{}).Normal(); !reflect.DeepEqual(n, ReonboardSpec{Cardinality: "one_to_many", MaxPasskeysPerAccount: 5, MaxAccountsPerPasskey: 1, DeviceLock: "off", DBSC: "required", Binding: "passkey", PresumeDays: 30, Mode: "enforce"}) {
		t.Fatalf("padrão %+v", n)
	}
	for _, bad := range []map[string]any{
		{"deviceLock": "sometimes"}, {"cardinality": "two"}, {"mode": "panic"}, {"maxPasskeysPerAccount": int64(0)},
		{"maxPasskeysPerAccount": int64(21)}, {"maxAccountsPerPasskey": int64(2)}, {"cardinality": "one_to_one", "maxPasskeysPerAccount": int64(2)},
		{"deviceLock": ""}, {"deviceLock": true}, {"dbsc": "maybe"}, {"dbsc": ""},
	} {
		if _, err := PolicyFromJSON(base(bad)); err == nil {
			t.Errorf("aceitou %v", bad)
		}
	}
	if _, err := PolicyFromJSON(base(map[string]any{"groups": []any{}})); err == nil || !strings.Contains(err.Error(), "desconhecido") {
		t.Fatalf("membro desconhecido: %v", err)
	}
	review := "2027-01-01T00:00:00Z"
	pp, err := PolicyFromJSON(map[string]any{"antiDowngrade": true, "routes": []any{},
		"posture": map[string]any{"value": "paranoia", "owner": "soc", "reviewBy": review, "lookbackDays": int64(7), "crsLevel": int64(3)}})
	if err != nil || pp.Posture.LookbackDays != 7 || pp.Posture.CRSLevel != 3 {
		t.Fatalf("%+v %v", pp.Posture, err)
	}
	for _, bad := range []map[string]any{
		{"value": "paranoia", "owner": "soc", "reviewBy": review, "crsLevel": int64(5)},
		{"value": "paranoia", "owner": "soc", "reviewBy": review, "lookbackDays": int64(91)},
		{"value": "normal", "crsLevel": int64(2)},
	} {
		if _, err := PolicyFromJSON(map[string]any{"antiDowngrade": true, "routes": []any{}, "posture": bad}); err == nil {
			t.Errorf("aceitou postura %v", bad)
		}
	}
}

// Afrouxar a política de aparelho ou baixar o CRS sob ataque é afrouxamento: pede a segunda assinatura (BK-R14).
func TestReonboardLoosenings(t *testing.T) {
	st := &State{Policy: Policy{AntiDowngrade: true, Reonboard: ReonboardSpec{DeviceLock: "always"},
		Posture: PostureSpec{Value: "paranoia", Owner: "soc", CRSLevel: 3}}}
	for name, next := range map[string]Policy{
		"lock":        {AntiDowngrade: true, Reonboard: ReonboardSpec{DeviceLock: "under-attack"}, Posture: st.Policy.Posture},
		"absent":      {AntiDowngrade: true, Posture: st.Policy.Posture},
		"cardinality": {AntiDowngrade: true, Reonboard: ReonboardSpec{DeviceLock: "always", Cardinality: "many_to_many"}, Posture: st.Policy.Posture},
		"passkeys":    {AntiDowngrade: true, Reonboard: ReonboardSpec{DeviceLock: "always", MaxPasskeysPerAccount: 9}, Posture: st.Policy.Posture},
		"mode":        {AntiDowngrade: true, Reonboard: ReonboardSpec{DeviceLock: "always", Mode: "monitor"}, Posture: st.Policy.Posture},
		"dbsc":        {AntiDowngrade: true, Reonboard: ReonboardSpec{DeviceLock: "always", DBSC: "off"}, Posture: st.Policy.Posture},
		"crs":         {AntiDowngrade: true, Reonboard: ReonboardSpec{DeviceLock: "always"}, Posture: PostureSpec{Value: "paranoia", Owner: "soc", CRSLevel: 1}},
	} {
		if l := Loosenings(st, &Bundle{Policy: next, Trust: st.Trust}); len(l) == 0 {
			t.Errorf("%s: não contou como afrouxar", name)
		}
	}
	tight := Policy{AntiDowngrade: true, Reonboard: ReonboardSpec{DeviceLock: "always", Cardinality: "one_to_one"},
		Posture: PostureSpec{Value: "paranoia", Owner: "soc", CRSLevel: 4}}
	if l := Loosenings(st, &Bundle{Policy: tight, Trust: st.Trust}); len(l) != 0 {
		t.Fatalf("apertar contou como afrouxar: %v", l)
	}
	if d := DiffSummary(&State{}, &Bundle{Policy: tight}); !strings.Contains(d, "reonboard one_to_many/off->one_to_one/always") {
		t.Fatalf("diff %q", d)
	}
}

// O executor leva postura, política e assinantes ao re-onboarding; falha vira alarme, nunca silêncio.
func TestRunnerAppliesReonboard(t *testing.T) {
	w := newWorld(t)
	var got []ReonboardUpdate
	fail := false
	r, err := NewRunner(RunnerOptions{Floor: w.f.floor, Baseline: w.f.initial, Store: NewStore(w.dir), Fetcher: w.fetch,
		Target: w.target, Sink: w.sink, Clock: func() time.Time { return w.now },
		Reonboard: func(u ReonboardUpdate) error {
			got = append(got, u)
			if fail {
				return errors.New("afrouxa com uma assinatura")
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	p := w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour))
	pol := p["policy"].(map[string]any)
	pol["posture"] = map[string]any{"value": "paranoia", "owner": "soc-oncall", "reviewBy": w.now.Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)}
	pol["reonboard"] = map[string]any{"deviceLock": "under-attack"}
	w.fetch.body, w.fetch.err = signBundle(t, p, w.f.control), nil
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatalf("%s %s", d.Kind, d.Reason)
	}
	if len(got) != 1 || !got[0].Posture.Paranoia() || got[0].Policy == nil || got[0].Policy.DeviceLock != "under-attack" ||
		len(got[0].Signers) != 1 || got[0].Signers[0].Role != "control" {
		t.Fatalf("%+v", got)
	}
	// desligar a regra com uma assinatura não chega ao motor: o sync recusa antes
	pol["reonboard"] = map[string]any{"deviceLock": "off"}
	p["version"] = int64(2)
	w.fetch.body = signBundle(t, p, w.f.control)
	if d := r.Tick(context.Background()); d.Kind == KindApply || len(got) != 1 {
		t.Fatalf("afrouxou com uma assinatura: %s %d", d.Kind, len(got))
	}
	fail = true
	pol["reonboard"] = map[string]any{"deviceLock": "always"}
	p["version"] = int64(3)
	w.fetch.body = signBundle(t, p, w.f.control)
	r.Tick(context.Background())
	if !slices.Contains(w.sink.kinds(), "cpsync.reonboard_failed") {
		t.Fatalf("sem alarme: %v", w.sink.kinds())
	}
}

// BK-O59, BK-O67, BK-O68: ligação, presunção e liberações no bundle; liberação nova ou mais larga afrouxa, tirar aperta.
// ST-853, ST-858: bundle com uma assinatura não abre liberação.
func TestReonboardGrantsParseAndLoosen(t *testing.T) {
	pk := "cred:" + strings.Repeat("A", 43)
	g := map[string]any{"id": "g1", "passkey": pk, "accounts": int64(2), "createdAt": "2026-12-10T00:00:00Z", "until": "2026-12-17T00:00:00Z"}
	base := func(ro map[string]any) map[string]any {
		return map[string]any{"antiDowngrade": true, "routes": []any{}, "reonboard": ro}
	}
	p, err := PolicyFromJSON(base(map[string]any{"deviceLock": "always", "binding": "device", "presumeDays": int64(45), "grants": []any{g}}))
	if err != nil || p.Reonboard.Binding != "device" || p.Reonboard.PresumeDays != 45 || len(p.Reonboard.Grants) != 1 ||
		p.Reonboard.Grants[0].Accounts != 2 || p.Reonboard.Grants[0].Passkey != pk {
		t.Fatalf("%+v %v", p.Reonboard, err)
	}
	clone := func(over map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range g {
			m[k] = v
		}
		for k, v := range over {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	for _, bad := range []map[string]any{
		clone(map[string]any{"until": "2027-06-01T00:00:00Z"}), clone(map[string]any{"passkey": nil}), clone(map[string]any{"accounts": int64(21)}),
		clone(map[string]any{"accounts": nil}), clone(map[string]any{"role": "admin"}), clone(map[string]any{"passkey": "x"}),
		clone(map[string]any{"until": nil}), clone(map[string]any{"extra": "1"}),
	} {
		if _, err := PolicyFromJSON(base(map[string]any{"grants": []any{bad}})); err == nil {
			t.Errorf("aceitou %v", bad)
		}
	}
	if _, err := PolicyFromJSON(base(map[string]any{"grants": []any{g, g}})); err == nil {
		t.Error("aceitou id repetido")
	}
	if _, err := PolicyFromJSON(base(map[string]any{"presumeDays": int64(10)})); err == nil {
		t.Error("aceitou presunção abaixo de 30 dias")
	}
	if _, err := PolicyFromJSON(base(map[string]any{"grants": []any{clone(map[string]any{"role": "operator", "accounts": nil})}})); err != nil {
		t.Errorf("operador sem teto de contas: %v", err)
	}
	st := &State{Policy: Policy{AntiDowngrade: true, Reonboard: p.Reonboard}}
	wider := p.Reonboard
	wider.Grants = []GrantSpec{p.Reonboard.Grants[0]}
	wider.Grants[0].Accounts = 5
	for name, next := range map[string]ReonboardSpec{
		"grant nova":    {DeviceLock: "always", Binding: "device", PresumeDays: 45, Grants: append([]GrantSpec{{ID: "g2", Passkey: pk, Accounts: 1}}, p.Reonboard.Grants...)},
		"grant larga":   wider,
		"ligação":       {DeviceLock: "always", Binding: "passkey", PresumeDays: 45, Grants: p.Reonboard.Grants},
		"presume menor": {DeviceLock: "always", Binding: "device", PresumeDays: 30, Grants: p.Reonboard.Grants},
	} {
		if l := Loosenings(st, &Bundle{Policy: Policy{AntiDowngrade: true, Reonboard: next}, Trust: st.Trust}); len(l) == 0 {
			t.Errorf("%s: não contou como afrouxar", name)
		}
	}
	tight := ReonboardSpec{DeviceLock: "always", Binding: "both", PresumeDays: 60}
	if l := Loosenings(st, &Bundle{Policy: Policy{AntiDowngrade: true, Reonboard: tight}, Trust: st.Trust}); len(l) != 0 {
		t.Fatalf("tirar a liberação e apertar contou como afrouxar: %v", l)
	}
}
