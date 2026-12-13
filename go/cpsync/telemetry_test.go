// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Critério 5 (BK-R16): a telemetria upstream só tem contagens por rota e motivo, nunca token, proof, cookie,
// certificado ou id de usuário.
func TestTelemetryCarriesOnlyAggregatedCounts(t *testing.T) {
	// token e proof com a forma de JWS montados em tempo de execução: o teste precisa da forma, não de um
	// literal com cara de credencial no código (o gitleaks o trataria como segredo).
	token := fakeJWS(`{"alg":"ES256"}`, `{"sub":"user-42"}`, "sig")
	proof := fakeJWS(`{"typ":"dpop+jwt"}`, `{"jti":"x"}`, "proof")
	const (
		cookie = "session=abcdef0123456789"
		cert   = "MIIBoTCCAUegAwIBAgIUaM4v4B"
		user   = "user-42"
	)
	tel := NewTelemetry(time.Unix(1_800_000_000, 0))
	at := time.Unix(1_800_000_100, 0)
	for i := 0; i < 3; i++ {
		tel.Record(gate.DecisionRecord{At: at, RID: "rid-" + token, Caller: cookie, Method: "POST", Route: "pix", Mode: "enforce",
			Decision: "deny", Status: 401, Reason: "proof.SIGNATURE", JKT: proof, DeviceID: "device-" + user, X5t: cert, SubHash: user, ConfigHash: "h"})
	}
	tel.Record(gate.DecisionRecord{At: at, Route: "pix", Decision: "allow", Status: 200, SubHash: user})
	// rota ou motivo com texto livre não vira canal de vazamento
	tel.Record(gate.DecisionRecord{At: at, Route: "rota " + token, Decision: "deny", Status: 403, Reason: cookie})
	out := string(tel.Snapshot(time.Unix(1_800_000_200, 0)))
	for _, bad := range []string{token, proof, cookie, cert, user, "eyJ", "rid-", "device-", "session"} {
		if strings.Contains(out, bad) {
			t.Fatalf("telemetria com %q: %s", bad, out)
		}
	}
	m, err := jsonstrict.ParseObject(out)
	if err != nil {
		t.Fatal(err)
	}
	for k := range m {
		if k != "v" && k != "from" && k != "to" && k != "counts" {
			t.Fatalf("membro inesperado %q", k)
		}
	}
	got := map[string]int64{}
	for _, c := range m["counts"].([]any) {
		e := c.(map[string]any)
		for k := range e {
			if k != "route" && k != "decision" && k != "reason" && k != "n" {
				t.Fatalf("membro inesperado na contagem: %q", k)
			}
		}
		got[e["route"].(string)+"|"+e["decision"].(string)+"|"+e["reason"].(string)] = e["n"].(int64)
	}
	if got["pix|deny|proof.SIGNATURE"] != 3 || got["pix|allow|"] != 1 || got["other|deny|other"] != 1 {
		t.Fatalf("contagens: %v", got)
	}
	// janela nova depois do snapshot
	if again := string(tel.Snapshot(time.Unix(1_800_000_300, 0))); strings.Contains(again, "pix") {
		t.Fatalf("snapshot não zerou: %s", again)
	}
}

func TestTeeSendsToEveryLog(t *testing.T) {
	a, b := NewTelemetry(time.Unix(0, 0)), NewTelemetry(time.Unix(0, 0))
	Tee(a, nil, b).Record(gate.DecisionRecord{Route: "x", Decision: "allow", Status: 200})
	if !strings.Contains(string(a.Snapshot(time.Unix(1, 0))), `"route":"x"`) || !strings.Contains(string(b.Snapshot(time.Unix(1, 0))), `"route":"x"`) {
		t.Fatal("tee não repassou")
	}
}

func TestCRLExtensionOnlyRestricts(t *testing.T) {
	crl := NewCRLExtension()
	x5t := b64u.EncodeToString(make([]byte, 32))
	crl.Set([]string{x5t})
	ctx := &gate.Context{X5tS256: &x5t, RouteID: "pix", Mode: "enforce"}
	d, err := crl.Review(ctx, gate.Decision{Forward: true, Kind: "allow", Status: 200, RouteID: "pix", Mode: "enforce"})
	if err != nil || d == nil || d.Forward || d.Status != 403 || d.Reason != "mtls.REVOKED" {
		t.Fatalf("%+v %v", d, err)
	}
	if d, _ := crl.Review(ctx, gate.Decision{Kind: "deny", Status: 401, Reason: "proof.MISSING"}); d != nil {
		t.Fatal("mexeu numa recusa")
	}
	other := b64u.EncodeToString(append(make([]byte, 31), 1))
	if d, _ := crl.Review(&gate.Context{X5tS256: &other}, gate.Decision{Forward: true, Kind: "allow", Status: 200}); d != nil {
		t.Fatal("recusou certificado não revogado")
	}
	if d, _ := crl.Review(&gate.Context{}, gate.Decision{Forward: true, Kind: "allow", Status: 200}); d != nil {
		t.Fatal("recusou sem certificado")
	}
}

func TestConfigDefaultsOffAndTelemetryOptIn(t *testing.T) {
	cf := loadContract(t)
	_ = cf
	base := `{"enabled":true,"url":"https://cp.example.com/v1/bundle","certFile":"/etc/possessio/sync/gate.crt","keyFile":"/etc/possessio/sync/gate.key",
"serverCaFile":"/etc/possessio/sync/infra-ca.pem","stateDir":"/var/lib/possessio/sync","floor":{"roots":[{"kty":"EC","crv":"P-256","x":"sV_cCkow1ENz4F4SEIHHy73rd8fIHmAD4bKIZgtdhbw","y":"GRsNNshxWb8T-X0lXG-aS8MZ5XCjtKlVoDrNTyjO7IU"}],"secondSigners":[]}`
	c, err := ParseConfig(base + `}`)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enabled || c.Telemetry.Enabled || c.Interval != 5*time.Minute {
		t.Fatalf("%+v", c)
	}
	if _, err := ParseConfig(base + `,"telemetry":{"enabled":true,"url":"http://cp.example.com/t"}}`); err == nil {
		t.Fatal("telemetria aceitou http://")
	}
	if _, err := ParseConfig(base + `,"pushPolicy":true}`); err == nil {
		t.Fatal("aceitou membro desconhecido")
	}
	if _, err := ParseConfig(strings.Replace(base, "https://cp", "http://cp", 1) + `}`); err == nil {
		t.Fatal("pull aceitou http://")
	}
	for _, bad := range []string{`"sync/infra-ca.pem"`, `"/etc/possessio/sync/../infra-ca.pem"`, `"/etc/possessio//sync/infra-ca.pem"`} {
		if _, err := ParseConfig(strings.Replace(base, `"/etc/possessio/sync/infra-ca.pem"`, bad, 1) + `}`); err == nil {
			t.Fatalf("serverCaFile %s aceito: o caminho precisa ser absoluto e limpo", bad)
		}
	}
	off, err := ParseConfig(`{"enabled":false}`)
	if err != nil || off.Enabled {
		t.Fatalf("desligado: %+v %v", off, err)
	}
}

// fakeJWS junta cabeçalho, payload e assinatura em base64url sem preenchimento, como um JWS compacto.
func fakeJWS(header, payload, sig string) string {
	b := base64.RawURLEncoding
	return b.EncodeToString([]byte(header)) + "." + b.EncodeToString([]byte(payload)) + "." + b.EncodeToString([]byte(sig))
}
