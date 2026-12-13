// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessiosec.com/possessio/go/botauth"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

const agentsDir = `{"agents":[{"url":"https://signer.example.com","keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}]}`

// BK-WBA07; ST-809
func TestAgentsVerifierLoadsAndKeepsTheLastGoodDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agents.json")
	if err := os.WriteFile(path, []byte(agentsDir), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	a, err := newAgents(gate.AgentsConfig{Mode: "observe", Directory: path, MaxAge: time.Minute}, clock, server.NewMemoryReplayCache(clock))
	if err != nil || a == nil {
		t.Fatalf("%v", err)
	}
	// diretório quebrado: mantém o último bom
	if err := os.WriteFile(path, []byte(`{"agents":[{"url":"http://x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if a.reload() {
		t.Fatal("aceitou diretório inválido")
	}
	r := a.v.Check(botauth.Request{Headers: map[string][]string{
		"signature-input": {`sig1=("@authority" "signature-agent";key="sig1");created=1800000000;expires=1800000060;keyid="kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";tag="web-bot-auth"`},
		"signature":       {"sig1=:" + "AAAA" + ":"},
		"signature-agent": {`sig1="https://signer.example.com"`},
	}, Authority: "app.example.com", RawPath: "/"})
	if r.Reason != botauth.ReasonSignature {
		t.Fatalf("o diretório bom sumiu: %+v", r)
	}
}

func TestAgentsOffBuildsNothing(t *testing.T) {
	a, err := newAgents(gate.AgentsConfig{Mode: "off"}, time.Now, server.NewMemoryReplayCache(time.Now))
	if err != nil || a != nil {
		t.Fatalf("%v %v", a, err)
	}
}

// BK-WBA07; ST-809
func TestAgentsBadDirectoryStopsTheStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newAgents(gate.AgentsConfig{Mode: "observe", Directory: path, MaxAge: time.Minute}, time.Now, server.NewMemoryReplayCache(time.Now)); err == nil {
		t.Fatal("subiu com diretório inválido")
	}
}
