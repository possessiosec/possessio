// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package botauth

import (
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// A conferência nunca entra em pânico e nunca dá Verified sem diretório que conheça o agente.
// BK-WBA08; ST-805
func FuzzCheck(f *testing.F) {
	f.Add(`sig1=("@authority" "signature-agent";key="sig1");created=1;expires=2;keyid="k";tag="web-bot-auth"`, `sig1=:AAAA:`, `sig1="https://a.example.com"`)
	f.Add(`sig1=("@authority");tag="web-bot-auth"`, `sig1=:`, `"https://a.example.com"`)
	f.Add(`a=(), b=("x";k=?1);tag=token`, `a=:/w==:`, `a=1`)
	f.Fuzz(func(t *testing.T, in, sig, agent string) {
		clock := func() time.Time { return time.Unix(1, 0) }
		v, err := New(Config{Clock: clock, Replay: server.NewMemoryReplayCache(clock)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := v.Check(Request{Method: "GET", Authority: "a.example.com", RawPath: "/", Headers: map[string][]string{
			"signature-input": {in}, "signature": {sig}, "signature-agent": {agent},
		}})
		if r.Status == Verified {
			t.Fatalf("Verified sem diretório: %+v", r)
		}
	})
}

// O leitor do diretório nunca entra em pânico e só devolve chaves com impressão.
// BK-WBA05, BK-WBA08; ST-805
func FuzzParseDirectory(f *testing.F) {
	f.Add(`{"agents":[{"url":"https://a.example.com","keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}]}`)
	f.Add(`{"agents":[]}`)
	f.Fuzz(func(t *testing.T, doc string) {
		d, err := ParseDirectory(doc)
		if err != nil {
			return
		}
		for _, ks := range d.keys {
			for th, k := range ks {
				if th == "" || th != k.Thumbprint || k.Pub == nil {
					t.Fatalf("chave sem impressão: %+v", k)
				}
			}
		}
	})
}
