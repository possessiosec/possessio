// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vault

import (
	"bytes"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/history"
)

// BK-EV02, BK-EV03: abrir uma sessão do cofre nunca entra em pânico, qualquer que seja o arquivo.
func FuzzVaultOpenNeverPanics(f *testing.F) {
	f.Add(`{"format":"possessio-vault/1","session":"ZGVjZWl2ZS1zZXNzaW9uLTAx","kid":"v1","wrapped":"AAAA"}`, `{"seq":1,"ts":"x","ct":"AAAA","prev":"p","hash":"h"}`)
	ring, _ := history.NewKeyring(map[string][]byte{"v1": bytes.Repeat([]byte{7}, 32)}, "v1")
	f.Fuzz(func(t *testing.T, header, records string) {
		recs := strings.Split(records, "\n")
		_, _ = Open(header, recs, ring)
		if h, err := ParseHeader(header); err == nil {
			_ = VerifyChain(h, recs)
		}
	})
}

// BK-EV09: a máscara nunca entra em pânico, é idempotente e nunca deixa valor de cabeçalho de credencial.
func FuzzRedactIsIdempotent(f *testing.F) {
	f.Add("/v1/x?token=abc&page=2", "authorization", "Bearer abcdefghijkl", "application/json", `{"password":"x","q":[1,"eyJhbGciOiJub25lIn0.eyJhIjoxfQ."]}`)
	f.Add("/reset/eyJhbGciOiJub25lIn0.eyJhIjoxfQ.?a", "x-auth-token", "v", "application/x-www-form-urlencoded", "user=a&password=b&c")
	f.Fuzz(func(t *testing.T, target, hname, hval, ctype, body string) {
		r := Redact(Record{Method: "POST", Target: target, ReqHeaders: [][2]string{{hname, hval}, {"content-type", ctype}}, ReqBody: []byte(body)})
		if again := Redact(r); again.Target != r.Target || !bytes.Equal(again.ReqBody, r.ReqBody) || again.ReqHeaders[0] != r.ReqHeaders[0] ||
			again.ReqHeaders[1] != r.ReqHeaders[1] {
			t.Fatalf("não idempotente: %+v -> %+v", r, again)
		}
		if CredentialHeaders[strings.ToLower(hname)] && r.ReqHeaders[0][1] != Redacted {
			t.Fatalf("credencial ficou: %q", r.ReqHeaders[0][1])
		}
	})
}

// O resumo lê textos claros com o parser estrito sem entrar em pânico.
func FuzzSummarizeNeverPanics(f *testing.F) {
	f.Add(`{"at":"2026-12-01T10:00:00Z","method":"GET","target":"/x?a=1","req_headers":null,"req_body":null,"req_truncated":false,"status":200,"resp_headers":[["a","b"]],"resp_body":"e30=","resp_truncated":false}`)
	f.Fuzz(func(t *testing.T, pt string) {
		_, _ = Summarize("ZGVjZWl2ZS1zZXNzaW9uLTAx", [][]byte{[]byte(pt)})
	})
}
