// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http/httptest"
	"testing"
	"time"
)

// TestSqueezeInflatesWithinCap (BK-TRAP22, ST-994, ST-995): o corpo comprimido é pequeno e descomprime até o teto,
// não além; uma passada só, sem recursão.
func TestSqueezeInflatesWithinCap(t *testing.T) {
	for _, mib := range []int{1, 8, 64} {
		sq := NewSqueeze(SqueezeConfig{MaxInflatedBytes: mib << 20})
		resp, ok := sq.Apply("gzip, deflate, br", FakeResponse{Status: 200, Headers: map[string]string{"content-type": "application/json"}, Body: []byte(`{"a":1}`)})
		if !ok || resp.Headers["content-encoding"] != "gzip" {
			t.Fatalf("%d MiB: não aplicou", mib)
		}
		if len(resp.Body) > 1<<20 {
			t.Fatalf("%d MiB: corpo comprimido grande demais (%d)", mib, len(resp.Body))
		}
		zr, err := gzip.NewReader(bytes.NewReader(resp.Body))
		if err != nil {
			t.Fatal(err)
		}
		// lê com um teto acima do esperado: se fosse recursivo ou sem fim, passaria do teto
		n, err := io.Copy(io.Discard, io.LimitReader(zr, int64(mib)<<20+4096))
		if err != nil {
			t.Fatal(err)
		}
		if n > int64(mib)<<20 {
			t.Fatalf("%d MiB: inflou além do teto (%d bytes)", mib, n)
		}
		if n < int64(mib)<<20-1<<20 {
			t.Fatalf("%d MiB: inflou de menos (%d bytes)", mib, n)
		}
	}
}

// TestSqueezeOnlyForGzipClients (BK-TRAP22): só a quem anuncia gzip; não mexe em erro, corpo vazio ou já codificado.
func TestSqueezeOnlyForGzipClients(t *testing.T) {
	sq := NewSqueeze(DefaultSqueezeConfig())
	body := []byte("conteúdo")
	for _, ae := range []string{"", "identity", "deflate, br", "gzip;q=0"} {
		if _, ok := sq.Apply(ae, FakeResponse{Status: 200, Body: body}); ok {
			t.Fatalf("aplicou sem gzip aceito: %q", ae)
		}
	}
	for _, ae := range []string{"gzip", "gzip, deflate", "*", "GZIP", "deflate, gzip;q=1.0"} {
		if _, ok := sq.Apply(ae, FakeResponse{Status: 200, Body: body}); !ok {
			t.Fatalf("não aplicou com gzip aceito: %q", ae)
		}
	}
	if _, ok := sq.Apply("gzip", FakeResponse{Status: 404, Body: body}); ok {
		t.Fatal("aplicou em 404")
	}
	if _, ok := sq.Apply("gzip", FakeResponse{Status: 200, Body: nil}); ok {
		t.Fatal("aplicou em corpo vazio")
	}
	already := FakeResponse{Status: 200, Headers: map[string]string{"Content-Encoding": "br"}, Body: body}
	if _, ok := sq.Apply("gzip", already); ok {
		t.Fatal("aplicou sobre resposta já codificada")
	}
}

// TestSqueezeBadConfig (BK-TRAP22): teto fora de [1 MiB, 64 MiB] é recusado.
func TestSqueezeBadConfig(t *testing.T) {
	for _, bad := range []SqueezeConfig{{}, {MaxInflatedBytes: 1<<20 - 1}, {MaxInflatedBytes: 64<<20 + 1}} {
		if bad.Validate() == nil {
			t.Fatalf("configuração inválida aceita: %+v", bad)
		}
	}
}

// TestSqueezeInZoneServer (BK-TRAP22): ligada na zona, o servidor responde gzip à sessão desviada que aceita gzip, e
// o conteúdo real vai ao cofre antes da troca (não a bomba).
func TestSqueezeInZoneServer(t *testing.T) {
	ck := &fixedClock{now: t0}
	z := newTestZone(t, ck, nil, nil)
	z.EnableSecrets(testSecrets())
	z.EnableSqueeze(NewSqueeze(SqueezeConfig{MaxInflatedBytes: 2 << 20}))
	var recorded []byte
	rec := recorderFunc(func(_ string, _ RecordedRequest, resp FakeResponse) { recorded = resp.Body })
	srv, err := StartRecording("127.0.0.1:0", z, NewCapacityLimiter(8, 4), func(time.Duration) {}, rec, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	req := httptest.NewRequest("GET", "http://x/.env", nil)
	req.Header.Set(SessionHeader, "squeeze-session-aaaaaaaa")
	req.Header.Set(SourceHeader, "s1")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	w := httptest.NewRecorder()
	Handler(z, NewCapacityLimiter(8, 4), func(time.Duration) {}, rec, 0).ServeHTTP(w, req)
	res := w.Result()
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("sem gzip no transporte: %v", res.Header)
	}
	got, _ := io.ReadAll(res.Body)
	zr, err := gzip.NewReader(bytes.NewReader(got))
	if err != nil {
		t.Fatal(err)
	}
	// teto de 64 MiB: o teste mede a inflação, não precisa ler a bomba inteira
	n, _ := io.CopyN(io.Discard, zr, 64<<20)
	if n < 1<<20 {
		t.Fatalf("inflou de menos: %d", n)
	}
	if !bytes.Contains(recorded, []byte("DB_PASSWORD")) {
		t.Fatal("o cofre devia ter o .env real, não a bomba")
	}
	// cliente sem gzip recebe o conteúdo real
	req2 := httptest.NewRequest("GET", "http://x/.env", nil)
	req2.Header.Set(SessionHeader, "squeeze-session-bbbbbbbb")
	req2.Header.Set(SourceHeader, "s2")
	w2 := httptest.NewRecorder()
	Handler(z, NewCapacityLimiter(8, 4), func(time.Duration) {}, rec, 0).ServeHTTP(w2, req2)
	if w2.Result().Header.Get("Content-Encoding") == "gzip" {
		t.Fatal("mandou gzip a cliente que não anunciou")
	}
}

type recorderFunc func(session string, req RecordedRequest, resp FakeResponse)

func (f recorderFunc) Record(s string, req RecordedRequest, resp FakeResponse) { f(s, req, resp) }
