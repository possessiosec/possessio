// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// BK-QC14, ST-1269: in observation the service decompresses a copy of a gzip or deflate answer, up to 1 MiB out and
// 100 bytes out per byte in; past either the answer is uninspectable. The customer's answer is never touched
// (TestObservationAnswerIsByteForByteTheSame has the gzip case).

func gz(t testing.TB, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// zeroBomb is a gzip body that decodes to members × 64 MiB of zeros. One member is compressed in pieces of 64 KiB and
// repeated (gzip readers read concatenated members as one stream), so no step of the test holds the decoded size.
func zeroBomb(t testing.TB, members int) []byte {
	t.Helper()
	var one bytes.Buffer
	w, err := gzip.NewWriterLevel(&one, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	piece := make([]byte, 64<<10)
	for range 1024 {
		if _, err := w.Write(piece); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.Repeat(one.Bytes(), members)
}

// observed runs one covered answer through a guard in observation with max_body at its ceiling, and returns the
// counts and the findings.
func observed(t *testing.T, enc string, body []byte) (Counts, []string) {
	t.Helper()
	o := newObserver(t, alice)
	o.g.cfg.MaxBody = 16 << 20
	x, _ := o.g.Request(req("GET", "/conta/?id=2", "possessio-context", "valid"))
	h := [][2]string{{"content-type", "text/html"}}
	if enc != "" {
		h = append(h, [2]string{"content-encoding", enc})
	}
	v := o.g.ResponseHeaders(x, 200, h)
	if v.Block {
		t.Fatalf("%s: observation refused at the headers", enc)
	}
	if v.WantResponseBody { // an encoding it cannot read is uninspectable already at the headers
		if v := o.g.ResponseBody(x, body); v.Block {
			t.Fatalf("%s: observation refused", enc)
		}
	}
	var out []string
	for _, e := range o.events {
		out = append(out, e.Relation+"/"+e.Outcome)
	}
	return o.g.Counts(), out
}

func TestObservationReadsACompressedCopy(t *testing.T) {
	page := "<td>" + canB + "</td>" + strings.Repeat("<p>texto comum</p>", 200)
	var z, raw bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write([]byte(page))
	_ = zw.Close()
	fw, _ := flate.NewWriter(&raw, flate.DefaultCompression)
	_, _ = fw.Write([]byte(page))
	_ = fw.Close()
	for _, c := range []struct {
		enc  string
		body []byte
	}{{"gzip", gz(t, page)}, {"GZIP", gz(t, page)}, {"x-gzip", gz(t, page)}, {"deflate", z.Bytes()}, {"deflate", raw.Bytes()}} {
		counts, got := observed(t, c.enc, c.body)
		if counts.Responses != 1 || counts.Uninspectable != 0 {
			t.Errorf("%s: a readable compressed answer counts as read: %+v", c.enc, counts)
		}
		if len(got) != 1 || got[0] != "cross_account/would_block" {
			t.Errorf("%s: the canary inside the compressed answer is found: %v", c.enc, got)
		}
	}
}

func TestObservationCompressedButUnreadable(t *testing.T) {
	ok := gz(t, "<td>"+canB+"</td>")
	for _, c := range []struct {
		name, enc string
		body      []byte
	}{
		{"br is not read", "br", []byte{0x1b, 0x03, 0x00}},
		{"a list of encodings", "gzip, br", ok},
		{"cut stream", "gzip", ok[:len(ok)-6]},
		{"bad checksum", "gzip", append(append([]byte{}, ok[:len(ok)-8]...), 0, 0, 0, 0, 0, 0, 0, 0)},
		{"not gzip at all", "gzip", []byte("<td>" + canB + "</td>")},
		{"ratio above 100:1", "gzip", gz(t, strings.Repeat("\x00", 200<<10))},
		{"more than 1 MiB out", "gzip", gz(t, strings.Repeat("abcdefghij", (1<<20)/10+1))},
	} {
		counts, got := observed(t, c.enc, c.body)
		if counts.Responses != 0 || counts.Uninspectable != 1 {
			t.Errorf("%s: counts as uninspectable, never as read: %+v", c.name, counts)
		}
		if len(got) != 1 || got[0] != "-/uninspectable_would_block" {
			t.Errorf("%s: only the uninspectable finding: %v", c.name, got)
		}
	}
	// Just under each ceiling it is read: 100:1 exactly, and 1 MiB of text that compresses well under 100:1.
	if counts, _ := observed(t, "gzip", gz(t, strings.Repeat("ab", 1<<10))); counts.Responses != 1 {
		t.Errorf("a ratio under 100:1 is read: %+v", counts)
	}
	text, seed := make([]byte, 1<<20), uint32(1)
	for i := range text { // a fixed pseudo-random text: it compresses well under 100:1
		seed = seed*1664525 + 1013904223
		text[i] = "abcdefghijklmnopqrstuvwxyz0123456789 <>/"[(seed>>24)%40]
	}
	if counts, _ := observed(t, "gzip", gz(t, string(text))); counts.Responses != 1 {
		t.Errorf("1 MiB out exactly is read: %+v", counts)
	}
}

// A bomb of 4 GiB of zeros stops at the ceiling, with the memory of the ceiling and not of the bomb.
func TestCompressionBombStopsAtTheCeiling(t *testing.T) {
	bomb := zeroBomb(t, 64) // 4 GiB out, about 4 MiB in: under max_body, so it is read and not refused by size
	if len(bomb) > 16<<20 {
		t.Fatalf("bomb of %d bytes does not fit max_body", len(bomb))
	}
	limit := inflateLimit(len(bomb), 16<<20)
	if limit != MaxInflated {
		t.Fatalf("limit %d, want the 1 MiB ceiling", limit)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	out, err := inflate("gzip", bomb, limit)
	runtime.ReadMemStats(&after)
	if err != errInflated || out != nil {
		t.Fatalf("the bomb must stop at the ceiling: %d bytes, %v", len(out), err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 3<<20 {
		t.Fatalf("decompressing the bomb allocated %d bytes; the ceiling is %d", got, MaxInflated)
	}
	if counts, got := observed(t, "gzip", bomb); counts.Uninspectable != 1 || counts.Responses != 0 || len(got) != 1 {
		t.Fatalf("the bomb is uninspectable: %+v %v", counts, got)
	}
}

// The copy is paid from the shared budget; with it spent the answer is counted as not read, never refused.
func TestCompressedCopyNeedsTheBudget(t *testing.T) {
	o := newObserver(t, alice)
	var budget atomic.Int64
	budget.Store(MaxInFlight - 10)
	x, _ := o.g.Request(req("GET", "/conta/?id=2", "possessio-context", "valid"))
	x.budget = &budget
	o.g.ResponseHeaders(x, 200, [][2]string{{"content-type", "text/html"}, {"content-encoding", "gzip"}})
	if v := o.g.ResponseBody(x, gz(t, "<td>"+canB+"</td>")); v.Block {
		t.Fatal("refused")
	}
	if c := o.g.Counts(); c.Skipped != 1 || c.Responses != 0 || c.Uninspectable != 0 {
		t.Fatalf("a spent budget skips the answer: %+v", c)
	}
	if budget.Load() != MaxInFlight-10 {
		t.Fatalf("the budget is given back: %d", budget.Load())
	}
	budget.Store(0)
	o.g.ResponseBody(x, gz(t, "<td>"+canB+"</td>"))
	if budget.Load() != 0 {
		t.Fatalf("the budget is given back after reading: %d", budget.Load())
	}
}

// Enforce asks for the answer uncompressed; one that still comes compressed is refused and never decompressed.
func TestEnforceNeverDecompresses(t *testing.T) {
	o := newObserver(t, alice)
	o.g.SwapModes(canaryEnforced)
	x, _ := o.g.Request(req("GET", "/conta/?id=2", "possessio-context", "valid"))
	if v := o.g.ResponseHeaders(x, 200, [][2]string{{"content-type", "text/html"}, {"content-encoding", "gzip"}}); !v.Block || v.Status != 403 {
		t.Fatalf("enforce refuses a compressed answer: %+v", v)
	}
}
