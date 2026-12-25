// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"
	"sync/atomic"
)

// The ceilings of the copy that observation decompresses (BK-QC14): past either one the answer is uninspectable. The
// answer that reaches the customer is never touched; only the copy the service reads is decompressed.
const (
	MaxInflated  = 1 << 20 // bytes out, and never more than max_body
	MaxInflation = 100     // bytes out per compressed byte
)

// decodable is a content-encoding observation reads: gzip and deflate, from the standard library. br is not read
// (no brotli library in the module), so it stays uninspectable.
func decodable(enc string) bool {
	switch enc {
	case "gzip", "x-gzip", "deflate":
		return true
	}
	return false
}

// encodingOf is the content-encoding of an answer, lower case, "" for none or identity; a list ("gzip, br") is kept
// whole and is not decodable.
func encodingOf(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "identity" {
		return ""
	}
	return v
}

// inflateLimit is the most the copy of a compressed body of n bytes may grow to.
func inflateLimit(n, maxBody int) int {
	return min(MaxInflated, maxBody, MaxInflation*n)
}

// errInflated means the copy passed a ceiling.
var errInflated = errors.New("egress: decompressed copy over its ceiling")

// inflate decompresses a copy of body. It allocates at most limit+1 bytes for the output, whatever the body claims,
// and fails on a body that does not decode to its end (checksum included) or that grows past limit.
func inflate(enc string, body []byte, limit int) ([]byte, error) {
	var r io.Reader
	switch enc {
	case "gzip", "x-gzip":
		z, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		r = z
	case "deflate": // RFC 9110 says zlib; some servers send raw deflate
		if z, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			r = z
		} else {
			r = flate.NewReader(bytes.NewReader(body))
		}
	default:
		return nil, errors.New("egress: content-encoding not read")
	}
	out := make([]byte, limit+1)
	n := 0
	for n < len(out) {
		m, err := r.Read(out[n:])
		n += m
		if errors.Is(err, io.EOF) { // only a clean end: a cut stream is io.ErrUnexpectedEOF
			return out[:n], nil
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errInflated // limit+1 bytes came out
}

// reserve takes n bytes of the shared budget, or none and false when it is spent. A nil budget is unbounded.
func reserve(budget *atomic.Int64, n int) (release func(), ok bool) {
	if budget == nil {
		return func() {}, true
	}
	if budget.Add(int64(n)) > MaxInFlight {
		budget.Add(-int64(n))
		return func() {}, false
	}
	return func() { budget.Add(-int64(n)) }, true
}
