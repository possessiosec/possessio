// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strings"
)

var errEncoding = errors.New("decoy: content encoding not handled")

// codecOK says whether the engine can decode and re-encode a Content-Encoding (BK-Y12). Anything else, brotli and
// zstd included, is passed through untouched.
func codecOK(enc string) bool {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity", "gzip", "x-gzip":
		return true
	}
	return false
}

func decode(enc string, b []byte, max int) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity":
		return b, nil
	case "gzip", "x-gzip":
		r, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		r.Multistream(true)
		out, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
		if err != nil {
			return nil, err
		}
		if len(out) > max {
			return nil, errors.New("decoy: decoded body over the limit")
		}
		return out, nil
	}
	return nil, errEncoding
}

func encode(enc string, b []byte) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity":
		return b, nil
	case "gzip", "x-gzip":
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write(b); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	return nil, errEncoding
}
