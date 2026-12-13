// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package webauthn

import (
	"encoding/binary"
	"errors"
)

// The subset of CBOR (RFC 8949) WebAuthn needs: unsigned and negative
// integers, byte and text strings, arrays, maps and the simple values false,
// true and null, all with definite lengths. Anything else is refused, so an
// authenticator response cannot steer the parser into a path nobody tested.

const (
	maxDepth = 8
	maxItems = 64
)

var errCBOR = errors.New("webauthn: malformed CBOR")

type decoder struct {
	b []byte
	i int
}

// decodeOne decodes the first item of b and returns it with the bytes used.
// Values: uint64, int64 (negative), []byte, string, []interface{},
// map[interface{}]interface{} (keys int64 or string), bool, nil.
func decodeOne(b []byte) (interface{}, int, error) {
	d := &decoder{b: b}
	v, err := d.item(0)
	return v, d.i, err
}

func (d *decoder) head() (major byte, arg uint64, err error) {
	if d.i >= len(d.b) {
		return 0, 0, errCBOR
	}
	ib := d.b[d.i]
	d.i++
	major, info := ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 24:
		if d.i+1 > len(d.b) {
			return 0, 0, errCBOR
		}
		arg = uint64(d.b[d.i])
		d.i++
	case info == 25:
		if d.i+2 > len(d.b) {
			return 0, 0, errCBOR
		}
		arg = uint64(binary.BigEndian.Uint16(d.b[d.i:]))
		d.i += 2
	case info == 26:
		if d.i+4 > len(d.b) {
			return 0, 0, errCBOR
		}
		arg = uint64(binary.BigEndian.Uint32(d.b[d.i:]))
		d.i += 4
	case info == 27:
		if d.i+8 > len(d.b) {
			return 0, 0, errCBOR
		}
		arg = binary.BigEndian.Uint64(d.b[d.i:])
		d.i += 8
	default: // indefinite lengths and reserved values
		return 0, 0, errCBOR
	}
	return major, arg, nil
}

// maxString caps a byte or text string; WebAuthn inputs are a few KiB.
const maxString = 1 << 16

func (d *decoder) bytes(n uint64) ([]byte, error) {
	if n > maxString {
		return nil, errCBOR
	}
	k := int(n)
	if k > len(d.b)-d.i {
		return nil, errCBOR
	}
	out := d.b[d.i : d.i+k]
	d.i += k
	return out, nil
}

func (d *decoder) item(depth int) (interface{}, error) {
	if depth > maxDepth {
		return nil, errCBOR
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		return arg, nil
	case 1:
		if arg > 1<<62 {
			return nil, errCBOR
		}
		return -1 - int64(arg), nil
	case 2:
		b, err := d.bytes(arg)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), b...), nil
	case 3:
		b, err := d.bytes(arg)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case 4:
		if arg > maxItems {
			return nil, errCBOR
		}
		out := make([]interface{}, 0, arg)
		for k := uint64(0); k < arg; k++ {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > maxItems {
			return nil, errCBOR
		}
		out := make(map[interface{}]interface{}, arg)
		for k := uint64(0); k < arg; k++ {
			key, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch kk := key.(type) {
			case uint64:
				if kk > 1<<62 {
					return nil, errCBOR
				}
				key = int64(kk)
			case int64, string:
			default:
				return nil, errCBOR
			}
			if _, dup := out[key]; dup {
				return nil, errCBOR
			}
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out[key] = v
		}
		return out, nil
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
	}
	return nil, errCBOR // tags, floats and everything else
}

func intKey(m map[interface{}]interface{}, k int64) (int64, bool) {
	switch v := m[k].(type) {
	case uint64:
		if v > 1<<62 {
			return 0, false
		}
		return int64(v), true
	case int64:
		return v, true
	}
	return 0, false
}

func bytesKey(m map[interface{}]interface{}, k interface{}) ([]byte, bool) {
	v, ok := m[k].([]byte)
	return v, ok
}
