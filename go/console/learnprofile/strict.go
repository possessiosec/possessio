// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learnprofile

import (
	"bytes"
	"encoding/json"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Decode reads one JSON object strictly: jsonstrict first refuses duplicate
// members, data after the object, invalid UTF-8 and deep nesting (the same
// parser as the console's other entries); then the object is decoded into v.
// With exact, members v does not declare are refused too.
func Decode(b []byte, v interface{}, exact bool) error {
	if _, err := jsonstrict.ParseObject(string(b)); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if exact {
		d.DisallowUnknownFields()
	}
	return d.Decode(v)
}
