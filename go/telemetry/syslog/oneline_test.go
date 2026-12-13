// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"bytes"
	"encoding/json"
	"testing"
)

// ST-142: o JSON de saída não leva separador Unicode de linha cru (U+2028, U+2029, U+0085); receptores que quebram
// linha neles veriam dois registros. O escape fica aqui e não no server.Quote, cujos bytes entram em assinaturas.
func TestOneLineEscapesUnicodeSeparators(t *testing.T) {
	in := []byte("{\"a\":\"x y z\u0085w\nv\r\"}")
	out := oneLine(append([]byte(nil), in...))
	for _, sep := range []string{" ", " ", "\u0085", "\n", "\r"} {
		if bytes.Contains(out, []byte(sep)) {
			t.Fatalf("%q cru em %s", sep, out)
		}
	}
	var m map[string]string
	if err := json.Unmarshal(out, &m); err != nil || m["a"] != "x y z\u0085w v " {
		t.Fatalf("JSON equivalente: %v %q", err, m["a"])
	}
}
