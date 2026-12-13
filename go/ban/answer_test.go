// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// BK-BAN08: a Cloudflare answer is read strictly. Duplicate members, members that differ only in case, data after
// the value, deep nesting and answers past MaxAnswer are refused; members we do not use are ignored, so an API that
// adds fields keeps working.
func TestStrictAnswer(t *testing.T) {
	const ok = `{"success":true,"errors":[],"messages":[],"result":[],"result_info":{"page":1,"total_pages":1}}`
	deep := `{"success":true,"result":[],"x":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}`
	for _, c := range []struct {
		body string
		good bool
	}{
		{ok, true},
		{`{"success":true,"result":[],"new_field":{"a":1},"result_info":{"page":1,"total_pages":1,"count":0}}`, true},
		{`{"success":false,"success":true,"result":[]}`, false},
		{`{"success":true,"Success":false,"result":[]}`, false},
		{`{"success":true,"result":[{"id":"a","ID":"b"}]}`, false},
		{ok + `{}`, false},
		{deep, false},
		{`{"success":true,"result":[],"pad":"` + strings.Repeat("a", MaxAnswer) + `"}`, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(c.body))
		}))
		cl, err := NewClient(testZone, testToken)
		if err != nil {
			t.Fatal(err)
		}
		cl.API, cl.Sleep = srv.URL, func(time.Duration) {}
		_, err = cl.Rules(ctx, nil, "j1")
		srv.Close()
		if (err == nil) != c.good {
			t.Fatalf("%.80s: err=%v, want good=%v", c.body, err, c.good)
		}
		if err != nil && strings.Contains(err.Error(), testToken) {
			t.Fatal("token in the error")
		}
	}
}
