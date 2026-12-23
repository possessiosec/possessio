// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

// fakeCF is an in-memory IP Access rules API of one zone, with the paging and the "notes contains" filter of the
// real one. fail lists status codes to answer before serving normally.
type fakeCF struct {
	mu       sync.Mutex
	zone     string
	token    string
	rules    []map[string]any
	fail     []int
	requests []string // method + path?query, to check nothing secret travels in the URL
	pageSize int
	dupError bool // answer a duplicate create with 400 like the real API
	origin   fakeOrigin
	dns      fakeDNS
	waf      fakeWAF
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (f *fakeCF) addRule(ip, mode, notes string, created time.Time) string {
	id := newID()
	t := "ip"
	if strings.Contains(ip, ":") {
		t = "ip6"
	}
	f.rules = append(f.rules, map[string]any{"id": id, "mode": mode, "notes": notes, "created_on": created.UTC().Format(time.RFC3339Nano),
		"configuration": map[string]any{"target": t, "value": ip}})
	return id
}

func (f *fakeCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	reply := func(code int, success bool, result any, info any, errs ...map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if errs == nil {
			errs = []map[string]any{}
		}
		body := map[string]any{"success": success, "errors": errs, "result": result}
		if info != nil {
			body["result_info"] = info
		}
		_ = json.NewEncoder(w).Encode(body)
	}
	if len(f.fail) > 0 {
		code := f.fail[0]
		f.fail = f.fail[1:]
		reply(code, false, nil, nil, map[string]any{"code": 10000, "message": "fail"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		reply(401, false, nil, nil, map[string]any{"code": 10000, "message": "Authentication error"})
		return
	}
	if r.URL.Path == "/user/tokens/verify" {
		reply(200, true, map[string]any{"id": "x", "status": "active"}, nil)
		return
	}
	if f.serveDNS(r, reply) {
		return
	}
	if f.serveOrigin(r, reply) {
		return
	}
	if f.serveWAF(w, r, reply) {
		return
	}
	base := "/zones/" + f.zone + "/firewall/access_rules/rules"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == base:
		q := r.URL.Query()
		var match []map[string]any
		for _, x := range f.rules {
			conf := x["configuration"].(map[string]any)
			if n := q.Get("notes"); n != "" && !strings.Contains(strings.ToLower(x["notes"].(string)), strings.ToLower(n)) {
				continue
			}
			if v := q.Get("configuration.value"); v != "" && conf["value"] != v {
				continue
			}
			match = append(match, x)
		}
		size := f.pageSize
		if pp, _ := strconv.Atoi(q.Get("per_page")); pp > 0 && (size == 0 || pp < size) {
			size = pp
		}
		page, _ := strconv.Atoi(q.Get("page"))
		if page < 1 {
			page = 1
		}
		total := (len(match) + size - 1) / size
		if total == 0 {
			total = 1
		}
		from, to := (page-1)*size, page*size
		if from > len(match) {
			from = len(match)
		}
		if to > len(match) {
			to = len(match)
		}
		out := match[from:to]
		if out == nil {
			out = []map[string]any{}
		}
		reply(200, true, out, map[string]any{"page": page, "total_pages": total})
	case r.Method == http.MethodPost && r.URL.Path == base:
		raw, _ := io.ReadAll(r.Body)
		var in struct {
			Mode          string `json:"mode"`
			Notes         string `json:"notes"`
			Configuration struct{ Target, Value string }
		}
		if json.Unmarshal(raw, &in) != nil {
			reply(400, false, nil, nil, map[string]any{"code": 10001, "message": "bad json"})
			return
		}
		if f.dupError {
			for _, x := range f.rules {
				if x["configuration"].(map[string]any)["value"] == in.Configuration.Value {
					reply(400, false, nil, nil, map[string]any{"code": 10009, "message": "firewallaccessrules.api.duplicate_of_existing"})
					return
				}
			}
		}
		id := f.addRule(in.Configuration.Value, in.Mode, in.Notes, time.Now())
		reply(200, true, map[string]any{"id": id}, nil)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, base+"/"):
		id := strings.TrimPrefix(r.URL.Path, base+"/")
		for i, x := range f.rules {
			if x["id"] == id {
				f.rules = append(f.rules[:i], f.rules[i+1:]...)
				reply(200, true, map[string]any{"id": id}, nil)
				return
			}
		}
		reply(404, false, nil, nil, map[string]any{"code": 10001, "message": "not found"})
	default:
		reply(404, false, nil, nil)
	}
}

const (
	testZone  = "0123456789abcdef0123456789abcdef"
	testToken = "tok_SECRET_value_1234567890abcdef"
)

func newFake() (*fakeCF, *httptest.Server, *Client) {
	f := &fakeCF{zone: testZone, token: testToken, pageSize: 100}
	srv := httptest.NewServer(f)
	c, err := NewClient(testZone, testToken)
	if err != nil {
		panic(err)
	}
	c.API = srv.URL
	c.Sleep = func(time.Duration) {}
	return f, srv, c
}
