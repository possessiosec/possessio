// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// fakeDNS is the zone details and DNS records API of one zone: name filter, create, replace and delete.
type fakeDNS struct {
	zoneName string
	records  []map[string]any
	bodies   []string
}

func (f *fakeCF) addRecord(typ, name, content string, proxied bool, comment string) string {
	id := newID()
	f.dns.records = append(f.dns.records, map[string]any{"id": id, "type": typ, "name": name, "content": content, "proxied": proxied,
		"comment": comment, "ttl": 1, "meta": map[string]any{"auto_added": false}})
	return id
}

func (f *fakeCF) serveDNS(r *http.Request, reply replyFn) bool {
	d := &f.dns
	base := "/zones/" + f.zone + "/dns_records"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/zones/"+f.zone:
		name := d.zoneName
		if name == "" {
			name = "example.com"
		}
		reply(200, true, map[string]any{"id": f.zone, "name": name, "status": "active", "plan": map[string]any{"name": "Pro Website"}}, nil)
	case r.Method == http.MethodGet && r.URL.Path == base:
		n := r.URL.Query().Get("name")
		out := []map[string]any{}
		for _, x := range d.records {
			if n == "" || x["name"] == n {
				out = append(out, x)
			}
		}
		reply(200, true, out, map[string]any{"page": 1, "total_pages": 1})
	case (r.Method == http.MethodPost && r.URL.Path == base) || (r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, base+"/")):
		raw, _ := io.ReadAll(r.Body)
		d.bodies = append(d.bodies, string(raw))
		var in map[string]any
		if json.Unmarshal(raw, &in) != nil {
			reply(400, false, nil, nil, map[string]any{"code": 9207, "message": "bad json"})
			return true
		}
		if r.Method == http.MethodPost {
			id := f.addRecord(in["type"].(string), in["name"].(string), in["content"].(string), in["proxied"].(bool), in["comment"].(string))
			reply(200, true, map[string]any{"id": id, "name": in["name"]}, nil)
			return true
		}
		id := strings.TrimPrefix(r.URL.Path, base+"/")
		for _, x := range d.records {
			if x["id"] == id {
				for k, v := range in {
					x[k] = v
				}
				reply(200, true, x, nil)
				return true
			}
		}
		reply(404, false, nil, nil, map[string]any{"code": 81044, "message": "Record does not exist."})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, base+"/"):
		id := strings.TrimPrefix(r.URL.Path, base+"/")
		for i, x := range d.records {
			if x["id"] == id {
				d.records = append(d.records[:i], d.records[i+1:]...)
				reply(200, true, map[string]any{"id": id}, nil)
				return true
			}
		}
		reply(404, false, nil, nil, map[string]any{"code": 81044, "message": "Record does not exist."})
	default:
		return false
	}
	return true
}
