// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"time"
)

// fakeOrigin is the per-hostname Authenticated Origin Pulls API of one zone: certificates and name bindings. Like
// the real one, a certificate bound to a name cannot be deleted.
type fakeOrigin struct {
	certs     []map[string]any
	hosts     map[string]map[string]any
	lastKey   string // the private key of the last upload, to check it never leaves the body
	putBodies []string
}

type replyFn func(code int, success bool, result any, info any, errs ...map[string]any)

func (f *fakeCF) serveOrigin(r *http.Request, reply replyFn) bool {
	base := "/zones/" + f.zone + "/origin_tls_client_auth/hostnames"
	o := &f.origin
	if o.hosts == nil {
		o.hosts = map[string]map[string]any{}
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == base+"/certificates":
		raw, _ := io.ReadAll(r.Body)
		var in struct {
			Certificate string `json:"certificate"`
			PrivateKey  string `json:"private_key"`
		}
		if json.Unmarshal(raw, &in) != nil {
			reply(400, false, nil, nil, map[string]any{"code": 1400, "message": "bad json"})
			return true
		}
		blk, _ := pem.Decode([]byte(in.Certificate))
		if blk == nil || !strings.Contains(in.PrivateKey, "PRIVATE KEY") {
			reply(400, false, nil, nil, map[string]any{"code": 1401, "message": "bad certificate"})
			return true
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || c.IsCA {
			reply(400, false, nil, nil, map[string]any{"code": 1402, "message": "leaf required"})
			return true
		}
		o.lastKey = in.PrivateKey
		id := newID()[:32]
		x := map[string]any{"id": id, "status": "active", "issuer": "CN=" + c.Issuer.CommonName,
			"expires_on": c.NotAfter.UTC().Format(time.RFC3339), "certificate": in.Certificate}
		o.certs = append(o.certs, x)
		reply(200, true, x, nil)
	case r.Method == http.MethodGet && r.URL.Path == base+"/certificates":
		out := o.certs
		if out == nil {
			out = []map[string]any{}
		}
		reply(200, true, out, nil)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, base+"/certificates/"):
		id := strings.TrimPrefix(r.URL.Path, base+"/certificates/")
		for _, h := range o.hosts {
			if h["cert_id"] == id {
				reply(400, false, nil, nil, map[string]any{"code": 1403, "message": "certificate in use"})
				return true
			}
		}
		for i, x := range o.certs {
			if x["id"] == id {
				o.certs = append(o.certs[:i], o.certs[i+1:]...)
				reply(200, true, map[string]any{"id": id}, nil)
				return true
			}
		}
		reply(404, false, nil, nil, map[string]any{"code": 1404, "message": "not found"})
	case r.Method == http.MethodPut && r.URL.Path == base:
		raw, _ := io.ReadAll(r.Body)
		o.putBodies = append(o.putBodies, string(raw))
		var in struct {
			Config []struct {
				Hostname string `json:"hostname"`
				CertID   string `json:"cert_id"`
				Enabled  *bool  `json:"enabled"`
			} `json:"config"`
		}
		if json.Unmarshal(raw, &in) != nil {
			reply(400, false, nil, nil, map[string]any{"code": 1400, "message": "bad json"})
			return true
		}
		var out []map[string]any
		for _, it := range in.Config {
			if it.Enabled == nil {
				delete(o.hosts, it.Hostname)
				continue
			}
			var cert map[string]any
			for _, x := range o.certs {
				if x["id"] == it.CertID {
					cert = x
				}
			}
			if cert == nil {
				reply(400, false, nil, nil, map[string]any{"code": 1405, "message": "unknown certificate"})
				return true
			}
			h := map[string]any{"hostname": it.Hostname, "cert_id": it.CertID, "enabled": *it.Enabled,
				"status": "active", "cert_status": "active", "expires_on": cert["expires_on"]}
			o.hosts[it.Hostname] = h
			out = append(out, h)
		}
		reply(200, true, out, nil)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/"):
		h, ok := o.hosts[strings.TrimPrefix(r.URL.Path, base+"/")]
		if !ok {
			reply(404, false, nil, nil, map[string]any{"code": 1404, "message": "not found"})
			return true
		}
		reply(200, true, h, nil)
	default:
		return false
	}
	return true
}
