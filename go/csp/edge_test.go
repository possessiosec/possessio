// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"reflect"
	"testing"
)

func edgePolicy(t *testing.T, raw string) *Policy {
	t.Helper()
	p, err := ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ST-1161: BK-CP73, BK-CP92. Each application has its own mode at the edge: one that blocks is closed, the ones
// only observing stay open, and scripts in monitor with the central's list block (a denied script is refused).
func TestEdgeLine(t *testing.T) {
	const obs = `{"prefix":"/","reportOnly":"default-src 'self'","scripts":{"mode":"monitor"}}`
	for _, c := range []struct{ name, raw, want string }{
		{"observation", `{"version":1,"apps":[{"id":"loja","hosts":["loja.example.com"],"routes":[` + obs + `]},
			{"id":"intra","hosts":["intra.example.com"],"routes":[` + obs + `]}]}`, "open intra=open loja=open"},
		{"one enforces", `{"version":1,"apps":[{"id":"loja","hosts":["loja.example.com"],"routes":[` + obs + `,
			{"prefix":"/caixa/","enforce":"default-src 'self'"}]},{"id":"intra","hosts":["intra.example.com"],"routes":[` + obs + `]}]}`,
			"closed intra=open loja=closed"},
		{"scripts enforce", `{"version":1,"apps":[{"id":"loja","hosts":["loja.example.com"],"routes":[
			{"prefix":"/","scripts":{"mode":"enforce"}}]}]}`, "closed loja=closed"},
		{"monitor with the central's list", `{"version":1,"deniedScripts":["` + Digest([]byte("x")) + `"],
			"apps":[{"id":"loja","hosts":["loja.example.com"],"routes":[` + obs + `]},
			{"id":"intra","hosts":["intra.example.com"],"routes":[{"prefix":"/","reportOnly":"default-src 'self'"}]}]}`,
			"closed intra=open loja=closed"},
	} {
		if got := edgePolicy(t, c.raw).EdgeLine(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// ST-1161: BK-CP73. The console reads what the edge does without the service from the blocks apps.sh writes, and
// lists where it differs from the version in force (an automatic promotion after the last start.sh).
func TestReadEdgeAndDiff(t *testing.T) {
	cfg := `
                  virtual_hosts:
                    - name: loja
                      domains: ["loja.example.com", "loja.example.com:8443"]
                      # possessio-csp:begin vhost loja closed
                      typed_per_filter_config:
                        possessio.csp:
                          overrides: { failure_mode_allow: false }
                      # possessio-csp:end vhost
                      routes:
                    - name: intra
                      domains: ["intra.example.com"]
                      routes:
          http_filters:
          # possessio-csp:begin filter
          - name: possessio.csp
            typed_config:
              failure_mode_allow: true
          # possessio-csp:end filter
          clusters:
          - name: possessio_csp
`
	st := ReadEdge(cfg)
	if want := (EdgeState{Mode: EdgeOpen, Hosts: map[string]string{"loja": EdgeClosed, "intra": EdgeOpen}}); !reflect.DeepEqual(st, want) {
		t.Fatalf("%+v", st)
	}
	p := edgePolicy(t, `{"version":1,"apps":[{"id":"loja","hosts":["loja.example.com"],"routes":[{"prefix":"/","enforce":"default-src 'self'"}]},
		{"id":"intra","hosts":["intra.example.com"],"routes":[{"prefix":"/","enforce":"default-src 'self'"}]},
		{"id":"gone","hosts":["gone.example.com"],"routes":[{"prefix":"/","enforce":"default-src 'self'"}]}]}`)
	if d := p.EdgeDiff(st); !reflect.DeepEqual(d, []string{"*", "intra"}) {
		t.Fatalf("diff %v", d)
	}
	if st := ReadEdge("virtual_hosts:\n  - name: loja\n    domains: [x]\n"); st.Mode != EdgeOff || len(st.Hosts) != 0 {
		t.Fatalf("no filter: %+v", st)
	}
}
