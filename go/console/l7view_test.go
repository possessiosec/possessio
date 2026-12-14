// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/l7"
)

// The L7 screen needs a session, checks the edge configuration against the
// rendered profiles, reads the posture layer and never writes either file.
func TestL7View(t *testing.T) {
	r := newRig(t, "")
	if res := r.do("GET", "/api/l7", nil, nil, nil); res.code != 401 {
		t.Fatalf("no session: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	type view struct {
		EdgeConfig bool              `json:"edge_config"`
		EdgeStatus string            `json:"edge_status"`
		EdgeError  string            `json:"edge_error"`
		Posture    string            `json:"posture"`
		Applied    map[string]string `json:"applied_breakers"`
		Normal     l7Profile         `json:"normal"`
		Buckets    bool              `json:"buckets_in_edge"`
		Breakers   bool              `json:"breakers_in_edge"`
		Blocks     []l7Block         `json:"blocks"`
		RenderCmd  string            `json:"render_command"`
	}
	get := func() view {
		t.Helper()
		var v view
		res := r.do("GET", "/api/l7", nil, c, nil)
		if res.code != 200 || json.Unmarshal(res.body, &v) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		return v
	}
	if v := get(); v.EdgeConfig || v.EdgeStatus != "" || v.Posture != "unknown" || len(v.Normal.Buckets) != 6 {
		t.Fatalf("not configured: %+v", v)
	}

	ref, err := os.ReadFile(filepath.Join("..", "..", "deploy", "hardening", "mtls", "envoy-production.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	edgeRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = edgeRoot.Close() })
	edge := filepath.Join(dir, "envoy.yaml")
	if err := edgeRoot.WriteFile("envoy.yaml", ref, 0o400); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.EdgeConfig = edge
	// The installed edge carries every possessio-l7 block, token buckets and
	// breakers included, and they match the rendered limits.
	if v := get(); v.EdgeStatus != "matches" || !v.Buckets || !v.Breakers || len(v.Blocks) != len(l7.BlockNames) ||
		!strings.Contains(v.RenderCmd, "apps.sh refresh") {
		t.Fatalf("installed edge: %+v", v)
	}
	loose := strings.Replace(string(ref), "max_request_headers_kb: 32", "max_request_headers_kb: 96", 1)
	if loose == string(ref) {
		t.Fatal("fixture: hcm header limit not found")
	}
	if err := edgeRoot.Chmod("envoy.yaml", 0o600); err != nil {
		t.Fatal(err)
	}
	if err := edgeRoot.WriteFile("envoy.yaml", []byte(loose), 0o400); err != nil {
		t.Fatal(err)
	}
	if v := get(); v.EdgeStatus != "differs" || v.Blocks[1].Matches {
		t.Fatalf("changed edge: %+v", v)
	}
	if b, _ := edgeRoot.ReadFile("envoy.yaml"); string(b) != loose {
		t.Fatal("the console changed the edge configuration")
	}
	full, err := l7.Render(l7.Reference(l7.Normal), l7.Reference(l7.Paranoia))
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, n := range l7.BlockNames {
		all.WriteString("    # possessio-l7:begin " + n + "\n" + full[n] + "    # possessio-l7:end " + n + "\n")
	}
	_ = os.Chmod(edge, 0o600)
	_ = os.WriteFile(edge, []byte(all.String()), 0o400)
	if v := get(); v.EdgeStatus != "matches" || !v.Buckets || !v.Breakers {
		t.Fatalf("full edge: %+v", v)
	}
	r.srv.cfg.EdgeConfig = filepath.Join(t.TempDir(), "missing.yaml")
	if v := get(); v.EdgeStatus != "unreadable" {
		t.Fatalf("missing edge: %+v", v)
	}

	root := t.TempDir()
	r.srv.cfg.PostureRoot = root
	if err := l7.WriteRuntime(root, l7.Paranoia, l7.Reference(l7.Paranoia)); err != nil {
		t.Fatal(err)
	}
	if v := get(); v.Posture != "paranoia" || v.Applied["max_connections"] != "512" {
		t.Fatalf("paranoia layer: %+v", v)
	}
	if err := l7.WriteRuntime(root, l7.Normal, l7.Reference(l7.Paranoia)); err != nil {
		t.Fatal(err)
	}
	if v := get(); v.Posture != "normal" || len(v.Applied) != 0 {
		t.Fatalf("normal layer: %+v", v)
	}
}
