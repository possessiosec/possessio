// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/metadata"

	"possessiosec.com/possessio/go/waf/positive"
)

// BK-PM39, ST-1366: only the edge declares the provider, in stream metadata, with exactly one value; a client header
// with the same name declares nothing.
func TestProviderFromTheStream(t *testing.T) {
	ex := positive.Extractor{Key: []byte("0123456789abcdef0123456789abcdef"), Limits: positive.DefaultLimits()}
	base, _ := newInspector(t, ModeEnforce)
	c := client(t, NewExtProc(base.WithPositive(&Positive{Extractor: ex, Model: posModel(t, ex), Block: true})))
	refused := func(header [2]string, kv ...string) bool {
		t.Helper()
		st, err := c.Process(metadata.AppendToOutgoingContext(context.Background(), kv...))
		if err != nil {
			t.Fatal(err)
		}
		h := &corev3.HeaderMap{}
		for _, kv := range append(posReq("req-p", "/busca?q=mesa").Headers, [2]string{"cf-ray", "8a1b2c3d4e5f-GRU"}, header) {
			h.Headers = append(h.Headers, &corev3.HeaderValue{Key: kv[0], RawValue: []byte(kv[1])})
		}
		_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{Headers: h, EndOfStream: true}}})
		r, err := st.Recv()
		if err != nil {
			t.Fatal(err)
		}
		return r.GetImmediateResponse() != nil
	}
	std := [2]string{"accept", "*/*"}
	if refused(std, ProviderMetadataKey, "cloudflare") {
		t.Error("Cloudflare's header refused behind Cloudflare")
	}
	if !refused(std) || !refused(std, ProviderMetadataKey, "akamai") || !refused(std, ProviderMetadataKey, "cloudflare", ProviderMetadataKey, "cloudflare") {
		t.Error("the header passed without the edge's declaration")
	}
	if !refused([2]string{ProviderMetadataKey, "cloudflare"}) {
		t.Error("a client declared the provider")
	}
}

// renderRefused is what apps.sh check prints for a list it refuses; empty when it accepts it.
func renderRefused(t *testing.T, apps string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "apps.env")
	if err := os.WriteFile(f, []byte(apps), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", `sh apps.sh check "$APPS_FILE"`)
	cmd.Dir = "../../deploy/container"
	cmd.Env = append(os.Environ(), "APPS_FILE="+f)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return ""
	}
	return string(out)
}

// BK-PM39: apps.sh declares Cloudflare on every application in the two setups where only listed peers can connect, and
// in the second only when the operator says that the provider behind the proxies is Cloudflare.
func TestAppsRenderProvider(t *testing.T) {
	const want = "{ key: x-possessio-provider, value: cloudflare }"
	const proxies = "POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=192.0.2.0/24\n"
	for name, c := range map[string]struct {
		lines    string
		declared bool
	}{
		"direct":              {"", false},
		"cloudflare":          {"POSSESSIO_EDGE_CLIENT_IP=cloudflare\n", true},
		"proxies":             {proxies, false},
		"proxies, Cloudflare": {proxies + "POSSESSIO_EDGE_PROVIDER=cloudflare\n", true},
	} {
		_, envoy, _ := renderAppsFiles(t, twoLimits+c.lines)
		for _, app := range []string{"web", "api"} {
			if got := strings.Contains(vhostBlock(t, envoy, app), want); got != c.declared {
				t.Errorf("%s, %s: declared %t, want %t", name, app, got, c.declared)
			}
		}
		// The declaration is worth something only because nobody else can connect.
		if c.declared && !strings.Contains(envoy, "filter_chain_match: { direct_source_prefix_ranges: [") {
			t.Errorf("%s: declared on an edge anyone can connect to", name)
		}
	}
	for name, lines := range map[string]string{
		"direct":           "POSSESSIO_EDGE_PROVIDER=cloudflare\n",
		"another provider": proxies + "POSSESSIO_EDGE_PROVIDER=akamai\n",
	} {
		if err := renderRefused(t, twoLimits+lines); !strings.Contains(err, "POSSESSIO_EDGE_PROVIDER") {
			t.Errorf("%s: %q", name, err)
		}
	}
}
