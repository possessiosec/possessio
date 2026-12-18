// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

func TestSIEMPreviewDoesNotUseDestinations(t *testing.T) {
	var outbound atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outbound.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer upstream.Close()
	r := newRig(t, "")
	r.srv.cfg.Telemetry = &Telemetry{BaseURL: upstream.URL, Client: upstream.Client()}
	c := r.enroll(softauthn.New("localhost", origin), "operator")

	for _, tc := range []struct {
		sample string
		class  int
	}{{"http", 4002}, {"finding", 2004}, {"base", 0}} {
		t.Run(tc.sample, func(t *testing.T) {
			res := r.do(http.MethodGet, "/api/siem/preview?sample="+tc.sample, nil, c, nil)
			if res.code != http.StatusOK {
				t.Fatalf("preview: HTTP %d: %s", res.code, res.body)
			}
			var body struct {
				Sample    string `json:"sample"`
				Synthetic bool   `json:"synthetic"`
				Event     struct {
					Class    *int `json:"class_uid"`
					Metadata struct {
						Version string `json:"version"`
					} `json:"metadata"`
				} `json:"event"`
			}
			err := json.Unmarshal(res.body, &body)
			if err != nil || body.Sample != tc.sample || !body.Synthetic || body.Event.Class == nil ||
				*body.Event.Class != tc.class || body.Event.Metadata.Version != syslog.OCSFVersion {
				t.Fatalf("unexpected sample: %s (%v)", res.body, err)
			}
			if strings.Contains(string(res.body), "operator") {
				t.Fatal("preview unexpectedly includes the current operator")
			}
		})
	}
	if n := outbound.Load(); n != 0 {
		t.Fatalf("preview made %d outbound requests", n)
	}
}

func TestSIEMPreviewRequiresSessionAndKnownSample(t *testing.T) {
	r := newRig(t, "")
	const path = "/api/siem/preview"
	if res := r.do(http.MethodGet, path+"?sample=http", nil, nil, nil); res.code != http.StatusUnauthorized {
		t.Fatalf("preview without session: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	for _, query := range []string{"", "?sample=unknown", "?sample=http&sample=base", "?sample=http&destination=not-a-sample"} {
		if res := r.do(http.MethodGet, path+query, nil, c, nil); res.code != http.StatusBadRequest {
			t.Errorf("%q: got %d", query, res.code)
		}
	}
	if res := r.do(http.MethodPost, path+"?sample=http", map[string]interface{}{}, c, nil); res.code != http.StatusMethodNotAllowed {
		t.Errorf("preview POST: got %d", res.code)
	}
	if res := r.do(http.MethodGet, path+"?sample=http", nil, c, nil); res.code != http.StatusOK {
		t.Errorf("preview without any destination configured: got %d", res.code)
	}
}
