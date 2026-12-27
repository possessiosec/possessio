// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BK-WS01, BK-WS05, BK-WS06: POSSESSIO_APP_n_WEBSOCKET and POSSESSIO_APP_n_IDLE_TIMEOUT are read, kept through a round
// trip and written only when they are not the default (off, 15 s).
func TestAppsWebSocketIdleParseAndRender(t *testing.T) {
	apps, err := parseApps(appsEnv + "POSSESSIO_APP_2_WEBSOCKET=on\nPOSSESSIO_APP_2_IDLE_TIMEOUT=45\nPOSSESSIO_APP_1_WEBSOCKET=off\nPOSSESSIO_APP_1_IDLE_TIMEOUT=15\n")
	if err != nil || !apps[1].WebSocket || apps[1].IdleTimeout != 45 || apps[0].WebSocket || apps[0].IdleTimeout != 0 {
		t.Fatalf("%v %+v", err, apps)
	}
	text := renderApps(apps)
	if !strings.Contains(text, "POSSESSIO_APP_2_WEBSOCKET=on\n") || !strings.Contains(text, "POSSESSIO_APP_2_IDLE_TIMEOUT=45\n") ||
		strings.Contains(text, "POSSESSIO_APP_1_WEBSOCKET") || strings.Contains(text, "POSSESSIO_APP_1_IDLE_TIMEOUT") {
		t.Fatalf("render:\n%s", text)
	}
	again, err := parseApps(text)
	if err != nil || again[1] != apps[1] || again[0] != apps[0] {
		t.Fatalf("round trip: %v %+v", err, again)
	}
	// Without the keys, the file the console writes is the one it wrote before.
	plain, err := parseApps(appsEnv)
	if err != nil || strings.Contains(renderApps(plain), "WEBSOCKET") || strings.Contains(renderApps(plain), "IDLE_TIMEOUT") {
		t.Fatalf("%v\n%s", err, renderApps(plain))
	}
}

// BK-WS01, BK-WS05: the same values apps.sh refuses are refused when the file is read.
func TestAppsWebSocketIdleParseRefuses(t *testing.T) {
	for _, l := range []string{"WEBSOCKET=yes", "WEBSOCKET=ON", "WEBSOCKET=1", "IDLE_TIMEOUT=4", "IDLE_TIMEOUT=61", "IDLE_TIMEOUT=0",
		"IDLE_TIMEOUT=015", "IDLE_TIMEOUT=30s", "IDLE_TIMEOUT=-1", "IDLE_TIMEOUT=999"} {
		field := strings.ToLower(strings.SplitN(l, "=", 2)[0])
		if _, err := parseApps(appsEnv + "POSSESSIO_APP_2_" + l + "\n"); err == nil || err.Error() != "apps: api "+field && err.Error() != "apps: file value" {
			t.Errorf("%s: %v", l, err)
		}
	}
}

// BK-WS06: the screen turns WebSocket on and sets the idle timeout; the file carries them, the change list names them
// and each change is its own apps_edge_option line in the audit trail.
func TestAppsPreviewWebSocketAndIdle(t *testing.T) {
	r, ck := newAppsRig(t)
	list := limitList()
	list[1]["websocket"] = true
	list[1]["idle_timeout"] = 30
	code, out, body := preview(t, r, ck, list)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if !strings.Contains(out.File, "POSSESSIO_APP_2_WEBSOCKET=on\n") || !strings.Contains(out.File, "POSSESSIO_APP_2_IDLE_TIMEOUT=30\n") ||
		strings.Contains(out.File, "POSSESSIO_APP_1_WEBSOCKET") {
		t.Fatalf("file:\n%s", out.File)
	}
	ch := strings.Join(out.Changes, "|")
	if !strings.Contains(ch, "change api websocket: off -> on") || !strings.Contains(ch, "change api idle_timeout: 15 -> 30") {
		t.Fatalf("changes %q", out.Changes)
	}
	log := r.srv.cfg.Log.(*strings.Builder).String()
	if !strings.Contains(log, `"event":"apps_edge_option"`) || !strings.Contains(log, `"reason":"api websocket off -\u003e on"`) ||
		!strings.Contains(log, `"reason":"api idle_timeout 15 -\u003e 30"`) {
		t.Fatalf("audit:\n%s", log)
	}
}

// An edit that does not send the options keeps them; false and 15 (or 0) put the application back on the default.
func TestAppsPreviewWebSocketKeptAndCleared(t *testing.T) {
	r, ck := newAppsRig(t)
	if err := os.WriteFile(filepath.Join(r.dir, "apps.env"), []byte(appsEnv+"POSSESSIO_APP_2_WEBSOCKET=on\nPOSSESSIO_APP_2_IDLE_TIMEOUT=50\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := preview(t, r, ck, limitList()); !strings.Contains(out.File, "POSSESSIO_APP_2_WEBSOCKET=on\n") || !strings.Contains(out.File, "POSSESSIO_APP_2_IDLE_TIMEOUT=50\n") {
		t.Fatalf("kept:\n%s", out.File)
	}
	for _, v := range []int{0, 15} {
		list := limitList()
		list[1]["websocket"] = false
		list[1]["idle_timeout"] = v
		_, out, _ := preview(t, r, ck, list)
		ch := strings.Join(out.Changes, "|")
		if strings.Contains(out.File, "WEBSOCKET") || strings.Contains(out.File, "IDLE_TIMEOUT") ||
			!strings.Contains(ch, "change api websocket: on -> off") || !strings.Contains(ch, "change api idle_timeout: 50 -> 15") {
			t.Fatalf("idle_timeout %d: %q\n%s", v, out.Changes, out.File)
		}
	}
}

// BK-WS05: out of range is 422 "apps: <app> idle_timeout"; a wrong type is 400, as in the rest of the strict body.
func TestAppsPreviewWebSocketIdleRefused(t *testing.T) {
	r, ck := newAppsRig(t)
	for _, v := range []any{4, 61, 99} {
		list := limitList()
		list[1]["idle_timeout"] = v
		if code, _, body := preview(t, r, ck, list); code != http.StatusUnprocessableEntity || !strings.Contains(body, "apps: api idle_timeout") {
			t.Errorf("idle_timeout %v: %d %s", v, code, body)
		}
	}
	for k, v := range map[string]any{"idle_timeout": "30", "websocket": "on"} {
		list := limitList()
		list[1][k] = v
		if code, _, body := preview(t, r, ck, list); code != http.StatusBadRequest {
			t.Errorf("%s %v: %d %s", k, v, code, body)
		}
	}
	for _, v := range []any{30.5, -1, 100, true} {
		list := limitList()
		list[1]["idle_timeout"] = v
		if code, _, body := preview(t, r, ck, list); code != http.StatusBadRequest {
			t.Errorf("idle_timeout %v: %d %s", v, code, body)
		}
	}
	if strings.Contains(r.srv.cfg.Log.(*strings.Builder).String(), "apps_edge_option") {
		t.Fatal("a refused option was audited as a change")
	}
}
