// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"strings"
	"testing"
)

// The installer writes POSSESSIO_APP_n_RELAY for every application (deploy/container/wizard.sh); the screen must
// read that file, keep the value on a round trip and refuse what apps.sh refuses.
func TestParseAppsRelay(t *testing.T) {
	env := appsEnv + "POSSESSIO_APP_1_RELAY=observe\nPOSSESSIO_APP_2_RELAY=block\n"
	apps, err := parseApps(env)
	if err != nil {
		t.Fatalf("installer file refused: %v", err)
	}
	if apps[0].Relay != "observe" || apps[1].Relay != "block" {
		t.Fatalf("%+v", apps)
	}
	again, err := parseApps(renderApps(apps))
	if err != nil || again[0] != apps[0] || again[1] != apps[1] {
		t.Fatalf("round trip: %v %+v", err, again)
	}
	if !strings.Contains(renderApps(apps), "POSSESSIO_APP_2_RELAY=block\n") {
		t.Fatal("relay dropped from the file")
	}
	for name, text := range map[string]string{
		"unknown relay":         appsEnv + "POSSESSIO_APP_2_RELAY=bypass\n",
		"block without enforce": appsEnv + "POSSESSIO_APP_1_RELAY=block\n",
	} {
		if _, err := parseApps(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The gate picks the route by host and then by path (deploy/container/apps.sh): two applications on different
// public addresses may both sit on "/", and the screen must accept what apply accepts.
func TestParseAppsSamePathOtherHost(t *testing.T) {
	if _, err := parseApps(strings.Replace(appsEnv, "PREFIX=/api", "PREFIX=/", 1)); err != nil {
		t.Fatalf("same path on another host refused: %v", err)
	}
	same := strings.Replace(strings.Replace(appsEnv, "PREFIX=/api", "PREFIX=/", 1), "APP_2_HOST=api.example.com", "APP_2_HOST=DVWA.example.com", 1)
	if _, err := parseApps(same); err == nil {
		t.Fatal("same path on the same host (any case) accepted")
	}
}
