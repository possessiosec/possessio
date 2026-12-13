// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"testing"
)

func TestFlags(t *testing.T) {
	if _, err := parse(nil, io.Discard); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	for name, args := range map[string][]string{
		"https without cert":  {"-origin", "https://console.example"},
		"cert on http":        {"-cert", "c", "-key", "k"},
		"tiny heartbeat":      {"-heartbeat", "1ms"},
		"unknown flag":        {"-x"},
		"telemetry over http": {"-telemetry-url", "http://telemetry:9300", "-telemetry-cert", "c", "-telemetry-key", "k", "-telemetry-ca", "a"},
		"telemetry no cert":   {"-telemetry-url", "https://telemetry:9300"},
		"bad gate source":     {"-gate-sources", "10.0.0.5"},
		"bad pin":             {"-collector-pin", "abc"},
		"collector over http": {"-collector-url", "http://collector:8443"},
	} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := parse([]string{"-origin", "https://console.example", "-cert", "c", "-key", "k"}, io.Discard); err != nil {
		t.Fatal(err)
	}
}
