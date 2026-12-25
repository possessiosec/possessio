// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"sort"
	"strings"
	"testing"
)

// ST-1274, ST-1277, BK-QC19: the configuration folder of the egress guard holds the canaries and state.key, the key
// that seals who logged in; the state folder holds the sealed logins. Both enter only the egress service, in every
// compose file of the package. The console and the telemetry see only egress-log.
func TestEgressStateIsOnlyInEgress(t *testing.T) {
	where := map[string][]string{}
	for _, m := range composeMounts(t) {
		host, target, _ := m.split()
		if strings.Contains(host, "CONFIG_DIR") && strings.HasSuffix(host, "}/egress") || strings.Contains(host, "egress-state") || strings.Contains(host, "state.key") ||
			target == "/etc/possessio/egress" || target == "/var/lib/possessio-egress" {
			where[host] = append(where[host], m.file+":"+m.service)
		}
	}
	if len(where) != 2 {
		t.Fatalf("the egress configuration and state folders: %v", where)
	}
	for host, svcs := range where {
		sort.Strings(svcs)
		if len(svcs) != 1 || !strings.HasSuffix(svcs[0], "compose.production.yaml:egress") {
			t.Errorf("%s is mounted in %v", host, svcs)
		}
	}
}
