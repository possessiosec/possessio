// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"testing"
	"time"
)

// cutWriter is the edge route seen from the zone: past its timeout nothing else gets through.
type cutWriter struct {
	*httptest.ResponseRecorder
	clock *time.Duration
}

func (w cutWriter) Write(b []byte) (int, error) {
	if *w.clock > EdgeRouteTimeout {
		return 0, errors.New("the edge closed the route")
	}
	return w.ResponseRecorder.Write(b)
}

func (w cutWriter) Flush() {}

// BK-TRAP28, ST-1368: the largest dump, on the default configuration, ends as valid JSON inside the time of the edge
// route, still dripped.
func TestDumpEndsInsideTheRouteTimeout(t *testing.T) {
	tc := DefaultTacticConfig()
	z := newTestZone(t, &fixedClock{t0}, nil, &tc)
	var clock time.Duration
	sleeps := 0
	h := Handler(z, NewCapacityLimiter(8, 8), func(d time.Duration) { clock += d; sleeps++ }, nil, 0)
	r := httptest.NewRequest(http.MethodGet, "/v1/customers?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20", nil)
	r.Header.Set(SessionHeader, sessA)
	w := cutWriter{httptest.NewRecorder(), &clock}
	h.ServeHTTP(w, r)
	body := w.Body.Bytes()
	if !json.Valid(body) {
		t.Fatalf("body cut at %d bytes after %s", len(body), clock)
	}
	if len(body) < 256<<10 {
		t.Fatalf("only %d bytes: the case does not reach the timeout", len(body))
	}
	if clock > EdgeRouteTimeout || clock < 30*time.Second || sleeps < 100 {
		t.Fatalf("took %s in %d steps", clock, sleeps)
	}
}

// BK-TRAP28: a body that already fits keeps its rate; one that does not gets the lowest rate that fits.
func TestFitDrip(t *testing.T) {
	for _, c := range []struct {
		rate, size int
		latency    time.Duration
		want       int
	}{
		{0, 1 << 20, 0, 0},
		{256, 1000, 20 * time.Second, 256},
		{2048, 110 * 2048, 0, 2048},
		{2048, 110*2048 + 1, 0, 2049},
		{2048, 1 << 20, 10 * time.Second, 10486},
		{256, 10_000, 5 * time.Minute, 1000},
	} {
		if got := fitDrip(c.rate, c.size, c.latency); got != c.want {
			t.Errorf("fitDrip(%d, %d, %s) = %d, want %d", c.rate, c.size, c.latency, got, c.want)
		}
	}
}

// BK-TRAP28: the time the zone counts on is the one the installer gives to every route to the cage.
func TestEdgeRouteTimeoutMatchesTheInstaller(t *testing.T) {
	b, err := os.ReadFile("../../../deploy/container/apps.sh")
	if err != nil {
		t.Fatal(err)
	}
	ms := regexp.MustCompile(`route: \{ cluster: possessio_trap, timeout: (\d+)s \}`).FindAllSubmatch(b, -1)
	if len(ms) < 2 {
		t.Fatalf("%d routes to the cage", len(ms))
	}
	for _, m := range ms {
		if n, _ := strconv.Atoi(string(m[1])); time.Duration(n)*time.Second != EdgeRouteTimeout {
			t.Errorf("the edge gives %ss, the zone counts on %s", m[1], EdgeRouteTimeout)
		}
	}
}
