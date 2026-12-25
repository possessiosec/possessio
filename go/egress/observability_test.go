// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"fmt"
	"strings"
	"testing"
	"time"

	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// BK-QC18, ST-1269: the observation filter of the edge runs with observability_mode, so Envoy sends each piece
// without waiting and ignores any answer. The service answers nothing on such a stream, reads only what it covers,
// and records findings as observation even for a route already promoted.

// observeStream sends the messages the way the observation filter does (its metadata, observability_mode, no
// waiting) and returns what the service answered before the stream ended.
func observeStream(t *testing.T, c extprocv3.ExternalProcessorClient, msgs ...*extprocv3.ProcessingRequest) []*extprocv3.ProcessingResponse {
	t.Helper()
	return streamWith(t, c, []string{"observe"}, true, msgs...)
}

// streamWith sends msgs on a stream with these mode metadata values and observability_mode, without waiting, and
// returns every answer until the service ends the stream.
func streamWith(t *testing.T, c extprocv3.ExternalProcessorClient, modes []string, po bool, msgs ...*extprocv3.ProcessingRequest) []*extprocv3.ProcessingResponse {
	t.Helper()
	s := openMode(t, c, modes...)
	for _, m := range msgs {
		m.ObservabilityMode = po
		if err := s.s.Send(m); err != nil {
			break // the service already ended the stream
		}
	}
	_ = s.s.CloseSend()
	var got []*extprocv3.ProcessingResponse
	for {
		r, err := s.s.Recv()
		if err != nil {
			return got
		}
		got = append(got, r)
	}
}

// refusedOrHeld: an answer that refuses (immediate response) or holds the response body.
func refusedOrHeld(got []*extprocv3.ProcessingResponse) bool {
	for _, r := range got {
		if r.GetImmediateResponse() != nil || r.GetModeOverride().GetResponseBodyMode() == filterv3.ProcessingMode_BUFFERED_PARTIAL {
			return true
		}
	}
	return false
}

func chunkOf(b string, eos bool) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte(b), EndOfStream: eos}}}
}

func reqChunk(b string, eos bool) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte(b), EndOfStream: eos}}}
}

func TestObservabilityStreamNeverRefuses(t *testing.T) {
	for _, m := range []Modes{DefaultModes(), {Canary: ModeEnforce, OwnerField: ModeEnforce}} {
		o := newObserver(t, alice)
		o.g.SwapModes(m) // enforce behind the observation filter: the edge was not recreated yet
		c := epClientFor(t, NewExtProc(o.g))
		got := observeStream(t, c,
			reqHeaders(true, ":path", "/conta/?id=2", "possessio-context", "valid", "accept-encoding", "gzip"),
			respHeaders(":status", "200", "content-type", "text/html"),
			chunkOf("<html><td>", false), chunkOf(canB, false), chunkOf("</td></html>", true))
		if refusedOrHeld(got) {
			t.Fatalf("%v: an observation stream refused or held: %v", m, got)
		}
		if out := o.outcomes(t, 1, 2*time.Second); len(out) != 1 || out[0] != "cross_account/would_block" {
			t.Fatalf("%v: the finding is recorded as observation, never as refused: %v", m, out)
		}
		if o.g.Quarantined() != 0 {
			t.Fatalf("%v: no quarantine starts from a stream that refused nothing", m)
		}
		if c := o.g.Counts(); c.Responses != 1 || len(c.Blocked) != 0 {
			t.Fatalf("%v: counts %+v", m, c)
		}
	}
}

// BK-QC18: the mode of the stream is the metadata of the filter. Without valid metadata, observability_mode decides:
// a synchronous stream is refused with 503 (fail closed), an observation stream is read as observation; both alarm.
func TestStreamModeFromMetadata(t *testing.T) {
	cases := []struct {
		name    string
		modes   []string
		po      bool
		want    string // "503", "403" or "observe"
		alarmed string // part of the alarm, or "" for none
	}{
		{"missing, synchronous", nil, false, "503", "sem metadado válido; recusado"},
		{"missing, observation", nil, true, "observe", "sem metadado válido; tratado como observação"},
		{"repeated, synchronous", []string{"enforce", "enforce"}, false, "503", "recusado"},
		{"unknown, synchronous", []string{"Enforce"}, false, "503", "recusado"},
		{"repeated, observation", []string{"observe", "enforce"}, true, "observe", "tratado como observação"},
		{"unknown, observation", []string{"monitor"}, true, "observe", "tratado como observação"},
		{"enforce", []string{"enforce"}, false, "403", ""},
		{"observe, observability_mode false", []string{"observe"}, false, "observe", "diverge do observability_mode"},
		{"enforce, observability_mode true", []string{"enforce"}, true, "403", "diverge do observability_mode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := newObserver(t, alice)
			o.g.SwapModes(canaryEnforced)
			got := streamWith(t, epClientFor(t, NewExtProc(o.g)), tc.modes, tc.po,
				reqHeaders(true, ":path", "/conta/?id=2", "possessio-context", "valid"),
				respHeaders(":status", "200", "content-type", "text/html"),
				chunkOf("<td>"+canB+"</td>", true))
			status := ""
			for _, r := range got {
				if ir := r.GetImmediateResponse(); ir != nil {
					status = fmt.Sprint(int32(ir.GetStatus().GetCode()))
				}
			}
			out := o.outcomes(t, 1, 300*time.Millisecond)
			switch tc.want {
			case "503":
				if status != "503" || len(got) != 1 || len(out) != 0 {
					t.Fatalf("refused with 503 at once, nothing read: %s %v %v", status, got, out)
				}
			case "403":
				if status != "403" || len(out) == 0 || out[0] != "cross_account/blocked" {
					t.Fatalf("enforce refuses as before: %s %v", status, out)
				}
			case "observe":
				if refusedOrHeld(got) || len(out) != 1 || out[0] != "cross_account/would_block" || len(o.g.Counts().Blocked) != 0 {
					t.Fatalf("observation: no refusal, no blocked: %v %v", got, out)
				}
			}
			o.mu.Lock()
			alarms := 0
			for _, l := range o.logs {
				if strings.Contains(l, "ALARM modo do stream") {
					alarms++
					if tc.alarmed == "" || !strings.Contains(l, tc.alarmed) {
						t.Errorf("unexpected alarm %q", l)
					}
				}
			}
			o.mu.Unlock()
			if want := map[bool]int{true: 1, false: 0}[tc.alarmed != ""]; alarms != want {
				t.Fatalf("%d alarms, want %d: %v", alarms, want, o.logs)
			}
		})
	}
}

// Every body of the application comes on this filter; only the covered answer and the login form are kept.
func TestObservabilityStreamReadsOnlyWhatItCovers(t *testing.T) {
	o := newObserver(t, alice)
	ep := NewExtProc(o.g)
	c := epClientFor(t, ep)
	observeStream(t, c,
		reqHeaders(false, ":method", "POST", ":path", "/upload", "possessio-context", "valid"),
		reqChunk(strings.Repeat("u", 32<<10), false), reqChunk(canB, true),
		respHeaders(":status", "200", "content-type", "text/html"),
		chunkOf("<td>"+canB+"</td>", true))
	if out := o.outcomes(t, 1, 200*time.Millisecond); len(out) != 0 {
		t.Fatalf("an uncovered exchange is not read: %v", out)
	}
	if c := o.g.Counts(); c.Responses != 0 || c.Uninspectable != 0 {
		t.Fatalf("an uncovered exchange is not counted: %+v", c)
	}
	// br is uninspectable at the headers; its body is not counted a second time.
	observeStream(t, c,
		reqHeaders(true, ":path", "/conta/?id=2", "possessio-context", "valid"),
		respHeaders(":status", "200", "content-type", "text/html", "content-encoding", "br"),
		chunkOf("\x1b", false), chunkOf("\x03", true))
	if c := o.g.Counts(); c.Uninspectable != 1 {
		t.Fatalf("one uninspectable answer counts once: %+v", c)
	}
	for end := time.Now().Add(time.Second); ep.inFlight.Load() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("memory budget not given back: %d", ep.inFlight.Load())
		}
	}
}

// The login form comes in pieces and without waiting; it still binds the user, up to MaxLoginBody.
func TestObservabilityStreamBindsTheLogin(t *testing.T) {
	login := func(c extprocv3.ExternalProcessorClient, pieces ...string) {
		msgs := []*extprocv3.ProcessingRequest{reqHeaders(false, ":method", "POST", ":path", "/login.php", "cookie", "PHPSESSID=abc")}
		for i, p := range pieces {
			msgs = append(msgs, reqChunk(p, i == len(pieces)-1))
		}
		msgs = append(msgs, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{Headers: hmap(":status", "302", "location", "index.php"), EndOfStream: true}}})
		observeStream(t, c, msgs...)
	}
	o := newObserver(t, nil)
	c := epClientFor(t, NewExtProc(o.g))
	login(c, "username=al", "ice&password=x")
	if user, ok := o.g.sessions.get(o.g.mac("abc"), time.Now()); !ok || user != "alice" {
		t.Fatalf("the login in pieces binds the user: %q %v", user, ok)
	}
	o = newObserver(t, nil)
	c = epClientFor(t, NewExtProc(o.g))
	login(c, "username=alice&pad="+strings.Repeat("p", MaxLoginBody), "&password=x")
	if _, ok := o.g.sessions.get(o.g.mac("abc"), time.Now()); ok {
		t.Fatal("a login form larger than the limit binds nobody")
	}
}

// A message out of order on an observation stream gets no 503: the service just closes the stream.
func TestObservabilityStreamOutOfOrder(t *testing.T) {
	o := newObserver(t, alice)
	o.g.SwapModes(canaryEnforced)
	if got := observeStream(t, epClientFor(t, NewExtProc(o.g)), chunkOf("x", true)); refusedOrHeld(got) {
		t.Fatalf("nothing is refused on an observation stream: %v", got)
	}
}
