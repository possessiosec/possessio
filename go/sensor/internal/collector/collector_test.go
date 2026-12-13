// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package collector

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/envelope"
)

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func setup(t *testing.T) (*Verifier, *envelope.Sealer, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := NewVerifier()
	v.Register("s1", pub)
	return v, envelope.NewSealer("s1", priv, 0, ""), priv
}

func seal(t *testing.T, s *envelope.Sealer) []byte {
	w, err := s.Seal(envelope.KindHeartbeat, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func refused(t *testing.T, v *Verifier, w []byte, reason string) {
	t.Helper()
	_, err := v.Accept(w, t0)
	if err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("want %s, got %v", reason, err)
	}
}

// NT-09 (BK-N63): replay, fork and unknown sensor refused; gap accepted with an alarm.
func TestNT09ChainRefusals(t *testing.T) {
	v, s, priv := setup(t)
	w1, w2 := seal(t, s), seal(t, s)
	if _, err := v.Accept(w1, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(w2, t0); err != nil {
		t.Fatal(err)
	}
	refused(t, v, w2, ReasonReplay)

	// fork: a second sealer continues from seq 2 with another prev
	f := envelope.NewSealer("s1", priv, 2, strings.Repeat("0", 64))
	refused(t, v, seal(t, f), ReasonFork)

	// gap: seq 3 was dropped by the spool; seq 4 is accepted with an alarm
	seal(t, s)
	res, err := v.Accept(seal(t, s), t0)
	if err != nil || res.Alarm != AlarmGap || res.Envelope.Seq != 4 {
		t.Fatalf("gap: %+v %v", res, err)
	}
	if _, err := v.Accept(seal(t, s), t0); err != nil {
		t.Fatalf("chain must continue after a gap: %v", err)
	}

	_, other, _ := ed25519.GenerateKey(rand.Reader)
	refused(t, v, seal(t, envelope.NewSealer("ghost", other, 0, "")), ReasonUnknownSensor)
	refused(t, v, seal(t, envelope.NewSealer("s1", other, 0, "")), envelope.ReasonBadSignature)
}

// BK-N65: a restart is accepted with an alarm; a silent reset is not.
func TestRestartAcceptedWithAlarm(t *testing.T) {
	v, s, priv := setup(t)
	if _, err := v.Accept(seal(t, s), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(seal(t, s), t0); err != nil {
		t.Fatal(err)
	}
	silent := envelope.NewSealer("s1", priv, 0, "")
	refused(t, v, seal(t, silent), ReasonReplay)
	r := envelope.NewSealer("s1", priv, 0, "")
	r.Restart = true
	res, err := v.Accept(seal(t, r), t0)
	if err != nil || res.Alarm != AlarmRestart {
		t.Fatalf("got %+v %v", res, err)
	}
	if _, err := v.Accept(seal(t, r), t0); err != nil {
		t.Fatalf("chain after restart: %v", err)
	}
}

// BK-N64: five missed heartbeats raise silence.
func TestSilenceAlarm(t *testing.T) {
	v, s, _ := setup(t)
	if _, err := v.Accept(seal(t, s), t0); err != nil {
		t.Fatal(err)
	}
	if got := v.Silent(t0.Add(4*time.Minute), time.Minute); len(got) != 0 {
		t.Fatalf("too early: %v", got)
	}
	if got := v.Silent(t0.Add(5*time.Minute+time.Second), time.Minute); len(got) != 1 || got[0] != "s1" {
		t.Fatalf("got %v", got)
	}
}

// BK-N24: dropped envelopes reported by the sensor raise a gap alarm.
func TestDroppedCounterRaisesAlarm(t *testing.T) {
	v, s, _ := setup(t)
	w, _ := s.Seal(envelope.KindHeartbeat, map[string]int64{"dropped": 3}, t0)
	res, err := v.Accept(w, t0)
	if err != nil || res.Alarm != AlarmDropped {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestFirstContactMustStartTheChain(t *testing.T) {
	v, s, _ := setup(t)
	seal(t, s)
	refused(t, v, seal(t, s), ReasonGap)
}

// A restarted collector continues each chain from the heads it saved, so the
// sensors' next envelopes are not refused as a gap.
func TestHeadsSurviveRestart(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := NewVerifier()
	v.Register("s1", pub)
	s := envelope.NewSealer("s1", priv, 0, "")
	for i := 0; i < 3; i++ {
		w, _ := s.Seal(envelope.KindHeartbeat, nil, t0)
		if _, err := v.Accept(w, t0); err != nil {
			t.Fatal(err)
		}
	}
	heads := v.Heads()
	if heads["s1"].Seq != 3 || heads["s1"].Hash == "" {
		t.Fatalf("heads %+v", heads)
	}
	v2 := NewVerifier()
	v2.Register("s1", pub)
	v2.Restore(heads, t0)
	w, _ := s.Seal(envelope.KindHeartbeat, nil, t0)
	if r, err := v2.Accept(w, t0); err != nil || r.Alarm != "" {
		t.Fatalf("after restore: %+v %v", r, err)
	}
	if _, err := v2.Accept(w, t0); err == nil {
		t.Fatal("replay accepted after restore")
	}
}

// BK-N63: a heartbeat whose payload is ambiguous (a duplicate "dropped", where
// the last would win) is refused with the envelope, so it can never hide drops.
func TestAmbiguousHeartbeatIsRefused(t *testing.T) {
	v, s, _ := setup(t)
	w, _ := s.Seal(envelope.KindHeartbeat, rawPayload(`{"dropped":3,"dropped":0}`), t0)
	if res, err := v.Accept(w, t0); err == nil {
		t.Fatalf("accepted %+v", res)
	}
}

type rawPayload string

func (r rawPayload) MarshalJSON() ([]byte, error) { return []byte(r), nil }
