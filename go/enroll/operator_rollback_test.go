// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/rand"
	"errors"
	"testing"
)

// stagedRegistry keeps the writes of one transaction apart and hands them to
// the base only when the transaction ends without error, as PostgreSQL does.
type stagedRegistry struct {
	DeviceRegistry
	pending map[string][2]RegisteredDevice // id -> before, after
}

func (s *stagedRegistry) ByID(id string) (*RegisteredDevice, error) {
	if p, ok := s.pending[id]; ok {
		d := p[1]
		return &d, nil
	}
	return s.DeviceRegistry.ByID(id)
}

func (s *stagedRegistry) Replace(before, after RegisteredDevice) error {
	if p, ok := s.pending[before.DeviceID]; ok {
		before = p[0]
	}
	s.pending[before.DeviceID] = [2]RegisteredDevice{before, after}
	return nil
}

// failingAudit writes nothing and fails: the trail breaks in the middle of the transaction.
type failingAudit struct{ calls int }

func (f *failingAudit) Append(AuditEntry) error { f.calls++; return errors.New("trilha fora") }

type stagedTx struct {
	reg   DeviceRegistry
	audit AuditLog
}

func (t stagedTx) Run(work func(DeviceRegistry, AuditLog) error) error {
	st := &stagedRegistry{DeviceRegistry: t.reg, pending: map[string][2]RegisteredDevice{}}
	if err := work(st, t.audit); err != nil {
		return err // rollback: nothing staged reaches the base
	}
	for _, p := range st.pending {
		if err := t.reg.Replace(p[0], p[1]); err != nil {
			return err
		}
	}
	return nil
}

// ST-1196..1198, BK-CD82: when the trail line cannot be written, suspend,
// resume and revoke return an error, so the transaction rolls back: the
// device keeps its state, the CA revokes nothing and the IdP is not told.
func TestOperatorChangeWithBrokenTrailChangesNothing(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(f fixture)
		act   func(s *EnrollmentService, id string) error
	}{
		{"suspend", func(fixture) {}, func(s *EnrollmentService, id string) error { return s.Suspend("operator:ana", id, "cli-1") }},
		{"resume", func(f fixture) {
			if err := f.s.Suspend("operator:ana", f.first.DeviceID, "cli-0"); err != nil {
				t.Fatal(err)
			}
		}, func(s *EnrollmentService, id string) error { return s.Resume("operator:ana", id, "cli-1") }},
		{"revoke", func(fixture) {}, func(s *EnrollmentService, id string) error { return s.Revoke("operator:ana", id, "cli-1") }},
	} {
		f := enrolled(t)
		c.setup(f)
		id := f.first.DeviceID
		before := f.h.device(t, id)
		entries, revoked, told := len(f.h.audit.Entries()), len(f.h.issuer.revoked), len(f.h.notifier.messages)
		bad := &failingAudit{}
		s, err := NewEnrollmentService(Deps{Config: f.h.config, Clock: f.h.clock.Now, Random: rand.Reader, Challenges: f.h.challenges,
			Attestation: f.h.attestation, InstalledKey: f.h.installed, Issuer: f.h.issuer, Registry: f.h.registry, Audit: bad,
			Notifier: f.h.notifier, Tx: stagedTx{f.h.registry, bad}})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.act(s, id); err == nil || bad.calls != 1 {
			t.Fatalf("%s: err %v, trail calls %d", c.name, err, bad.calls)
		}
		if d := f.h.device(t, id); !d.Equal(before) {
			t.Errorf("%s: state changed without its trail line: %s -> %s", c.name, before.State, d.State)
		}
		if len(f.h.audit.Entries()) != entries || len(f.h.issuer.revoked) != revoked || len(f.h.notifier.messages) != told {
			t.Errorf("%s: trail %d->%d, CA %d->%d, IdP %d->%d", c.name, entries, len(f.h.audit.Entries()), revoked,
				len(f.h.issuer.revoked), told, len(f.h.notifier.messages))
		}
	}
}
