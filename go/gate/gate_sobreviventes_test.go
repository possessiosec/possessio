// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strconv"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Condições do gate.go que o estudo de mutação achou sem teste.

// O dono de sessão gravado por uma réplica vale na outra quando as duas recebem o mesmo SessionOwners (Redis, em
// produção): o gate usa o que veio nas opções, não um mapa próprio.
func TestSessionOwnersFromOptionsAreShared(t *testing.T) {
	const sid = "PHPSESSID=k3v9shared0session0value"
	f := owning(t, "enforce")
	clock := func() time.Time { return f.now }
	shared := NewMemorySessionOwners(clock)
	replica := func() *Gate {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return NewWith(f.g.cfg.Load(), clock, server.NewMemoryReplayCache(clock), f.reg, server.AssertionKey{Kid: "k", Priv: priv},
			Options{SessionOwners: shared})
	}
	a, b := replica(), replica()
	if d := a.Check(withCookie(userReq(f, "GET", freshPath()), sid)); !d.Forward {
		t.Fatalf("réplica A, dona: %+v", d)
	}
	if d := b.Check(withCookie(f.own("GET", freshPath()), sid)); d.Forward || d.Reason != "session.OTHER_SUBJECT" {
		t.Errorf("réplica B, outro usuário com a sessão da dona gravada em A: %+v", d)
	}
}

// Com gate.refuseUnseenBody, o corpo não inspecionado sem content-length (HTTP/2 não o manda) também é recusado: o
// corpo que chegou conta como corpo declarado.
func TestRefuseUnseenBodyWithoutContentLength(t *testing.T) {
	f := r4(t, "enforce", false)
	f.g.cfg.Load().RefuseUnseenBody = true
	r := withBody(f.own("POST", "/v1/files/h2-"+strconv.Itoa(appSessionPaths)), "application/x-www-form-urlencoded", []byte("a=1"))
	delete(r.Headers, "content-length")
	r.BodySeen = false
	if d := f.g.Check(r); d.Forward || d.Status != 413 || d.Reason != "request.BODY_NOT_INSPECTED" {
		t.Errorf("corpo não inspecionado sem content-length, com a opção: %+v", d)
	}
}
