// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

var testCF = CFSettings{Zone: testZone, Hosts: []string{"app.example.com", "api.example.com"}}

// BK-BAN17: cloudflare.env has the zone and 1..32 lower-case names, nothing else.
func TestCFEnv(t *testing.T) {
	s, err := ParseCFEnv(testCF.RenderCFEnv())
	if err != nil || s.Zone != testZone || strings.Join(s.Hosts, ",") != "app.example.com,api.example.com" {
		t.Fatalf("round trip: %+v %v", s, err)
	}
	for _, bad := range []string{
		"POSSESSIO_CF_ZONE=" + testZone,
		"POSSESSIO_CF_ZONE=" + testZone + "\nPOSSESSIO_CF_ORIGIN_HOSTS=*.example.com",
		"POSSESSIO_CF_ZONE=" + testZone + "\nPOSSESSIO_CF_ORIGIN_HOSTS=App.example.com",
		"POSSESSIO_CF_ZONE=" + testZone + "\nPOSSESSIO_CF_ORIGIN_HOSTS=a.example.com,a.example.com",
		"POSSESSIO_CF_ZONE=nope\nPOSSESSIO_CF_ORIGIN_HOSTS=a.example.com",
		"POSSESSIO_CF_ZONE=" + testZone + "\nPOSSESSIO_CF_ORIGIN_HOSTS=a.example.com\nPOSSESSIO_CF_TOKEN=x",
		"POSSESSIO_CF_ZONE=" + testZone + "\nPOSSESSIO_CF_ORIGIN_HOSTS=$(id).example.com",
	} {
		if _, err := ParseCFEnv(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// BK-BAN18: a one-use CA and a clientAuth-only leaf it signs; the CA key is never returned.
func TestNewOriginPull(t *testing.T) {
	now := time.Now()
	p, err := NewOriginPull(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(p.Cert, p.Key); err != nil {
		t.Fatalf("leaf and key do not match: %v", err)
	}
	cb, _ := pem.Decode(p.CACert)
	ca, err := x509.ParseCertificate(cb.Bytes)
	if err != nil || !ca.IsCA || ca.Subject.CommonName != OriginCAName {
		t.Fatalf("ca: %v", err)
	}
	lb, _ := pem.Decode(p.Cert)
	leaf, _ := x509.ParseCertificate(lb.Bytes)
	if leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("leaf must be a clientAuth-only end entity")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("leaf does not chain to the CA: %v", err)
	}
	if leaf.NotAfter.After(ca.NotAfter) || leaf.NotAfter.Sub(now) > OriginLeafLife {
		t.Fatal("leaf outlives its CA or the limit")
	}
	if strings.Contains(string(p.CACert), "PRIVATE") {
		t.Fatal("CA key leaked")
	}
	q, _ := NewOriginPull(now)
	if string(q.CACert) == string(p.CACert) {
		t.Fatal("two pulls share a CA")
	}
}

// BK-BAN19, BK-BAN20, BK-BAN21: prepare uploads and adds the CA to the trust file, enable binds the names, renewal
// keeps the old CA until every name is active on the new certificate, prune then drops it, and certificates that
// are not ours are never touched.
func TestOriginLifecycle(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	ctx := context.Background()
	now := time.Now()
	// someone else's certificate in the zone
	f.origin.certs = append(f.origin.certs, map[string]any{"id": "foreign-1", "status": "active", "issuer": "CN=Other CA",
		"expires_on": now.Add(900 * time.Hour).UTC().Format(time.RFC3339)})

	st, err := c.ReadOrigin(ctx, testCF, nil, now)
	if err != nil || st.Ready || !st.Renew {
		t.Fatalf("fresh zone: %+v %v", st, err)
	}
	id, trust, err := c.PrepareOrigin(ctx, nil, now)
	if err != nil || len(trust) != 1 || trust[0].CertID != id {
		t.Fatalf("prepare: %v %+v", err, trust)
	}
	for _, rq := range f.requests {
		if strings.Contains(rq, "PRIVATE") || strings.Contains(rq, "BEGIN") {
			t.Fatalf("key or certificate in a URL: %s", rq)
		}
	}
	if !strings.Contains(f.origin.lastKey, "PRIVATE KEY") {
		t.Fatal("key not uploaded in the body")
	}
	if err := c.EnableOrigin(ctx, testCF, "not-in-trust", trust); err == nil {
		t.Fatal("enabled a certificate the edge does not trust")
	}
	if err := c.EnableOrigin(ctx, testCF, id, trust); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseTrust(RenderTrust(trust))
	if err != nil || len(parsed) != 1 || parsed[0].CertID != id {
		t.Fatalf("trust round trip: %v", err)
	}
	if st, _ = c.ReadOrigin(ctx, testCF, trust, now); !st.Ready || st.Renew || st.Current != id {
		t.Fatalf("after enable: %+v", st)
	}
	// 380 days later the certificate is within 30 days of expiry: renew
	later := now.Add(380 * 24 * time.Hour)
	if st, _ = c.ReadOrigin(ctx, testCF, trust, later); !st.Renew || st.Ready {
		t.Fatalf("near expiry must renew: %+v", st)
	}
	id2, trust2, err := c.PrepareOrigin(ctx, trust, later)
	if err != nil || len(trust2) != 2 {
		t.Fatalf("renew prepare: %v", err)
	}
	// before enable, prune refuses (names still on the old certificate, which the new trust file still holds)
	if err := c.EnableOrigin(ctx, testCF, id2, trust2); err != nil {
		t.Fatal(err)
	}
	f.origin.hosts["api.example.com"]["status"] = "pending_deployment"
	if rep, err := c.PruneOrigin(ctx, testCF, trust2, later); err == nil || len(rep.Kept) != 2 {
		t.Fatalf("pruned while a name was switching: %+v %v", rep, err)
	}
	f.origin.hosts["api.example.com"]["status"] = "active"
	rep, err := c.PruneOrigin(ctx, testCF, trust2, later)
	if err != nil || len(rep.Kept) != 1 || rep.Kept[0].CertID != id2 || len(rep.Deleted) != 1 || rep.Deleted[0] != id {
		t.Fatalf("prune: %+v %v", rep, err)
	}
	n, err := c.DisableOrigin(ctx, testCF)
	if err != nil || n != 1 || len(f.origin.hosts) != 0 {
		t.Fatalf("disable: %d %v %v", n, err, f.origin.hosts)
	}
	if len(f.origin.certs) != 1 || f.origin.certs[0]["id"] != "foreign-1" {
		t.Fatalf("touched a certificate that is not ours: %v", f.origin.certs)
	}
}

// BK-BAN19: the trust file holds only origin pull CAs with their marker; anything else is refused.
func TestParseTrustRefusals(t *testing.T) {
	p, _ := NewOriginPull(time.Now())
	good := RenderTrust([]TrustEntry{{CertID: "abc", PEM: p.CACert}})
	if _, err := ParseTrust(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		string(p.CACert),                           // no marker
		trustMarker + "abc\n" + string(p.Cert),     // a leaf, not a CA
		trustMarker + "a b/c\n" + string(p.CACert), // bad id
		good + "garbage\n",                         // trailing junk
		strings.Repeat(good, maxTrustEntries+1),    // too many
	} {
		if _, err := ParseTrust(bad); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
}
