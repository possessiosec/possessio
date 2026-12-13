// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"possessio/sensor/internal/strictjson"
)

// RenewPath is where an enrolled sensor renews its client certificate.
const RenewPath = "/v1/enroll/renew"

// RenewWindow is how close to expiry a certificate may be renewed: earlier
// requests are refused, so a stolen certificate cannot be kept alive forever
// without also being used inside this window (BK-AE09).
const RenewWindow = 15 * 24 * time.Hour

// RenewHandler is POST /v1/enroll/renew {csr}: the sensor proves it holds a
// certificate this collector's minimal CA issued (mTLS, verified by the TLS
// layer and the deny-by-default check in front of every route) and gets a new
// one for the same key and the same id. The id must still be enrolled.
func (c *Collector) RenewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			answer(w, http.StatusMethodNotAllowed, map[string]string{"error": "method"})
			return
		}
		if c.CA == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			answer(w, http.StatusForbidden, map[string]string{"error": "no_ca_or_cert"})
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		var in struct {
			CSR string `json:"csr"`
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
		if err != nil || len(b) > maxRequest || strictjson.Decode(b, &in) != nil {
			answer(w, http.StatusBadRequest, map[string]string{"error": "malformed"})
			return
		}
		cert, status, reason := c.renew(leaf, in.CSR)
		if status != http.StatusOK {
			c.log(map[string]interface{}{"result": "refused", "reason": "renew: " + reason, "claimed_sensor": clip(leaf.Subject.CommonName)})
			answer(w, status, map[string]string{"error": reason})
			return
		}
		c.log(map[string]interface{}{"result": "enroll", "event": "cert_renewed", "sensor": leaf.Subject.CommonName})
		answer(w, http.StatusOK, map[string]string{"cert": cert})
	})
}

func (c *Collector) renew(leaf *x509.Certificate, csrB64 string) (string, int, string) {
	if leaf.CheckSignatureFrom(c.CA.Cert) != nil {
		return "", http.StatusForbidden, "not_ours" // only certificates of this minimal CA renew here
	}
	id := leaf.Subject.CommonName
	if !IDRe.MatchString(id) {
		return "", http.StatusForbidden, "id"
	}
	csr, err := parseCSR(csrB64)
	if err != nil {
		return "", http.StatusBadRequest, "csr"
	}
	if !samePub(leaf.PublicKey, csr.PublicKey) {
		return "", http.StatusForbidden, "other_key"
	}
	now := c.Now()
	if leaf.NotAfter.Sub(now) > RenewWindow {
		return "", http.StatusConflict, "not_yet"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// The record's path comes from the directory listing, never from the certificate: the CN only selects
	// which existing entry is meant (the id rule above already allows no separator).
	rec, ok := c.Dir.lookup("enrolled", id+".json")
	var req Request
	if !ok || readJSON(rec, &req) != nil {
		return "", http.StatusForbidden, "not_enrolled"
	}
	cert, err := c.issue(id, csrB64)
	if err != nil {
		return "", http.StatusInternalServerError, "issue"
	}
	req.Cert = cert
	if writeJSON(rec, req) != nil {
		return "", http.StatusInternalServerError, "store"
	}
	return cert, http.StatusOK, ""
}

func samePub(a, b interface{}) bool {
	pa, ok1 := a.(*ecdsa.PublicKey)
	pb, ok2 := b.(*ecdsa.PublicKey)
	return ok1 && ok2 && pa.Equal(pb)
}

// ParseCertPEM returns the first certificate of a PEM text.
func ParseCertPEM(s string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("enroll: certificate unreadable")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// lookup returns the path of sub/name as found in the directory listing.
func (d Dir) lookup(sub, name string) (string, bool) {
	dir := d.path(sub)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, e := range ents {
		if e.Type().IsRegular() && e.Name() == name {
			return filepath.Join(dir, e.Name()), true
		}
	}
	return "", false
}
