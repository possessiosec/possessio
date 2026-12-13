// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"possessio/sensor/internal/strictjson"
	"possessio/sensor/internal/transport"
)

// Certificate renewal (agent-enrollment.md, BK-AE09). A sensor enrolled with
// the collector's minimal CA has a 30-day client certificate; inside its last
// RenewBefore it asks the collector for a new one for the same key, over the
// mTLS connection that the current certificate opens. A certificate from the
// infrastructure CA is refused by the collector and stays the operator's job.
const (
	RenewBefore = 10 * 24 * time.Hour
	renewEvery  = 6 * time.Hour
	renewPath   = "/v1/enroll/renew"
)

// certExpiry returns the leaf's NotAfter (zero when unreadable).
func certExpiry(c tls.Certificate) time.Time {
	if len(c.Certificate) == 0 {
		return time.Time{}
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return time.Time{}
	}
	return leaf.NotAfter
}

// maybeRenew renews the client certificate when it is close to expiry, at most
// once every renewEvery. Failures only count as errors: the old certificate
// keeps working until it expires and the next try comes later.
func (a *Agent) maybeRenew(now time.Time) {
	if !a.cfg.Collector.Renew || a.certExpiry.IsZero() || a.certExpiry.Sub(now) > RenewBefore || (!a.renewTried.IsZero() && now.Sub(a.renewTried) < renewEvery) {
		return
	}
	a.renewTried = now
	if err := a.renew(); err != nil {
		a.errors++
	}
}

func (a *Agent) renew() error {
	signer, ok := a.cert.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("renew: client key cannot sign")
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: a.cfg.SensorID}}, signer)
	if err != nil {
		return err
	}
	u, err := url.Parse(a.cfg.Collector.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("renew: collector URL must be https")
	}
	body, err := strictjson.Marshal(map[string]string{"csr": base64.StdEncoding.EncodeToString(csr)})
	if err != nil {
		return err
	}
	res, err := a.client.HTTP().Post(u.Scheme+"://"+u.Host+renewPath, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	_ = res.Body.Close() // resposta já lida
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("renew: collector answered %d", res.StatusCode)
	}
	var out struct {
		Cert string `json:"cert"`
	}
	if err := strictjson.Decode(b, &out); err != nil {
		return err
	}
	blk, _ := pem.Decode([]byte(out.Cert))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return errors.New("renew: certificate unreadable")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	mine, ok2 := signer.Public().(*ecdsa.PublicKey)
	if !ok || !ok2 || !pub.Equal(mine) {
		return errors.New("renew: certificate is not for this key")
	}
	if err := writeFileAtomic(a.cfg.Collector.ClientCert, []byte(out.Cert)); err != nil {
		return err
	}
	nc := tls.Certificate{Certificate: [][]byte{blk.Bytes}, PrivateKey: a.cert.PrivateKey}
	pin, _ := hex.DecodeString(a.cfg.Collector.PinSHA256)
	a.cert, a.certExpiry = nc, leaf.NotAfter
	a.client = transport.New(a.cfg.Collector.URL, nc, pin)
	return nil
}

func writeFileAtomic(p string, b []byte) error {
	p = filepath.Clean(p)
	tmp := filepath.Clean(p + ".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp) // o certificado anterior continua valendo
		return err
	}
	return os.Rename(tmp, p)
}
