// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"time"
)

// caWarnDays is how early the console warns about the internal CA (BK-CR04).
const caWarnDays = 90

// caDays returns the whole days left of the first certificate in the file; 0 when it is over. ok is false when there is
// no file configured or no certificate to read: an installation with SPIRE has none, and that is not an alarm.
func caDays(path string, now time.Time) (days int, ok bool) {
	if path == "" {
		return 0, false
	}
	b, err := os.ReadFile(filepath.Clean(path)) // operator's flag, not client input
	if err != nil {
		return 0, false
	}
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		return 0, false
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		return 0, false
	}
	return max(0, int(c.NotAfter.Sub(now)/(24*time.Hour))), true
}
