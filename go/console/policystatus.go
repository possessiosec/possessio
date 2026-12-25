// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"time"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Policy and bundles (BK-CO39), read-only: where the policy in force comes
// from, until when it holds and, per route, whether it blocks. In the
// installer's default there is no control plane: apps.env is the source and
// no bundle exists. With one, the gate checked its signature before applying
// it; the console checks it again against the public trust file (-sync-trust,
// written by possessio-gate sync-trust) with cpsync's own verifier, and without
// that file says the bundle is not verified, with the reason.

// observationWarnDays is the first of the warnings before an observation expires into blocking.
const observationWarnDays = 7

type policyRoute struct {
	ID        string `json:"id"`
	Match     string `json:"match"`
	Require   string `json:"require"`
	State     string `json:"state"` // enforce, monitor, ending, expired (blocks again), off
	Owner     string `json:"owner,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Days      int    `json:"days"`
}

type bundleStatus struct {
	Readable   bool   `json:"readable"`
	Version    int64  `json:"version"`
	Issued     string `json:"issued,omitempty"`
	NextUpdate string `json:"next_update,omitempty"`
	Expired    bool   `json:"expired"`
	Revoked    int    `json:"revoked"` // client certificates refused by the bundle's CRL
	// Verified says the console checked the signatures against the trust file with cpsync.VerifySignatures; any
	// failure, a missing or bad trust file included, leaves it false with VerifyReason saying why.
	Verified     bool   `json:"verified"`
	VerifyReason string `json:"verify_reason,omitempty"`
}

// Reasons a readable bundle is not verified by the console.
const (
	verifyNoTrust      = "no_trust"      // no -sync-trust, or the file is not there
	verifyBadTrust     = "bad_trust"     // the trust file cannot be read, is malformed or has a JWK member off the public list ("d")
	verifyNoSignature  = "no_signature"  // the envelope carries no signature
	verifyBadSignature = "bad_signature" // a signature does not match the payload
	verifyUntrusted    = "untrusted_key" // signed by a key the trust file does not pin (another root)
	verifyOrg          = "org_mismatch"  // the bundle is for another organization
	verifyMalformed    = "malformed"     // the gate would refuse the envelope before or after the signatures
)

// verifyBundle checks raw's signatures against the trust file; "" means verified.
func verifyBundle(raw []byte, env map[string]any, trustPath string, now time.Time) string {
	if trustPath == "" {
		return verifyNoTrust
	}
	text, err := readCapped(trustPath, cpsync.MaxTrustBytes+1)
	if errors.Is(err, fs.ErrNotExist) {
		return verifyNoTrust
	}
	if err != nil {
		return verifyBadTrust
	}
	fl, err := cpsync.TrustFromJSON(string(text))
	if err != nil {
		return verifyBadTrust
	}
	if sigs, _ := env["signatures"].([]any); len(sigs) == 0 {
		return verifyNoSignature
	}
	switch cpsync.VerifySignatures(raw, fl, now) {
	case "":
		return ""
	case "bundle.SIGNATURE":
		return verifyBadSignature
	case "bundle.UNTRUSTED":
		return verifyUntrusted
	case "bundle.ORG_MISMATCH":
		return verifyOrg
	default:
		return verifyMalformed
	}
}

func readBundleStatus(path, trustPath string, now time.Time) bundleStatus {
	var b bundleStatus
	raw, err := readCapped(path, 4<<20)
	if err != nil {
		return b
	}
	env, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return b
	}
	p, _ := env["payload"].(string)
	text, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return b
	}
	payload, err := jsonstrict.ParseObject(string(text))
	if err != nil {
		return b
	}
	version, okV := payload["version"].(int64)
	issued, okI := payload["issued"].(int64)
	next, okN := payload["nextUpdate"].(int64)
	if !okV || !okI || !okN {
		return b
	}
	b = bundleStatus{Readable: true, Version: version, Issued: time.Unix(issued, 0).UTC().Format(time.RFC3339),
		NextUpdate: time.Unix(next, 0).UTC().Format(time.RFC3339), Expired: now.Unix() >= next}
	if crl, ok := payload["crl"].(map[string]any); ok {
		list, _ := crl["revoked"].([]any)
		b.Revoked = len(list)
	}
	b.VerifyReason = verifyBundle(raw, env, trustPath, now)
	b.Verified = b.VerifyReason == ""
	return b
}

func policyRoutes(pol map[string]any, now time.Time) []policyRoute {
	out := []policyRoute{}
	list, _ := pol["routes"].([]any)
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		str := func(k, d string) string {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
			return d
		}
		r := policyRoute{ID: str("id", ""), Match: str("match", ""), Require: str("require", "dpop"), State: str("mode", "enforce"), Owner: str("owner", "")}
		if r.State != "enforce" {
			// Without a readable end the gate refuses the configuration, so there is none to show here.
			if end, err := time.Parse(time.RFC3339, str("expiresAt", "")); err == nil {
				r.ExpiresAt, r.Days = end.UTC().Format(time.RFC3339), int(end.Sub(now)/(24*time.Hour))
				switch {
				case !end.After(now):
					r.State, r.Days = "expired", 0
				case r.State == "monitor" && r.Days < observationWarnDays:
					r.State = "ending"
				}
			}
		}
		out = append(out, r)
	}
	return out
}

func (s *Server) policyStatus(w http.ResponseWriter, _ *http.Request, _ string) {
	now := s.cfg.Now()
	out := map[string]any{"bundle_configured": s.cfg.SyncBundle != "", "apps_file": s.cfg.AppsFile != ""}
	if s.cfg.SyncBundle != "" {
		out["bundle"] = readBundleStatus(s.cfg.SyncBundle, s.cfg.SyncTrust, now)
	}
	src, _, pol, _, err := s.currentPolicy()
	if err != nil {
		out["source"], out["routes"] = "none", []policyRoute{}
	} else {
		out["source"], out["routes"] = src, policyRoutes(pol, now)
	}
	writeJSON(w, http.StatusOK, out)
}
