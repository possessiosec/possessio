// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pqc

import (
	"crypto/tls"
	"errors"
	"fmt"
)

// HybridGroups are the hybrid key exchanges the suite accepts, in order of
// preference. Each pairs ML-KEM with a classical ECDH, so the session key
// stays secret while either half stands (BK-PQ01).
var HybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768}

// ErrDowngrade is returned by the connection check when a handshake finished
// without a hybrid group.
var ErrDowngrade = errors.New("pqc: TLS handshake without hybrid post-quantum key exchange")

// IsHybrid reports whether id is one of HybridGroups.
func IsHybrid(id tls.CurveID) bool {
	for _, h := range HybridGroups {
		if h == id {
			return true
		}
	}
	return false
}

// Strict pins cfg for links where both ends are suite components (BK-PQ01,
// BK-PQ04): TLS 1.3 only, hybrid groups only, and a connection check that
// fails closed if the negotiated group is not hybrid. The check also covers a
// process started with GODEBUG=tlsmlkem=0, which strips the hybrid groups
// from the list behind the configuration's back. cfg is changed and returned.
func Strict(cfg *tls.Config) *tls.Config {
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.CurvePreferences = append([]tls.CurveID(nil), HybridGroups...)
	prev := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if !IsHybrid(cs.CurveID) {
			return fmt.Errorf("%w (negotiated %v)", ErrDowngrade, cs.CurveID)
		}
		if prev != nil {
			return prev(cs)
		}
		return nil
	}
	return cfg
}

// Prefer configures links to third-party peers the suite does not control
// (an SIEM, a secrets manager, a customer upstream): hybrid groups first,
// classical groups after them so an older peer still connects (BK-PQ05).
// Versions are left as the caller set them. The negotiated group is not
// enforced; callers record it with Group for the operator's inventory.
func Prefer(cfg *tls.Config) *tls.Config {
	cfg.CurvePreferences = append(append([]tls.CurveID(nil), HybridGroups...), tls.X25519, tls.CurveP256, tls.CurveP384)
	return cfg
}

// Group names the negotiated key exchange and whether it was hybrid, for
// telemetry and the console (BK-PQ06).
func Group(cs tls.ConnectionState) (string, bool) {
	return cs.CurveID.String(), IsHybrid(cs.CurveID)
}
