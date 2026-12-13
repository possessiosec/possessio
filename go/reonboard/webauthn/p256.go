// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package webauthn

import "crypto/elliptic"

func ellipticP256() elliptic.Curve { return elliptic.P256() }
