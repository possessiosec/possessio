// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package gate

import "net"

func alive(net.Conn) bool { return true }
