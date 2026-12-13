// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package decoy is the decoy half of page insertion (S-0035, page-insertion.md BK-Y10..Y28): it appends hidden
// decoys to HTML pages the legacy backend serves, recognizes them when they come back, and tells the edge to send
// whoever touched one to the deception zone.
//
// Every decoy value is minted from a per-installation key, the subject the page was served to (session cookie,
// client certificate or device) and the day, with an HMAC. Recognizing one needs no stored state, and the token
// says who it was issued to, so a decoy that comes back from a different subject is a leaked or relayed page.
//
// The insertion engine only appends bytes: it never changes, reorders or removes a byte of the backend's response,
// never inserts script, style or anything that loads a resource, and repasses the original on any doubt. The
// package never sends anything anywhere; the possessio-decoy command wires it to Envoy as an ext_proc server.
package decoy
