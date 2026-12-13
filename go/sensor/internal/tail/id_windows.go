// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build windows

package tail

import "io/fs"

// On Windows the first release detects rotation by truncation only; the file
// index from GetFileInformationByHandle is planned (BK-N31).
func fileID(fs.FileInfo) FileID { return FileID{} }

// keepOpen says whether the tailer may hold the file between polls.
const keepOpen = false
