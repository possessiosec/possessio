// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"sort"
)

// MaxAppFiles bounds the tree AppVersion reads.
const MaxAppFiles = 200000

// maxAppFiles is the bound in use; the tests lower it to reach the edge without 200000 files.
var maxAppFiles = MaxAppFiles

// AppVersion names a version of the application by its files (BK-PM28): the SHA-256 of the sorted list of
// "path NUL sha256-of-content" for every regular file under the root, and "path NUL link" for every symbolic link,
// which is recorded and not followed. Two trees have the same version exactly when they have the same paths with
// the same bytes; modes, owners and times do not count. It returns the number of entries read. Directories given
// in skip (slash-separated, relative to the root) are left out: uploads, caches and logs, which change without a
// release.
func AppVersion(root fs.FS, skip []string) (string, int, error) {
	out := map[string]bool{}
	for _, s := range skip {
		out[s] = true
	}
	var lines []string
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if out[p] {
				return fs.SkipDir
			}
			return nil
		}
		if len(lines) >= maxAppFiles {
			return fmt.Errorf("positive: more than %d files under the application root", maxAppFiles)
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			lines = append(lines, p+"\x00link")
		case d.Type().IsRegular():
			f, err := root.Open(p)
			if err != nil {
				return err
			}
			h := sha256.New()
			_, err = io.Copy(h, f)
			_ = f.Close()
			if err != nil {
				return err
			}
			lines = append(lines, p+"\x00"+hex.EncodeToString(h.Sum(nil)))
		}
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	if len(lines) == 0 {
		return "", 0, fmt.Errorf("positive: no file under the application root")
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		_, _ = fmt.Fprintf(h, "%d:%s\n", len(l), l) // hash.Hash.Write never fails
	}
	return hex.EncodeToString(h.Sum(nil)), len(lines), nil
}
