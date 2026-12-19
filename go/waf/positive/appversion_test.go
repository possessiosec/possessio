// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"testing"
	"testing/fstest"
	"time"
)

// CT-07 (BK-PM28, ST-1100): the version of the application follows the bytes and the paths of its files, and
// nothing else.
func TestAppVersion(t *testing.T) {
	tree := func() fstest.MapFS {
		return fstest.MapFS{
			"index.php":         {Data: []byte("<?php echo 1;")},
			"lib/db.php":        {Data: []byte("<?php // db")},
			"uploads/photo.jpg": {Data: []byte("jpeg")},
		}
	}
	skip := []string{"uploads"}
	base, n, err := AppVersion(tree(), skip)
	if err != nil || n != 2 || !ValidAppVersion(base) {
		t.Fatalf("base: %q %d %v", base, n, err)
	}
	same := tree()
	same["index.php"].Mode, same["index.php"].ModTime = 0o600, time.Unix(1, 0)
	same["uploads/other.jpg"] = &fstest.MapFile{Data: []byte("x")}
	if v, _, _ := AppVersion(same, skip); v != base {
		t.Errorf("mode, time or a skipped directory changed the version")
	}
	for name, change := range map[string]func(fstest.MapFS){
		"one byte":      func(m fstest.MapFS) { m["lib/db.php"] = &fstest.MapFile{Data: []byte("<?php // dc")} },
		"new file":      func(m fstest.MapFS) { m["shell.php"] = &fstest.MapFile{Data: []byte("x")} },
		"removed file":  func(m fstest.MapFS) { delete(m, "lib/db.php") },
		"renamed file":  func(m fstest.MapFS) { m["lib/dc.php"] = m["lib/db.php"]; delete(m, "lib/db.php") },
		"swapped bytes": func(m fstest.MapFS) { m["index.php"], m["lib/db.php"] = m["lib/db.php"], m["index.php"] },
	} {
		m := tree()
		change(m)
		if v, _, err := AppVersion(m, skip); err != nil || v == base {
			t.Errorf("%s: the version did not change (%v)", name, err)
		}
	}
	if _, _, err := AppVersion(fstest.MapFS{}, nil); err == nil {
		t.Errorf("an empty root must be an error")
	}
}
