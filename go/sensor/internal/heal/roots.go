// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package heal

import (
	"errors"
	"path"
	"strings"
)

// Trees possessio-heal never writes in, and exact paths it refuses as a
// root (BK-N236): the whole system, homes and system paths. A web root under
// /usr/share or /srv is fine; /usr/share itself is not.
var (
	systemTrees = []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/root", "/run",
		"/sbin", "/sys", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/libexec", "/usr/include",
		"/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/var/lib", "/var/log", "/var/spool", "/var/run", "/var/cache"}
	systemExact = []string{"/", "/home", "/usr", "/usr/local", "/usr/share", "/var", "/srv", "/opt", "/tmp", "/var/tmp", "/mnt", "/media"}
)

func within(p, tree string) bool { return p == tree || strings.HasPrefix(p, tree+"/") }

// CheckRoot refuses a root that is not a clean absolute path, is the whole
// system, a home directory or a system path (BK-N236).
func CheckRoot(p string) error {
	if !cleanAbs(p) {
		return errors.New("heal: root must be a clean absolute path")
	}
	for _, x := range systemExact {
		if p == x {
			return errors.New("heal: " + p + " cannot be a web root")
		}
	}
	for _, t := range systemTrees {
		if within(p, t) {
			return errors.New("heal: " + p + " is a system path")
		}
	}
	if strings.HasPrefix(p, "/home/") && path.Dir(p) == "/home" {
		return errors.New("heal: " + p + " is a home directory")
	}
	return nil
}

// CheckLayout checks the roots together with the quarantine and the state
// directory: roots do not nest, and neither the quarantine nor the state is
// inside a root or contains one (BK-N235).
func CheckLayout(roots []Root, quarantine, state string) error {
	if !cleanAbs(quarantine) || !cleanAbs(state) {
		return errors.New("heal: quarantine and state_dir must be clean absolute paths")
	}
	for i, r := range roots {
		if err := CheckRoot(r.Path); err != nil {
			return err
		}
		for _, m := range r.Mutable {
			if !CleanRel(m) {
				return errors.New("heal: mutable folders are clean paths relative to their root")
			}
		}
		for j, o := range roots {
			if i != j && (within(r.Path, o.Path) || within(o.Path, r.Path)) {
				return errors.New("heal: roots must not nest")
			}
		}
		for _, x := range []string{quarantine, state} {
			if within(x, r.Path) || within(r.Path, x) {
				return errors.New("heal: quarantine and state must be outside every root")
			}
		}
	}
	if len(roots) == 0 {
		return errors.New("heal: at least one root")
	}
	return nil
}
