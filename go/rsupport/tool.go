// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// toolDirs is where a bare program name is looked up. PATH from the environment does not count: the bridge runs
// as root, and a directory someone else put first in PATH would choose what root runs.
var toolDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// resolveTool returns the checked absolute path of the program to run: an absolute path, or a bare name found in
// toolDirs; a regular executable file owned by root or by this process's user, that neither group nor others can
// write, in a directory they cannot write either (a world-writable directory, like /tmp, is refused even when sticky).
func resolveTool(name string) (string, error) {
	var path string
	switch {
	case filepath.IsAbs(name):
		path = filepath.Clean(name)
	case name != "" && filepath.Base(name) == name:
		for _, d := range toolDirs {
			if fi, err := os.Stat(filepath.Join(d, name)); err == nil && fi.Mode().IsRegular() {
				path = filepath.Join(d, name)
				break
			}
		}
		if path == "" {
			return "", fmt.Errorf("%s: not found in %v", name, toolDirs)
		}
	default:
		return "", fmt.Errorf("%q: give an absolute path or a bare name", name)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("%s: not an executable file", path)
	}
	if err := trustedOwner(path, fi); err != nil {
		return "", err
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return path, trustedOwner(filepath.Dir(path), dir)
}

// trustedOwner refuses what anyone besides root and this process's user could change.
func trustedOwner(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New(path + ": no owner information")
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s: owned by uid %d, not by root or by this process", path, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: writable by group or others (%v)", path, fi.Mode().Perm())
	}
	return nil
}

// toolCommand is the command for a checked program; the arguments go as given, without a shell.
func toolCommand(name string, args ...string) (*exec.Cmd, error) {
	path, err := resolveTool(name)
	if err != nil {
		return nil, err
	}
	return &exec.Cmd{Path: path, Args: append([]string{name}, args...)}, nil
}

// inDir opens the directory of path as an os.Root: the file is reached only by its name inside it, and a link
// pointing out of the directory is refused.
func inDir(path string) (*os.Root, string, error) {
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, "", err
	}
	return r, filepath.Base(path), nil
}

// openIn opens path through inDir.
func openIn(path string, flag int, perm os.FileMode) (*os.File, error) {
	r, name, err := inDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return r.OpenFile(name, flag, perm)
}

// readIn reads path through inDir.
func readIn(path string) ([]byte, error) {
	r, name, err := inDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return r.ReadFile(name)
}
