// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Identity is who a command runs as. Current means "this process's own
// user", used by tests and never by the bridge in production.
type Identity struct {
	UID, GID uint32
	Groups   []uint32
	Home     string
	Name     string
	Current  bool
}

// System creates and removes the support account and its sudo rule
// (BK-RSUP06). The bridge runs as root; this is its helper.
type System interface {
	Create(level string) (Identity, error)
	SetLevel(level string) error
	Remove() error
	Root() Identity
}

// HostSystem manages a real Linux account with useradd/userdel and a file
// in /etc/sudoers.d checked by visudo before it is moved into place.
type HostSystem struct {
	Home       string   // home of the account, removed at the end
	SudoersDir string   // default /etc/sudoers.d
	CtlPath    string   // the one command "adjust" may run with sudo
	LogGroups  []string // groups that let the account read logs (those that exist)
	Shell      string
}

func (h *HostSystem) sudoersFile() string {
	d := h.SudoersDir
	if d == "" {
		d = "/etc/sudoers.d"
	}
	return filepath.Join(d, "possessio-support")
}

// SudoersFor is the rule for a level; empty means no sudo at all.
func SudoersFor(level, ctl string) string {
	head := "# Written by possessio-support-bridge for one remote support session; removed when it ends.\n" +
		"Defaults:" + Account + " !lecture, !mail_badpass, !mail_no_user, !mail_no_perms\n"
	switch level {
	case LevelFull:
		return head + Account + " ALL=(ALL:ALL) NOPASSWD: ALL\n"
	case LevelAdjust:
		if ctl == "" {
			ctl = "/usr/local/sbin/possessioctl"
		}
		return head + Account + " ALL=(root) NOPASSWD: " + ctl + "\n"
	}
	return ""
}

func run(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := toolCommand(name, args...)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		return fmt.Errorf("%s: %v", name, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Process.Kill() })
	err = c.Wait()
	stop()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(out.String()))
	}
	return nil
}

// Create adds the account (locked password, no password login), writes the
// level's sudo rule and returns its identity. Anything left by an earlier
// session is removed first (fail closed).
func (h *HostSystem) Create(level string) (Identity, error) {
	if err := h.Remove(); err != nil {
		return Identity{}, err
	}
	home := h.Home
	if home == "" {
		home = "/home/possessio-support"
	}
	// useradd creates the home, not its parent: a parent missing (or created here with the wrong mode) is a
	// configuration error, not something to make up as root
	if fi, err := os.Stat(filepath.Dir(home)); err != nil || !fi.IsDir() {
		return Identity{}, fmt.Errorf("the parent of the support home %s must exist", home)
	}
	shell := h.Shell
	if shell == "" {
		shell = "/bin/bash"
		if _, err := os.Stat(shell); err != nil {
			shell = "/bin/sh"
		}
	}
	args := []string{"--system", "--create-home", "--home-dir", home, "--shell", shell, "--comment", "Possessio remote support (temporary)"}
	var groups []string
	for _, g := range h.LogGroups {
		if _, err := user.LookupGroup(g); err == nil {
			groups = append(groups, g)
		}
	}
	if len(groups) > 0 {
		args = append(args, "--groups", strings.Join(groups, ","))
	}
	if err := run("useradd", append(args, Account)...); err != nil {
		return Identity{}, err
	}
	if err := run("passwd", "-l", Account); err != nil {
		_ = h.Remove()
		return Identity{}, err
	}
	if err := h.SetLevel(level); err != nil {
		_ = h.Remove()
		return Identity{}, err
	}
	u, err := user.Lookup(Account)
	if err != nil {
		_ = h.Remove()
		return Identity{}, err
	}
	id := Identity{Home: u.HomeDir, Name: Account}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	id.UID, id.GID = uint32(uid), uint32(gid)
	gids, _ := u.GroupIds()
	for _, g := range gids {
		if n, err := strconv.ParseUint(g, 10, 32); err == nil {
			id.Groups = append(id.Groups, uint32(n))
		}
	}
	return id, nil
}

// SetLevel replaces the sudo rule: written to a temporary file, checked with
// visudo -c, then renamed into place (0400: sudo refuses only a rule others can write). "read" removes it.
func (h *HostSystem) SetLevel(level string) error {
	if !ValidLevel(level) {
		return errors.New("level")
	}
	dst := h.sudoersFile()
	rule := SudoersFor(level, h.CtlPath)
	if rule == "" {
		if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	tmp := filepath.Join(filepath.Dir(dst), ".possessio-support.tmp")
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, []byte(rule), 0o400); err != nil {
		return err
	}
	if err := run("visudo", "-c", "-q", "-f", tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// Remove kills every process of the account, deletes it with its home and
// deletes the sudo rule. Missing pieces are not errors.
func (h *HostSystem) Remove() error {
	var errs []error
	if err := os.Remove(h.sudoersFile()); err != nil && !os.IsNotExist(err) {
		errs = append(errs, err)
	}
	if _, err := user.Lookup(Account); err == nil {
		_ = run("pkill", "-KILL", "-u", Account) // exit 1 when nothing runs
		for i := 0; i < 20; i++ {
			if err := run("userdel", "--force", "--remove", Account); err == nil {
				break
			} else if i == 19 {
				errs = append(errs, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if h.Home != "" {
		_ = os.RemoveAll(h.Home)
	}
	return errors.Join(errs...)
}

// Root is the identity an approved one-time command runs as.
func (h *HostSystem) Root() Identity { return Identity{Home: "/root", Name: "root"} }

// CurrentSystem runs everything as this process's user: tests and local
// demonstrations without root. It never grants sudo.
type CurrentSystem struct {
	mu      sync.Mutex
	level   string
	removed int
}

func (c *CurrentSystem) Create(level string) (Identity, error) {
	c.mu.Lock()
	c.level = level
	c.mu.Unlock()
	home, _ := os.UserHomeDir()
	return Identity{Current: true, Home: home, Name: "current"}, nil
}
func (c *CurrentSystem) SetLevel(level string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.level = level
	return nil
}
func (c *CurrentSystem) Remove() error { c.mu.Lock(); c.removed++; c.mu.Unlock(); return nil }
func (c *CurrentSystem) Root() Identity {
	home, _ := os.UserHomeDir()
	return Identity{Current: true, Home: home, Name: "current"}
}

// Level is the rule last written; Removed counts removals (tests).
func (c *CurrentSystem) Level() string { c.mu.Lock(); defer c.mu.Unlock(); return c.level }
func (c *CurrentSystem) Removed() int  { c.mu.Lock(); defer c.mu.Unlock(); return c.removed }
