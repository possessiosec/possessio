// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
)

// winsize is a terminal size asked by the client.
type winsize struct{ Cols, Rows uint32 }

// proc is one command or shell started for support.
type proc struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.Reader
	stderr io.Reader // nil with a terminal: both streams come through it
	tty    *os.File  // master side, when a terminal was asked
}

func shellPath() string {
	if _, err := os.Stat("/bin/bash"); err == nil {
		return "/bin/bash"
	}
	return "/bin/sh"
}

// start runs argv as id, in its own process group, with a terminal when
// size is not nil and the system offers one.
func start(id Identity, argv []string, term string, size *winsize) (*proc, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command")
	}
	c, err := toolCommand(argv[0], argv[1:]...)
	if err != nil {
		return nil, err
	}
	c.Dir = id.Home
	if c.Dir == "" {
		c.Dir = "/"
	}
	if term == "" {
		term = "xterm-256color"
	}
	name := id.Name
	if id.Current {
		name = os.Getenv("USER")
	}
	c.Env = []string{"HOME=" + id.Home, "USER=" + name, "LOGNAME=" + name, "SHELL=" + shellPath(), "TERM=" + term,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "POSSESSIO_SUPPORT=1"}
	attr := &syscall.SysProcAttr{Setsid: true}
	if !id.Current {
		attr.Credential = &syscall.Credential{Uid: id.UID, Gid: id.GID, Groups: id.Groups}
	}
	c.SysProcAttr = attr
	p := &proc{cmd: c}
	if size != nil {
		master, slave, err := openPTY()
		if err == nil {
			setSize(master, *size)
			c.Stdin, c.Stdout, c.Stderr = slave, slave, slave
			attr.Setctty, attr.Ctty = true, 0
			if err := c.Start(); err != nil {
				_ = master.Close()
				_ = slave.Close()
				return nil, err
			}
			_ = slave.Close()
			p.tty, p.stdin, p.stdout = master, master, master
			return p, nil
		}
	}
	if p.stdin, err = c.StdinPipe(); err != nil {
		return nil, err
	}
	if p.stdout, err = c.StdoutPipe(); err != nil {
		return nil, err
	}
	if p.stderr, err = c.StderrPipe(); err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *proc) resize(s winsize) {
	if p.tty != nil {
		setSize(p.tty, s)
	}
}

// kill ends the whole process group.
func (p *proc) kill() {
	if p.cmd.Process != nil {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		_ = p.cmd.Process.Kill()
	}
}

// killTree ends the process group and every process below it, also those
// that left the group (sudo with use_pty starts its own session).
func (p *proc) killTree() {
	if p.cmd.Process == nil {
		return
	}
	below := descendants(p.cmd.Process.Pid) // listed before the parent dies and they are re-parented
	p.kill()                                // the shell first: it cannot run what came after the command
	for _, pid := range below {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

// wait returns the exit status (255 when killed by a signal).
func (p *proc) wait() int {
	err := p.cmd.Wait()
	if p.tty != nil {
		_ = p.tty.Close()
	}
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Exited() {
			return ws.ExitStatus()
		}
	}
	return 255
}
