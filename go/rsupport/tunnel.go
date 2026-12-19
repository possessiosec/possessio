// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Tunnel gives the session's local HTTP listener a public HTTPS address
// (BK-RSUP10). Done is closed if the tunnel dies during the session.
type Tunnel interface {
	Open(ctx context.Context, local string) (public string, err error)
	Done() <-chan struct{}
	Close()
}

// LocalTunnel publishes nothing: the address is the local one (tests, or a
// support person on the same network).
type LocalTunnel struct{}

func (LocalTunnel) Open(_ context.Context, local string) (string, error) { return local, nil }
func (LocalTunnel) Done() <-chan struct{}                                { return nil }
func (LocalTunnel) Close()                                               {}

// EdgeTunnel uses a route the administrator set on Possessio's public edge
// to the bridge's fixed local port: the public address is Base.
type EdgeTunnel struct{ Base string }

func (e EdgeTunnel) Open(context.Context, string) (string, error) {
	u, err := url.Parse(e.Base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("edge base must be an https address")
	}
	return strings.TrimRight(e.Base, "/"), nil
}
func (EdgeTunnel) Done() <-chan struct{} { return nil }
func (EdgeTunnel) Close()                {}

// QuickTunnel starts cloudflared's quick tunnel (no Cloudflare account, a
// random trycloudflare.com name) only for the session and reads the address
// it prints. Command is cloudflared's path, or a container command line.
type QuickTunnel struct {
	Command []string
	Wait    time.Duration

	mu   sync.Mutex
	cmd  *exec.Cmd
	done chan struct{}
}

var quickURL = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)

func (q *QuickTunnel) Open(ctx context.Context, local string) (string, error) {
	if len(q.Command) == 0 {
		return "", errors.New("no cloudflared command")
	}
	args := append(append([]string{}, q.Command[1:]...), "tunnel", "--no-autoupdate", "--url", local)
	c, err := toolCommand(q.Command[0], args...)
	if err != nil {
		return "", fmt.Errorf("cloudflared: %w", err)
	}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // Close kills the whole group (a container client included)
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	c.Stderr = w // stdout stays /dev/null: Wait must not wait for a copy a grandchild could hold open
	if err := c.Start(); err != nil {
		_ = r.Close()
		_ = w.Close()
		return "", err
	}
	_ = w.Close()
	q.mu.Lock()
	q.cmd, q.done = c, make(chan struct{})
	done := q.done
	q.mu.Unlock()
	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if m := quickURL.FindString(sc.Text()); m != "" {
				select {
				case found <- m:
				default:
				}
			}
		}
	}()
	go func() {
		_ = c.Wait()
		_ = r.Close()
		close(done)
	}()
	wait := q.Wait
	if wait == 0 {
		wait = 60 * time.Second
	}
	select {
	case u := <-found:
		return u, nil
	case <-done:
		return "", errors.New("cloudflared ended before giving an address")
	case <-time.After(wait):
	case <-ctx.Done():
	}
	q.Close()
	return "", errors.New("cloudflared gave no address in time")
}

func (q *QuickTunnel) Done() <-chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.done
}

func (q *QuickTunnel) Close() {
	q.mu.Lock()
	c := q.cmd
	q.mu.Unlock()
	if c != nil && c.Process != nil {
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		_ = c.Process.Kill()
	}
}
