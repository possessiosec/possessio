// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

// ExecRunner runs only absolute paths from its allow list, with an
// argument vector and no shell (BK-N119).
type ExecRunner struct {
	Allowed []string
	Timeout time.Duration
}

const maxOutput = 256 * 1024

func (r ExecRunner) Run(argv []string) ([]byte, error) {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return nil, errors.New("fence: not an absolute path")
	}
	ok := false
	for _, a := range r.Allowed {
		if a == argv[0] {
			ok = true
		}
	}
	if !ok {
		return nil, errors.New("fence: not in the allow list")
	}
	to := r.Timeout
	if to == 0 {
		to = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // argv[0] absoluto e na lista fechada acima; argumentos montados pelo backend, sem shell
	if runtime.GOOS != "windows" {
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	}
	var out limited
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.Bytes(), err
}

type limited struct{ bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if room := maxOutput - l.Len(); room > 0 {
		if len(p) > room {
			l.Buffer.Write(p[:room])
		} else {
			l.Buffer.Write(p)
		}
	}
	return len(p), nil
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}
