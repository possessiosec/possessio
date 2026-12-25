// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"possessiosec.com/possessio/go/internal/handover"
	"possessiosec.com/possessio/go/internal/rotfile"
)

// handoverWait is how long a gate keeps its lines in memory for the one it replaces to leave the file. Past it, it
// writes anyway: a break in the chain is seen and explained, a decision that was never written is not.
const handoverWait = 5 * time.Minute

// sharedLog is a rotating log that two gates never write at the same time (BK-OP62): the lock beside the file goes
// from the one that leaves to the one that stays. Only then does the new one open the file, so it follows the last
// rotation and the last line.
type sharedLog struct {
	path   string
	maxB   int64
	maxAge time.Duration
	keep   int
	wait   time.Duration
	cancel context.CancelFunc
	ctx    context.Context
	file   io.Closer
	lock   *handover.Lock
}

// openShared checks that path can be written now, so a wrong path still stops the start.
func openShared(path string, maxB int64, maxAge time.Duration, keep int) (*sharedLog, error) {
	f, err := rotfile.Open(path, maxB, maxAge, nil) // caminho do operador
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &sharedLog{path: filepath.Clean(path), maxB: maxB, maxAge: maxAge, keep: keep, wait: handoverWait, ctx: ctx, cancel: cancel}, nil
}

// open waits for the lock and returns the file. When the process is told to end while it still waits (the change
// was undone), the lines go to a file of their own beside the log, never into the chain of the gate that stayed.
// own says that is what happened. open runs once, in the goroutine that writes.
func (s *sharedLog) open() (w io.Writer, own bool) {
	ctx, cancel := context.WithTimeout(s.ctx, s.wait)
	defer cancel()
	lock, err := handover.Acquire(ctx, filepath.Join(filepath.Dir(s.path), "."+filepath.Base(s.path)+".lock"), 100*time.Millisecond)
	path := s.path
	switch {
	case err == nil:
		s.lock = lock
	case errors.Is(s.ctx.Err(), context.Canceled):
		path, own = s.path+handoverMark+time.Now().UTC().Format("20060102T150405.000000000Z"), true
		log.Printf("possessio-gate: %s: another gate holds the file; the lines of this one are in %s", logSafe(s.path), logSafe(path))
	default:
		log.Printf("possessio-gate: ALARM %s: writing without the lock: %s", logSafe(s.path), logSafe(err.Error()))
	}
	f, err := rotfile.Open(path, s.maxB, s.maxAge, nil)
	if err != nil {
		log.Printf("possessio-gate: ALARM %s: %s; the lines go to the standard output", logSafe(path), logSafe(err.Error()))
		return os.Stdout, true
	}
	f.Keep = s.keep
	s.file = f
	return f, own
}

// close ends the file and hands it over. Call it after the writer drained.
func (s *sharedLog) close() {
	if s.file != nil {
		if err := s.file.Close(); err != nil {
			log.Printf("possessio-gate: %s: %s", logSafe(s.path), logSafe(err.Error()))
		}
	}
	s.lock.Release()
}
