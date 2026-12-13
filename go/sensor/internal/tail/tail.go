// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package tail follows a log file read-only across rotation and truncation
// (BK-N31, BK-N32).
package tail

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// MaxLine is the longest line shipped; longer lines are cut (BK-N32).
const MaxLine = 16 << 10

// One Poll reads at most MaxPollBytes from the file (shared with the new
// file after a rotation) and returns at most MaxPollLines lines (one more when
// an overlong line is cut in that slice). A flood written between two ticks is then read over
// several ticks instead of being held in memory at once; nothing is skipped,
// and Behind says that the file has more to read (BK-N32).
const (
	MaxPollBytes = 4 << 20
	MaxPollLines = 8192
)

// Events.
const (
	EventRotated   = "rotated"
	EventTruncated = "truncated"
)

// Line read from the file. Offset is where the line starts in that file.
type Line struct {
	Text      string `json:"text"`
	Offset    int64  `json:"offset"`
	Truncated bool   `json:"truncated_line,omitempty"`
}

// State is persisted between runs.
type State struct {
	ID     FileID `json:"id"`
	Offset int64  `json:"offset"`
}

// FileID identifies a file independent of its name (device and inode).
type FileID struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}

// Tailer follows one path.
type Tailer struct {
	path    string
	f       *os.File
	id      FileID
	pos     int64 // bytes consumed from f
	lineAt  int64 // offset where buf starts
	buf     []byte
	cutting bool // inside an overlong line, discarding until newline
	start   State
	behind  bool // the last Poll stopped at a cap with data left
	read    int  // bytes read in the current Poll, across a rotation
}

// New returns a tailer that resumes from st when st matches the file.
func New(path string, st State) *Tailer { return &Tailer{path: path, start: st} }

// State returns the position after the last complete line.
func (t *Tailer) State() State { return State{ID: t.id, Offset: t.lineAt} }

// Behind says whether the last Poll stopped at MaxPollBytes or MaxPollLines
// with data left in the file; the next Poll goes on from there.
func (t *Tailer) Behind() bool { return t.behind }

// SkipToEnd moves a reader to the end of the file in one call: the log's past
// is never read as new, however large it is. The line in progress at the end
// belongs to the past too and is dropped. A missing file is not an error.
func (t *Tailer) SkipToEnd() error {
	if t.f == nil {
		if err := t.open(); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
	}
	end, err := t.f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	t.pos, t.lineAt, t.buf, t.cutting, t.behind = end, end, nil, false, false
	if end > 0 {
		last := make([]byte, 1)
		if _, err := t.f.ReadAt(last, end-1); err == nil && last[0] != '\n' {
			t.cutting = true // inside a line of the past: drop it up to its newline
		}
	}
	if !keepOpen {
		// Windows reopens at this offset; the dropped line's rest, if any,
		// then comes as one short line.
		t.start = t.State()
		t.Close()
	}
	return nil
}

// Close releases the file.
func (t *Tailer) Close() {
	if t.f != nil {
		_ = t.f.Close() // só leitura
		t.f = nil
	}
}

func (t *Tailer) open() error {
	f, err := os.Open(filepath.Clean(t.path)) // log listado na configuração do operador
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close() // só leitura
		return err
	}
	t.f, t.id, t.pos, t.lineAt, t.buf, t.cutting = f, fileID(fi), 0, 0, nil, false
	if t.start.Offset > 0 && t.start.ID == t.id && t.start.Offset <= fi.Size() {
		if _, err := f.Seek(t.start.Offset, io.SeekStart); err == nil {
			t.pos, t.lineAt = t.start.Offset, t.start.Offset
		}
	}
	t.start = State{}
	return nil
}

// Poll returns the complete lines written since the last call.
func (t *Tailer) Poll() ([]Line, []string, error) {
	var lines []Line
	var events []string
	t.read = 0
	if t.f == nil {
		if err := t.open(); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil, nil
			}
			return nil, nil, err
		}
	}
	// Truncation of the file we hold.
	if fi, err := t.f.Stat(); err == nil && fi.Size() < t.pos {
		if _, err := t.f.Seek(0, io.SeekStart); err != nil {
			// Sem voltar ao início, ler daqui perderia linhas: reabre na próxima volta.
			t.Close()
			return nil, nil, err
		}
		t.pos, t.lineAt, t.buf, t.cutting = 0, 0, nil, false
		events = append(events, EventTruncated)
	}
	lines = append(lines, t.drain()...)
	// Rotation: the path now names another file. Not while behind: the rest
	// of the file we hold is read first, on the next ticks.
	if fi, err := os.Stat(t.path); err == nil && !t.behind && fileID(fi) != t.id {
		if len(t.buf) > 0 && !t.cutting {
			lines = append(lines, Line{Text: string(t.buf), Offset: t.lineAt})
		}
		t.Close()
		if err := t.open(); err == nil {
			events = append(events, EventRotated)
			lines = append(lines, t.drainUpTo(MaxPollBytes-t.read, MaxPollLines-len(lines))...)
		}
	}
	if !keepOpen {
		// Never hold a log open between polls where that would stop the
		// server from rotating it (BK-N23).
		t.start = t.State()
		t.Close()
	}
	return lines, events, nil
}

func (t *Tailer) drain() []Line { return t.drainUpTo(MaxPollBytes, MaxPollLines) }

// drainUpTo reads at most maxBytes and returns at most maxLines lines. When a
// cap stops it with data left, the file position is put back right after the
// last byte consumed and behind is set.
func (t *Tailer) drainUpTo(maxBytes, maxLines int) []Line {
	var out []Line
	t.behind = false
	if maxLines <= 0 {
		t.behind = true
		return nil
	}
	chunk := make([]byte, 64<<10)
	start := t.read
	for {
		if t.read-start >= maxBytes {
			t.behind = true
			return out
		}
		want := chunk
		if room := maxBytes - (t.read - start); room < len(want) {
			want = chunk[:room]
		}
		n, err := t.f.Read(want)
		t.read += n
		data := want[:n]
		for len(data) > 0 {
			if len(out) >= maxLines {
				// Give back what was read and not consumed.
				if _, serr := t.f.Seek(t.pos, io.SeekStart); serr != nil {
					t.start = t.State() // reopens after the last line returned
					t.Close()
				}
				t.behind = true
				return out
			}
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				t.take(data, &out)
				t.pos += int64(len(data))
				break
			}
			t.take(data[:i], &out)
			t.pos += int64(i + 1)
			if !t.cutting {
				out = append(out, Line{Text: string(t.buf), Offset: t.lineAt})
			}
			t.buf, t.cutting, t.lineAt = t.buf[:0], false, t.pos
			data = data[i+1:]
		}
		if err != nil || n == 0 {
			return out
		}
	}
}

// take appends to the current line, cutting it at MaxLine.
func (t *Tailer) take(b []byte, out *[]Line) {
	if t.cutting {
		return
	}
	room := MaxLine - len(t.buf)
	if len(b) <= room {
		t.buf = append(t.buf, b...)
		return
	}
	t.buf = append(t.buf, b[:room]...)
	*out = append(*out, Line{Text: string(t.buf), Offset: t.lineAt, Truncated: true})
	t.buf, t.cutting = t.buf[:0], true
}
