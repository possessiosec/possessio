// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Cursor é até onde um log seguido já foi lido (BK-T85). O arquivo é reconhecido pelo começo do conteúdo (SHA-256 dos
// primeiros bytes) e pelo tamanho, não pelo inode: vale também para log truncado e reescrito no mesmo inode, e para log
// copiado de volta de um backup.
type Cursor struct {
	Path    string            `json:"path"`
	Offset  int64             `json:"offset"` // começo da primeira linha ainda não lida
	HeadLen int64             `json:"head_len"`
	Head    string            `json:"head"`
	State   map[string]string `json:"state,omitempty"` // o que o Parser precisa lembrar
}

const cursorHead = 4 << 10

// Stateful é o Parser cujo resultado depende de linhas anteriores: a cadeia do gate e o modo do WAF.
type Stateful interface {
	State() map[string]string
	Restore(map[string]string)
}

// State implementa Stateful.
func (g *GateLog) State() map[string]string {
	if !g.started {
		return nil
	}
	return map[string]string{"prev": g.prev, "line": strconv.FormatInt(g.n, 10)}
}

// Restore implementa Stateful: uma linha tirada ou trocada com a telemetria parada ainda quebra a cadeia.
func (g *GateLog) Restore(s map[string]string) {
	n, err := strconv.ParseInt(s["line"], 10, 64)
	if err != nil || n < 1 {
		return
	}
	g.prev, g.n, g.started = s["prev"], n, true
}

// State implementa Stateful.
func (w *WAF) State() map[string]string {
	if w.mode == "" {
		return nil
	}
	return map[string]string{"mode": w.mode}
}

// Restore implementa Stateful.
func (w *WAF) Restore(s map[string]string) {
	if m := s["mode"]; m == "monitor" || m == "enforce" {
		w.mode = m
	}
}

func headOf(f *os.File, n int64) (string, error) {
	h := sha256.New()
	if m, err := io.Copy(h, io.NewSectionReader(f, 0, n)); err != nil || m != n {
		return "", errors.New("ingest: short head")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Cursor devolve a posição atual; ok falso quando o arquivo ainda não foi aberto.
func (t *Tail) Cursor() (Cursor, bool) {
	if t.f == nil {
		return Cursor{}, false
	}
	c := Cursor{Path: t.path, Offset: t.mark, HeadLen: min(t.mark, cursorHead)}
	h, err := headOf(t.f, c.HeadLen)
	if err != nil {
		return Cursor{}, false
	}
	c.Head = h
	return c, true
}

// Resume faz o primeiro Poll continuar de c. Se o arquivo foi trocado ou truncado, lê antes o que faltava do arquivo
// girado, quando ele ainda está ao lado, e depois o atual desde o começo.
func (t *Tail) Resume(c Cursor) {
	if c.Path == t.path && c.Offset >= 0 && c.HeadLen == min(c.Offset, cursorHead) {
		t.resume = &c
	}
}

func matches(f *os.File, c Cursor) bool {
	st, err := f.Stat()
	if err != nil || st.Size() < c.Offset {
		return false
	}
	h, err := headOf(f, c.HeadLen)
	return err == nil && h == c.Head
}

func (t *Tail) resumeFrom(c Cursor) {
	if matches(t.f, c) {
		t.off, t.mark = c.Offset, c.Offset
		return
	}
	if old := rotated(t.path, c); old != nil {
		_ = t.f.Close() // o Poll vê que o caminho é outro arquivo e passa a ele depois do resto deste
		t.f, t.off, t.mark = old, c.Offset, c.Offset
	}
}

// rotated acha, na mesma pasta, o arquivo girado (nome.log.1, nome-data.log) em que c parou. Comprimido não serve.
func rotated(path string, c Cursor) *os.File {
	dir, base := filepath.Split(path)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	es, err := os.ReadDir(filepath.Clean(dir))
	if err != nil || c.Offset == 0 {
		return nil
	}
	for _, e := range es {
		if e.Name() == base || !strings.HasPrefix(e.Name(), stem) || !e.Type().IsRegular() {
			continue
		}
		f, err := os.OpenInRoot(filepath.Clean(dir), e.Name()) // só a mesma pasta do log configurado
		if err != nil {
			continue
		}
		if matches(f, c) {
			return f
		}
		_ = f.Close()
	}
	return nil
}

// maxCursors limita o arquivo de cursores.
const maxCursors = 64 << 10

// LoadCursors lê os cursores gravados; arquivo ausente devolve vazio, ilegível devolve erro e vazio.
func LoadCursors(path string) (map[string]Cursor, error) {
	f, err := os.Open(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Cursor{}, nil
	}
	if err != nil {
		return map[string]Cursor{}, err
	}
	defer func() { _ = f.Close() }()
	m := map[string]Cursor{}
	b, err := io.ReadAll(io.LimitReader(f, maxCursors+1))
	if err != nil || len(b) > maxCursors || json.Unmarshal(b, &m) != nil {
		return map[string]Cursor{}, errors.New("ingest: cursor file unreadable")
	}
	return m, nil
}

// SaveCursors grava por troca atômica, 0600, com fsync do arquivo e da pasta: queda de energia não deixa o arquivo
// vazio no lugar do anterior.
func SaveCursors(path string, m map[string]Cursor) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	name := filepath.Base(path)
	f, err := dir.OpenFile(name+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := dir.Rename(name+".tmp", name); err != nil {
		return err
	}
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
