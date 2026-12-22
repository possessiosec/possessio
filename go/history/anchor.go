// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/jsonstrict"
)

// A cadeia confere do começo para o fim: sem o fim, o que sobra ainda confere. A âncora (BK-DH23) é o último checkpoint
// assinado, guardado fora da pasta da trilha; a trilha que não chega até ele foi cortada. Ela é gravada depois de o
// checkpoint estar no disco, então uma queda no meio deixa a âncora atrás da trilha, nunca à frente.

// ErrTail é o Report.Err da trilha que termina antes do último checkpoint conhecido ou que diverge dele.
const ErrTail = "trail ends before the last known checkpoint"

const errAnchor = "anchor does not verify"

func anchorPath(trailDir string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(trailDir)), "anchor.json")
}

func writeAnchor(trailDir string, c audit.Checkpoint) error {
	return writeCheckpoint(anchorPath(trailDir), c)
}

// writeCheckpoint grava c em p por troca atômica (0600).
func writeCheckpoint(p string, c audit.Checkpoint) error {
	b, err := json.Marshal(map[string]any{"v": 1, "at_seq": c.AtSeq, "at_hash": c.AtHash, "ts": c.TS, "key": c.Key,
		"sig": base64.RawURLEncoding.EncodeToString(c.Sig)})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".anchor-*") // 0600
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		_ = os.Remove(f.Name()) // o erro que importa é o da gravação
	}
	return err
}

// readAnchor lê a âncora; found é falso quando ela não existe (trilha nova ou de antes da âncora).
func readAnchor(trailDir string) (audit.Checkpoint, bool, error) {
	return readCheckpoint(anchorPath(trailDir))
}

func readCheckpoint(p string) (c audit.Checkpoint, found bool, err error) {
	b, err := os.ReadFile(filepath.Clean(p))
	if errors.Is(err, fs.ErrNotExist) {
		return c, false, nil
	}
	if err != nil {
		return c, true, err
	}
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return c, true, err
	}
	seq, ok := m["at_seq"].(int64)
	if !ok || seq < 1 {
		return c, true, errors.New("history: bad anchor")
	}
	c = audit.Checkpoint{Trail: TrailID, AtSeq: uint64(seq)}
	c.AtHash, _ = m["at_hash"].(string)
	c.TS, _ = m["ts"].(string)
	c.Key, _ = m["key"].(string)
	sig, _ := m["sig"].(string)
	c.Sig, err = base64.RawURLEncoding.DecodeString(sig)
	return c, true, err
}

// checkTail acusa em rep a trilha íntegra que não contém o checkpoint c. Linha mais velha que a primeira do disco já
// saiu por retenção registrada, que a cadeia confere.
func checkTail(rep *audit.Report, lines []string, c audit.Checkpoint) {
	if rep.BrokenAt != 0 || c.AtSeq == 0 {
		return
	}
	at := len(lines) + 1
	if len(lines) > 0 {
		m, err := jsonstrict.ParseObject(lines[0])
		first, ok := m["seq"].(int64)
		if err == nil && ok && first > 0 {
			f := uint64(first)
			if c.AtSeq < f {
				return
			}
			if i := c.AtSeq - f; i < uint64(len(lines)) { // a sequência é contínua: a cadeia já conferiu
				if _, _, h, ok := SplitLine(lines[i]); ok && h == c.AtHash {
					return
				}
				at = len(lines) - len(lines[i:]) + 1
			}
		}
	}
	rep.BrokenAt, rep.Err = at, ErrTail
}
