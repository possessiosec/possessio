// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"encoding/base64"
	"strings"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
)

// A âncora ao lado da trilha (BK-DH23) está no volume de quem escreve a trilha, e quem escreve a trilha tem a chave que
// assina os checkpoints: o contêiner da história, ou quem grava na pasta dela, apaga a âncora junto com o fim, ou põe de
// volta uma âncora mais velha, e o corte some. A testemunha (BK-DH24) é a mesma âncora guardada por outro processo, a
// console, na pasta de estado dela, que o contêiner da história não monta. Ela só aceita checkpoint que confere com a
// chave pública fixada e só anda para a frente: a história não grava nela e não a faz voltar.

// ErrWitness é o Report.Err quando a testemunha da console não pôde ser lida: falha fechada, nunca trilha sem testemunha.
const ErrWitness = "console witness unreadable"

// lastCheckpoint é o último audit.checkpoint de lines, que o ReadTrail já conferiu.
func lastCheckpoint(lines []string) (audit.Checkpoint, bool) {
	for i := len(lines) - 1; i >= 0; i-- {
		if !strings.Contains(lines[i], `"type":"audit.checkpoint"`) {
			continue
		}
		m, err := jsonstrict.ParseObject(lines[i])
		if err != nil || m["type"] != "audit.checkpoint" {
			continue
		}
		seq, ok := m["at_seq"].(int64)
		if !ok || seq < 1 {
			continue
		}
		c := audit.Checkpoint{AtSeq: uint64(seq)}
		c.Trail, _ = m["trail"].(string)
		c.AtHash, _ = m["at_hash"].(string)
		c.TS, _ = m["cp_ts"].(string)
		c.Key, _ = m["key"].(string)
		sig, _ := m["sig"].(string)
		if c.Sig, err = base64.RawURLEncoding.DecodeString(sig); err != nil {
			continue
		}
		return c, true
	}
	return audit.Checkpoint{}, false
}

// Witness confere o fim da trilha lida (lines e rep, do ReadTrail) contra a testemunha em path e, com a trilha íntegra,
// leva a testemunha até o último checkpoint lido. Testemunha que não confere com pub é de uma chave anterior (a troca
// de chave começa uma trilha nova) e é substituída; testemunha ilegível quebra a leitura. O erro é só o da gravação.
func Witness(path string, lines []string, rep *audit.Report, pub pqc.Key) error {
	if rep.BrokenAt != 0 {
		return nil
	}
	w, found, err := readCheckpoint(path)
	if found && err != nil {
		rep.BrokenAt, rep.Err = len(lines)+1, ErrWitness
		return nil
	}
	if found && w.VerifyKey(pub) {
		checkTail(rep, lines, w)
		if rep.BrokenAt != 0 {
			return nil
		}
	} else {
		found = false
	}
	last, ok := lastCheckpoint(lines)
	if !ok || (found && last.AtSeq <= w.AtSeq) { // lines já conferidas pelo ReadTrail
		return nil
	}
	return writeCheckpoint(path, last)
}
